import asyncio
import unittest
from unittest import mock

from aiorpcx.jsonrpc import JSONRPC, RPCError

from electrum.interface import (
    DEFAULT_NAME_PROOF_PAGE_MAX_BYTES, NAME_PROOF_JSONRPC_ENVELOPE_RESERVE,
    NameProofInterfaceChanged, NameProofPaginationLimit, NameProofSnapshotChanged,
    RequestCorrupted, RequestTimedOut, parse_name_proof_page_features,
    parse_name_value_proof_page)
from electrum.network import Network, UntrustedServerReturnedError
from electrum import network as network_module

from .test_name_spv import make_entry as make_verified_entry, make_name_tx
from .test_name_value_spv import SH, make_features, response_wire_bytes


def make_updates(count, *, height=100):
    return [
        make_verified_entry(
            make_name_tx(value=f'value-{height}-{i}'.encode()), height, pos=0)[0]
        for i in range(count)
    ]


def make_page(updates, *, cursor=None, complete=True, terminal='history_end',
              next_cursor=None, snapshot_height=100, snapshot_hash='33' * 32):
    response = {
        'version': 1,
        'scripthash': SH,
        'cp_height': 0,
        'cursor': cursor,
        'snapshot': {'height': snapshot_height, 'block_hash': snapshot_hash},
        'updates': updates,
        'complete': complete,
        'terminal': terminal,
        'next_cursor': next_cursor,
    }
    return parse_name_value_proof_page(
        response, SH, cp_height=0, cursor=cursor,
        max_entries=max(1, len(updates)), wire_bytes=response_wire_bytes(response),
        max_wire_bytes=(DEFAULT_NAME_PROOF_PAGE_MAX_BYTES
                        + NAME_PROOF_JSONRPC_ENVELOPE_RESERVE))


class FakeInterface:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.features_calls = 0
        self.generation = 1
        self.got_disconnected = asyncio.Event()
        self.features = parse_name_proof_page_features(make_features())
        self.unsupported_generation = None

    async def get_name_proof_page_features(self):
        self.features_calls += 1
        return self.features

    def _mark_name_proof_page_unsupported(self):
        self.unsupported_generation = self.generation

    async def name_get_value_proof_page(self, sh, **kwargs):
        self.calls.append(kwargs)
        if not self.responses:
            raise AssertionError('unexpected extra page request')
        response = self.responses.pop(0)
        if callable(response):
            response = response()
        if asyncio.iscoroutine(response):
            response = await response
        if isinstance(response, BaseException):
            raise response
        return response


def make_network(interface):
    network = Network.__new__(Network)
    network.interface = interface
    return network


async def collect_pages(network, **kwargs):
    return [
        page async for page in network.iter_name_value_proof_pages(
            SH, cp_height=0, **kwargs)
    ]


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def time(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class TestNameProofPagination(unittest.IsolatedAsyncioTestCase):

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        asyncio.set_event_loop(asyncio.new_event_loop())

    async def test_aggregate_101_updates_and_same_block_entries(self):
        updates = make_updates(101)
        first = make_page(
            updates[:60], complete=False, terminal=None, next_cursor='page-2')
        second = make_page(updates[60:], cursor='page-2')
        interface = FakeInterface([first, second])
        history = await make_network(interface).name_get_value_proof_complete(
            SH, cp_height=0, max_total_entries=101)
        self.assertEqual(101, len(history.entries))
        self.assertEqual({100}, {entry['height'] for entry in history.entries})
        self.assertEqual('history_end', history.terminal)
        self.assertEqual([None, 'page-2'], [call['cursor'] for call in interface.calls])
        self.assertEqual(1, interface.features_calls)

    async def test_duplicate_txid_across_pages_is_rejected(self):
        entry = make_updates(1)[0]
        interface = FakeInterface([
            make_page([entry], complete=False, terminal=None, next_cursor='next'),
            make_page([entry], cursor='next'),
        ])
        with self.assertRaisesRegex(RequestCorrupted, 'duplicate txid'):
            await make_network(interface).name_get_value_proof_complete(SH, cp_height=0)

    async def test_reordered_page_boundary_is_rejected(self):
        older = make_updates(1, height=99)
        newer = make_updates(1, height=100)
        interface = FakeInterface([
            make_page(older, complete=False, terminal=None, next_cursor='next'),
            make_page(newer, cursor='next'),
        ])
        with self.assertRaisesRegex(RequestCorrupted, 'heights increased'):
            await make_network(interface).name_get_value_proof_complete(SH, cp_height=0)

    async def test_repeated_cursor_is_rejected(self):
        interface = FakeInterface([
            make_page(make_updates(1), complete=False, terminal=None, next_cursor='loop'),
            make_page(make_updates(1, height=99), cursor='loop',
                      complete=False, terminal=None, next_cursor='loop'),
        ])
        with self.assertRaisesRegex(RequestCorrupted, 'cursor'):
            await make_network(interface).name_get_value_proof_complete(SH, cp_height=0)

    async def test_snapshot_change_is_rejected_not_merged(self):
        interface = FakeInterface([
            make_page(make_updates(1), complete=False, terminal=None, next_cursor='next'),
            make_page(make_updates(1, height=99), cursor='next', snapshot_hash='44' * 32),
        ])
        with self.assertRaisesRegex(RequestCorrupted, 'changed snapshot'):
            await make_network(interface).name_get_value_proof_complete(SH, cp_height=0)

    async def test_empty_continuation_expiration_terminal_is_not_absence(self):
        interface = FakeInterface([
            make_page(make_updates(1), complete=False, terminal=None, next_cursor='end'),
            make_page([], cursor='end', terminal='expired_gap'),
        ])
        history = await make_network(interface).name_get_value_proof_complete(SH, cp_height=0)
        self.assertEqual(1, len(history.entries))
        self.assertEqual('expired_gap', history.terminal)

    async def test_entry_page_byte_and_deadline_budgets(self):
        with self.subTest(budget='entries'):
            interface = FakeInterface([make_page(make_updates(1))])
            with self.assertRaises(NameProofPaginationLimit):
                await make_network(interface).name_get_value_proof_complete(
                    SH, cp_height=0, max_total_entries=0)
        with self.subTest(budget='pages'):
            interface = FakeInterface([
                make_page(make_updates(1), complete=False, terminal=None, next_cursor='n'),
                make_page(make_updates(1, height=99), cursor='n'),
            ])
            with self.assertRaises(NameProofPaginationLimit):
                await make_network(interface).name_get_value_proof_complete(
                    SH, cp_height=0, max_total_pages=1)
        with self.subTest(budget='bytes'):
            interface = FakeInterface([make_page(make_updates(1))])
            with self.assertRaises(NameProofPaginationLimit):
                await make_network(interface).name_get_value_proof_complete(
                    SH, cp_height=0, max_total_bytes=1)
        with self.subTest(budget='deadline'):
            interface = FakeInterface([])
            deadline = asyncio.get_running_loop().time() - 1
            with self.assertRaises(NameProofPaginationLimit):
                await collect_pages(make_network(interface), _deadline=deadline)
        self.assertEqual(0, interface.features_calls)

    async def test_timeouts_are_strictly_positive_finite_numbers(self):
        invalid = (0, -1, float('nan'), float('inf'), float('-inf'), True, False)
        operations = (
            ('aggregate', lambda network, options: (
                network.name_get_value_proof_complete(SH, cp_height=0, **options))),
            ('iterator', lambda network, options: (
                collect_pages(network, **options))),
        )
        for operation_name, operation in operations:
            for option in ('page_timeout', 'timeout'):
                for value in invalid:
                    with self.subTest(
                            operation=operation_name, option=option, value=value):
                        interface = FakeInterface([make_page(make_updates(1))])
                        network = make_network(interface)
                        with self.assertRaisesRegex(ValueError, 'finite and greater than zero'):
                            await operation(network, {option: value})
                        self.assertEqual(0, interface.features_calls)
                        self.assertEqual([], interface.calls)

        for option, value in (
                ('page_timeout', 1), ('page_timeout', 0.5),
                ('timeout', 1), ('timeout', 0.5)):
            with self.subTest(valid=True, option=option, value=value):
                interface = FakeInterface([make_page(make_updates(1))])
                history = await make_network(interface).name_get_value_proof_complete(
                    SH, cp_height=0, **{option: value})
                self.assertEqual(1, len(history.entries))

    async def test_final_page_processing_overrun_is_rejected(self):
        clock = FakeClock()
        interface = FakeInterface([make_page(make_updates(1))])
        real_txid = network_module._name_proof_entry_txid

        def advance_after_processing(entry):
            txid = real_txid(entry)
            clock.advance(1)
            return txid

        with mock.patch.object(asyncio.get_running_loop(), 'time', new=clock.time), \
                mock.patch.object(
                    network_module, '_name_proof_entry_txid', new=advance_after_processing):
            with self.assertRaisesRegex(NameProofPaginationLimit, 'deadline exhausted'):
                await make_network(interface).name_get_value_proof_complete(
                    SH, cp_height=0, timeout=1)
        self.assertEqual(1, len(interface.calls))

    async def test_final_page_consumer_overrun_is_rejected_after_yield(self):
        clock = FakeClock()
        interface = FakeInterface([make_page(make_updates(1))])
        seen = []
        with mock.patch.object(asyncio.get_running_loop(), 'time', new=clock.time):
            with self.assertRaisesRegex(NameProofPaginationLimit, 'deadline exhausted'):
                async for page in make_network(interface).iter_name_value_proof_pages(
                        SH, cp_height=0, timeout=1):
                    seen.append(page)
                    clock.advance(1)
        self.assertEqual(1, len(seen))
        self.assertTrue(seen[0].complete)
        self.assertEqual(1, len(interface.calls))

    async def test_deadline_expires_immediately_before_aggregate_return(self):
        for label, updates in (('history', make_updates(1)), ('empty', [])):
            with self.subTest(label=label):
                clock = FakeClock()
                interface = FakeInterface([make_page(updates)])
                real_history = network_module.NameProofHistory

                def advance_before_return(*args):
                    history = real_history(*args)
                    clock.advance(1)
                    return history

                with mock.patch.object(asyncio.get_running_loop(), 'time', new=clock.time), \
                        mock.patch.object(
                            network_module, 'NameProofHistory', new=advance_before_return):
                    with self.assertRaisesRegex(
                            NameProofPaginationLimit, 'deadline exhausted'):
                        await make_network(interface).name_get_value_proof_complete(
                            SH, cp_height=0, timeout=1)
                self.assertEqual(1, len(interface.calls))

    async def test_oversized_later_wire_frame_stops_before_next_request(self):
        first = make_page(
            make_updates(1), complete=False, terminal=None, next_cursor='second')
        second = make_page(
            make_updates(1, height=99), cursor='second',
            complete=False, terminal=None, next_cursor='third')
        third = make_page(make_updates(1, height=98), cursor='third')
        interface = FakeInterface([first, second, third])
        with self.assertRaisesRegex(NameProofPaginationLimit, 'byte budget'):
            await make_network(interface).name_get_value_proof_complete(
                SH, cp_height=0,
                max_total_bytes=first.wire_bytes + second.wire_bytes - 1)
        self.assertEqual(2, len(interface.calls))
        self.assertIs(third, interface.responses[0])

    async def test_wire_frame_boundary_is_charged_once(self):
        page = make_page(make_updates(1))
        exact = FakeInterface([page])
        history = await make_network(exact).name_get_value_proof_complete(
            SH, cp_height=0, max_total_bytes=page.wire_bytes)
        self.assertEqual(1, len(history.entries))
        under = FakeInterface([page])
        with self.assertRaises(NameProofPaginationLimit):
            await make_network(under).name_get_value_proof_complete(
                SH, cp_height=0, max_total_bytes=page.wire_bytes - 1)
        self.assertEqual(1, len(under.calls))

    async def test_disconnect_restarts_from_page_zero_and_discards_partial(self):
        old_interface = FakeInterface([
            make_page(make_updates(1), complete=False, terminal=None, next_cursor='old'),
        ])
        replacement = FakeInterface([make_page(make_updates(1))])
        network = make_network(old_interface)

        async def disconnect():
            old_interface.got_disconnected.set()
            network.interface = replacement
            await asyncio.Future()

        old_interface.responses.append(disconnect)
        history = await network.name_get_value_proof_complete(SH, cp_height=0)
        self.assertEqual(1, len(history.entries))
        self.assertEqual(2, len(old_interface.calls))
        self.assertEqual(1, len(replacement.calls))
        self.assertIsNone(replacement.calls[0]['cursor'])
        self.assertEqual(1, replacement.features_calls)

    async def test_snapshot_error_gets_one_page_zero_retry(self):
        final = make_page(make_updates(1))
        interface = FakeInterface([RPCError(-32041, 'reorged'), final])
        history = await make_network(interface).name_get_value_proof_complete(SH, cp_height=0)
        self.assertEqual(1, len(history.entries))
        self.assertEqual([None, None], [call['cursor'] for call in interface.calls])

        failing = FakeInterface([RPCError(-32042, 'unstable'), RPCError(-32041, 'reorged')])
        with self.assertRaises(NameProofSnapshotChanged):
            await make_network(failing).name_get_value_proof_complete(SH, cp_height=0)
        self.assertEqual(2, len(failing.calls))

    async def test_nonretryable_server_error_never_switches_interface(self):
        replacement = FakeInterface([make_page(make_updates(1))])
        interface = FakeInterface([
            make_page(make_updates(1), complete=False, terminal=None, next_cursor='next'),
            RPCError(JSONRPC.INVALID_ARGS, 'bad request'),
        ])
        network = make_network(interface)
        with self.assertRaises(UntrustedServerReturnedError):
            await network.name_get_value_proof_complete(SH, cp_height=0)
        self.assertIs(interface, network.interface)
        self.assertEqual(0, len(replacement.calls))

    async def test_iterator_never_resumes_a_disconnect(self):
        interface = FakeInterface([
            make_page(make_updates(1), complete=False, terminal=None, next_cursor='next'),
        ])
        replacement = FakeInterface([make_page(make_updates(1))])
        network = make_network(interface)

        async def disconnect():
            interface.got_disconnected.set()
            network.interface = replacement
            await asyncio.Future()

        interface.responses.append(disconnect)
        with self.assertRaises(NameProofInterfaceChanged):
            await collect_pages(network)
        self.assertEqual(0, len(replacement.calls))

    async def test_page_timeout_cancels_request_without_restart(self):
        cancelled = asyncio.Event()

        async def block_page():
            try:
                await asyncio.Future()
            finally:
                cancelled.set()

        interface = FakeInterface([block_page])
        with self.assertRaises(RequestTimedOut):
            await make_network(interface).name_get_value_proof_complete(
                SH, cp_height=0, page_timeout=0.001)
        self.assertTrue(cancelled.is_set())
        self.assertEqual(1, len(interface.calls))

    async def test_restart_shares_page_budget(self):
        old_interface = FakeInterface([
            make_page(make_updates(1), complete=False, terminal=None, next_cursor='old'),
        ])
        replacement = FakeInterface([
            make_page(make_updates(1), complete=False, terminal=None, next_cursor='new'),
        ])
        network = make_network(old_interface)

        async def disconnect():
            old_interface.got_disconnected.set()
            network.interface = replacement
            await asyncio.Future()

        old_interface.responses.append(disconnect)
        with self.assertRaises(NameProofPaginationLimit):
            await network.name_get_value_proof_complete(
                SH, cp_height=0, max_total_pages=2)
        self.assertEqual(1, len(replacement.calls))

    async def test_cancellation_after_page_one_propagates_and_leaks_no_tasks(self):
        started = asyncio.Event()
        cancelled = asyncio.Event()

        async def block_page():
            started.set()
            try:
                await asyncio.Future()
            finally:
                cancelled.set()

        interface = FakeInterface([
            make_page(make_updates(1), complete=False, terminal=None, next_cursor='next'),
            block_page,
        ])
        network = make_network(interface)
        task = asyncio.create_task(network.name_get_value_proof_complete(SH, cp_height=0))
        await asyncio.wait_for(started.wait(), 1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertTrue(cancelled.is_set())
        remaining = [
            other for other in asyncio.all_tasks()
            if other is not asyncio.current_task() and not other.done()
        ]
        self.assertEqual([], remaining)

    async def test_closing_iterator_early_leaves_no_request_task(self):
        interface = FakeInterface([
            make_page(make_updates(1), complete=False, terminal=None, next_cursor='next'),
        ])
        iterator = make_network(interface).iter_name_value_proof_pages(SH, cp_height=0)
        page = await iterator.__anext__()
        self.assertFalse(page.complete)
        await iterator.aclose()
        self.assertEqual(1, len(interface.calls))
        remaining = [
            other for other in asyncio.all_tasks()
            if other is not asyncio.current_task() and not other.done()
        ]
        self.assertEqual([], remaining)


if __name__ == '__main__':
    unittest.main()

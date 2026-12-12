import asyncio
import copy
import unittest
from types import SimpleNamespace
from unittest import mock

from aiorpcx.jsonrpc import JSONRPC, RPCError

from electrum import constants
from electrum.commands import (Commands, NameExpiredError, NameNeverExistedError,
                               NameSemiExpiredError, NameUnconfirmedError,
                               NotSynchronizedException)
from electrum.blockchain import hash_header
from electrum.interface import (
    NameProofHistory, NameProofInterfaceChanged, NameProofPageMethodNotFound,
    NameProofPageUnsupported, NameProofPaginationLimit, NameProofSnapshot,
    RequestCorrupted, RequestTimedOut)
from electrum.name_spv import (BlockchainChangedDuringNameProof,
                               NameProofVerificationError)
from electrum.names import OP_NAME_UPDATE, name_identifier_to_scripthash
from electrum.network import UntrustedServerReturnedError

from .test_name_spv import (
    IDENTIFIER, make_entry, make_header, make_name_tx, make_same_block_entries)


class FakeChain:
    def __init__(self, headers, tip=1000):
        self.headers = dict(headers)
        self.tip = tip
        self.tip_header = make_header('00' * 32, tip)

    def height(self):
        return self.tip

    def header_at_tip(self):
        return self.tip_header

    def read_header(self, height):
        if height == self.tip:
            return self.tip_header
        return self.headers.get(height)


class FakeNetwork:
    def __init__(self, chain, negotiated_version='1.4.3'):
        self.chain = chain
        self.interface = SimpleNamespace(negotiated_version=negotiated_version)
        self.logger = mock.Mock()
        self.bhi_lock = asyncio.Lock()
        self.name_get_value_proof = mock.AsyncMock()
        self.name_get_value_proof_complete = None
        self.get_history_for_scripthash = mock.AsyncMock(return_value=[])
        self.request_chunk = mock.AsyncMock()
        self.local_heights = None

    def blockchain(self):
        return self.chain

    def get_local_height(self):
        if self.local_heights:
            if len(self.local_heights) > 1:
                return self.local_heights.pop(0)
            return self.local_heights[0]
        return self.chain.height()

    def get_server_height(self):
        return self.chain.height()


def make_history(chain, entries=(), *, height=None, block_hash=None,
                 terminal='history_end'):
    if height is None:
        height = chain.height()
    if block_hash is None:
        block_hash = hash_header(chain.read_header(height))
    return NameProofHistory(
        tuple(entries), NameProofSnapshot(height, block_hash), terminal)


def enable_pagination(network, histories):
    network.name_get_value_proof_complete = mock.AsyncMock(side_effect=histories)


def make_commands(network):
    config = mock.Mock()
    config.get.return_value = False
    return Commands(config=config, network=network)


class TestNameShowProof(unittest.IsolatedAsyncioTestCase):

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        # Do not leak IsolatedAsyncioTestCase's empty loop policy to legacy tests.
        asyncio.set_event_loop(asyncio.new_event_loop())

    async def test_valid_proof_preserves_result_shape(self):
        oldest = make_name_tx()
        newest = make_name_tx(
            op=OP_NAME_UPDATE, value=b'newest', prevout=(oldest.txid(), 0))
        newest_entry, newest_header = make_entry(newest, 110)
        oldest_entry, oldest_header = make_entry(oldest, 100)
        chain = FakeChain({110: newest_header, 100: oldest_header})
        network = FakeNetwork(chain)
        network.name_get_value_proof.return_value = [newest_entry, oldest_entry]
        wallet = mock.Mock()
        wallet.is_mine.return_value = True

        result = await make_commands(network).name_show(
            'd/example', value_encoding='hex', wallet=wallet)

        self.assertEqual({
            'name', 'name_encoding', 'value', 'value_encoding', 'txid', 'vout',
            'address', 'height', 'expires_in', 'expires_time', 'expired',
            'semi_expires_in', 'semi_expires_time', 'semi_expired', 'ismine',
        }, set(result))
        self.assertEqual('d/example', result['name'])
        self.assertEqual(b'newest'.hex(), result['value'])
        self.assertEqual(newest.txid(), result['txid'])
        self.assertEqual(110, result['height'])
        self.assertTrue(result['ismine'])
        network.name_get_value_proof.assert_awaited_once_with(
            name_identifier_to_scripthash(IDENTIFIER))
        network.get_history_for_scripthash.assert_not_awaited()

    async def test_legacy_and_fast_dispatch(self):
        for negotiated_version in ('1.4.1', '1.4.2'):
            with self.subTest(negotiated_version=negotiated_version):
                network = FakeNetwork(FakeChain({}), negotiated_version)
                with self.assertRaises(NameNeverExistedError):
                    await make_commands(network).name_show('d/example')
                network.get_history_for_scripthash.assert_awaited_once_with(
                    name_identifier_to_scripthash(IDENTIFIER))
                network.name_get_value_proof.assert_not_awaited()

    async def test_method_not_found_gets_one_logged_legacy_fallback(self):
        network = FakeNetwork(FakeChain({}))
        rpc_error = RPCError(JSONRPC.METHOD_NOT_FOUND, 'unknown method')
        network.name_get_value_proof.side_effect = UntrustedServerReturnedError(
            original_exception=rpc_error)
        with self.assertRaises(NameNeverExistedError):
            await make_commands(network).name_show('d/example')
        network.name_get_value_proof.assert_awaited_once()
        network.get_history_for_scripthash.assert_awaited_once()
        network.logger.warning.assert_called_once()

    async def test_other_server_errors_never_fall_back(self):
        network = FakeNetwork(FakeChain({}))
        rpc_error = RPCError(JSONRPC.INVALID_ARGS, 'bad request')
        network.name_get_value_proof.side_effect = UntrustedServerReturnedError(
            original_exception=rpc_error)
        with self.assertRaises(UntrustedServerReturnedError):
            await make_commands(network).name_show('d/example')
        network.get_history_for_scripthash.assert_not_awaited()

    async def test_malformed_wire_response_never_falls_back(self):
        network = FakeNetwork(FakeChain({}))
        network.name_get_value_proof.side_effect = RequestCorrupted('bad proof')
        with self.assertRaises(RequestCorrupted):
            await make_commands(network).name_show('d/example')
        network.get_history_for_scripthash.assert_not_awaited()

    async def test_invalid_proof_never_falls_back_or_honors_skipmerklecheck(self):
        tx = make_name_tx()
        entry, header = make_entry(tx, 100)
        bad_entry = copy.deepcopy(entry)
        bad_entry['tx_merkle']['merkle'] = ['ff' * 32]
        network = FakeNetwork(FakeChain({100: header}))
        network.name_get_value_proof.return_value = [bad_entry]
        commands = make_commands(network)
        commands.config.get.return_value = True  # skipmerklecheck must not apply
        with self.assertRaises(NameProofVerificationError):
            await commands.name_show('d/example')
        network.get_history_for_scripthash.assert_not_awaited()

    async def test_empty_proof_is_not_legacy_fallback(self):
        network = FakeNetwork(FakeChain({}))
        network.name_get_value_proof.return_value = []
        with self.assertRaises(NameNeverExistedError):
            await make_commands(network).name_show('d/example')
        network.get_history_for_scripthash.assert_not_awaited()

    async def test_missing_checkpoint_chunk_is_requested(self):
        oldest = make_name_tx()
        newest = make_name_tx(
            op=OP_NAME_UPDATE, value=b'newest', prevout=(oldest.txid(), 0))
        newest_entry, newest_header = make_entry(newest, 60)
        oldest_entry, oldest_header = make_entry(oldest, 50)
        chain = FakeChain({})
        network = FakeNetwork(chain)
        network.name_get_value_proof.return_value = [newest_entry, oldest_entry]

        async def add_chunk(height, unused_tip):
            self.assertEqual(0, height)
            chain.headers[60] = newest_header
            chain.headers[50] = oldest_header

        network.request_chunk.side_effect = add_chunk
        result = await make_commands(network).name_show('d/example')
        self.assertEqual(newest.txid(), result['txid'])
        network.request_chunk.assert_awaited_once_with(0, None)

    async def test_chain_view_change_fails_closed(self):
        tx = make_name_tx()
        entry, header = make_entry(tx, 100)
        network = FakeNetwork(FakeChain({100: header}))
        network.name_get_value_proof.return_value = [entry]
        network.local_heights = [1000, 1001]
        with self.assertRaises(BlockchainChangedDuringNameProof):
            await make_commands(network).name_show('d/example')
        network.get_history_for_scripthash.assert_not_awaited()

    async def test_command_uses_historical_expiration_for_update_gaps(self):
        oldest = make_name_tx()
        newest = make_name_tx(
            op=OP_NAME_UPDATE, prevout=(oldest.txid(), 0))
        newest_entry, newest_header = make_entry(newest, 24_000)
        oldest_entry, oldest_header = make_entry(oldest, 12_000)
        chain = FakeChain(
            {24_000: newest_header, 12_000: oldest_header}, tip=24_020)
        network = FakeNetwork(chain)
        network.name_get_value_proof.return_value = [newest_entry, oldest_entry]
        with self.assertRaisesRegex(NameProofVerificationError, r'\[1, 12000\)'):
            await make_commands(network).name_show('d/example')
        network.get_history_for_scripthash.assert_not_awaited()


class TestPaginatedNameShow(unittest.IsolatedAsyncioTestCase):

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        asyncio.set_event_loop(asyncio.new_event_loop())

    async def test_paginated_same_block_proof_preserves_result_shape(self):
        oldest = make_name_tx()
        newest = make_name_tx(
            op=OP_NAME_UPDATE, value=b'paginated', prevout=(oldest.txid(), 0))
        entries, header = make_same_block_entries(newest, oldest, 100)
        chain = FakeChain({100: header})
        network = FakeNetwork(chain)
        enable_pagination(network, [make_history(chain, entries)])

        result = await make_commands(network).name_show(
            'd/example', value_encoding='hex')

        self.assertEqual(newest.txid(), result['txid'])
        self.assertEqual(b'paginated'.hex(), result['value'])
        self.assertEqual(100, result['height'])
        self.assertEqual({
            'name', 'name_encoding', 'value', 'value_encoding', 'txid', 'vout',
            'address', 'height', 'expires_in', 'expires_time', 'expired',
            'semi_expires_in', 'semi_expires_time', 'semi_expired', 'ismine',
        }, set(result))
        network.name_get_value_proof_complete.assert_awaited_once_with(
            name_identifier_to_scripthash(IDENTIFIER))
        network.name_get_value_proof.assert_not_awaited()
        network.get_history_for_scripthash.assert_not_awaited()

    async def test_no_capability_or_first_page_method_uses_monolithic_once(self):
        tx = make_name_tx()
        entry, header = make_entry(tx, 100)
        method_error = RPCError(JSONRPC.METHOD_NOT_FOUND, 'unknown method')
        for error in (NameProofPageUnsupported('no capability'),
                      NameProofPageMethodNotFound(method_error)):
            with self.subTest(error=type(error).__name__):
                chain = FakeChain({100: header})
                network = FakeNetwork(chain)
                enable_pagination(network, [error])
                network.name_get_value_proof.return_value = [entry]

                result = await make_commands(network).name_show('d/example')

                self.assertEqual(tx.txid(), result['txid'])
                network.name_get_value_proof.assert_awaited_once()
                network.get_history_for_scripthash.assert_not_awaited()

    async def test_transport_and_verification_errors_never_downgrade(self):
        tx = make_name_tx()
        entry, header = make_entry(tx, 100)
        errors = (
            RequestCorrupted('bad page'),
            NameProofPaginationLimit('budget'),
            RequestTimedOut('timeout'),
            NameProofInterfaceChanged('disconnect'),
            UntrustedServerReturnedError(
                original_exception=RPCError(JSONRPC.INVALID_ARGS, 'bad request')),
        )
        for error in errors:
            with self.subTest(error=type(error).__name__):
                network = FakeNetwork(FakeChain({100: header}))
                enable_pagination(network, [error])
                with self.assertRaises(type(error)):
                    await make_commands(network).name_show('d/example')
                network.name_get_value_proof.assert_not_awaited()
                network.get_history_for_scripthash.assert_not_awaited()

        network = FakeNetwork(FakeChain({100: header}))
        bad_entry = copy.deepcopy(entry)
        bad_entry['tx_merkle']['merkle'] = ['ff' * 32]
        enable_pagination(network, [make_history(network.chain, [bad_entry])])
        with self.assertRaises(NameProofVerificationError):
            await make_commands(network).name_show('d/example')
        network.name_get_value_proof.assert_not_awaited()
        network.get_history_for_scripthash.assert_not_awaited()

    async def test_cancellation_does_not_downgrade(self):
        network = FakeNetwork(FakeChain({}))
        enable_pagination(network, [asyncio.CancelledError()])
        with self.assertRaises(asyncio.CancelledError):
            await make_commands(network).name_show('d/example')
        network.name_get_value_proof.assert_not_awaited()
        network.get_history_for_scripthash.assert_not_awaited()

    async def test_chain_extension_discards_stale_pages_and_retries_once(self):
        tx = make_name_tx()
        entry, header = make_entry(tx, 100)
        stale_header = make_header('22' * 32, 999)
        chain = FakeChain({100: header, 999: stale_header})
        network = FakeNetwork(chain)
        enable_pagination(network, [
            make_history(chain, [entry], height=999),
            make_history(chain, [entry]),
        ])

        result = await make_commands(network).name_show('d/example')

        self.assertEqual(tx.txid(), result['txid'])
        self.assertEqual(2, network.name_get_value_proof_complete.await_count)
        network.name_get_value_proof.assert_not_awaited()

    async def test_snapshot_hash_mismatch_discards_pages_and_retries(self):
        tx = make_name_tx()
        entry, header = make_entry(tx, 100)
        chain = FakeChain({100: header})
        network = FakeNetwork(chain)
        enable_pagination(network, [
            make_history(chain, [entry], block_hash='44' * 32),
            make_history(chain, [entry]),
        ])

        result = await make_commands(network).name_show('d/example')

        self.assertEqual(tx.txid(), result['txid'])
        self.assertEqual(2, network.name_get_value_proof_complete.await_count)
        network.name_get_value_proof.assert_not_awaited()

    async def test_canonical_but_stale_snapshot_never_returns_current(self):
        tx = make_name_tx()
        entry, header = make_entry(tx, 100)
        stale_header = make_header('22' * 32, 999)
        chain = FakeChain({100: header, 999: stale_header})
        network = FakeNetwork(chain)
        enable_pagination(network, [
            make_history(chain, [entry], height=999),
            make_history(chain, [entry], height=999),
        ])
        with self.assertRaises(BlockchainChangedDuringNameProof):
            await make_commands(network).name_show('d/example')
        self.assertEqual(2, network.name_get_value_proof_complete.await_count)
        network.name_get_value_proof.assert_not_awaited()

    async def test_snapshot_above_tip_is_not_absence_or_fallback(self):
        chain = FakeChain({})
        network = FakeNetwork(chain)
        enable_pagination(network, [make_history(
            chain, height=1001, block_hash='33' * 32)])
        with self.assertRaises(NotSynchronizedException):
            await make_commands(network).name_show('d/example')
        network.name_get_value_proof.assert_not_awaited()
        network.get_history_for_scripthash.assert_not_awaited()

    async def test_empty_first_terminal_is_only_server_purported_absence(self):
        chain = FakeChain({})
        network = FakeNetwork(chain)
        enable_pagination(network, [make_history(chain)])
        with self.assertRaises(NameNeverExistedError):
            await make_commands(network).name_show('d/example')
        network.name_get_value_proof.assert_not_awaited()
        network.get_history_for_scripthash.assert_not_awaited()

    async def test_empty_expiration_terminal_is_malformed_not_absence(self):
        chain = FakeChain({})
        network = FakeNetwork(chain)
        enable_pagination(network, [make_history(chain, terminal='expired_gap')])
        with self.assertRaises(RequestCorrupted):
            await make_commands(network).name_show('d/example')
        network.name_get_value_proof.assert_not_awaited()
        network.get_history_for_scripthash.assert_not_awaited()

    async def test_expiration_terminal_does_not_trust_unanchored_oldest(self):
        unanchored = make_name_tx(op=OP_NAME_UPDATE)
        height = constants.net.max_checkpoint() + 1
        entry, header = make_entry(unanchored, height)
        chain = FakeChain({height: header}, tip=height + 20)
        network = FakeNetwork(chain)
        enable_pagination(network, [make_history(
            chain, [entry], terminal='expired_gap')])
        with self.assertRaisesRegex(NameProofVerificationError, 'oldest'):
            await make_commands(network).name_show('d/example')
        network.name_get_value_proof.assert_not_awaited()
        network.get_history_for_scripthash.assert_not_awaited()

    async def test_chain_change_after_verification_retries_then_fails(self):
        tx = make_name_tx()
        entry, header = make_entry(tx, 100)
        chain = FakeChain({100: header})
        network = FakeNetwork(chain)

        async def changing_history(sh):
            network.local_heights = [1000, 1001]
            return make_history(chain, [entry])

        network.name_get_value_proof_complete = mock.AsyncMock(
            side_effect=changing_history)
        with self.assertRaises(BlockchainChangedDuringNameProof):
            await make_commands(network).name_show('d/example')
        self.assertEqual(2, network.name_get_value_proof_complete.await_count)
        network.name_get_value_proof.assert_not_awaited()



class TestNewestUpdatePolicy(unittest.TestCase):

    def test_exact_expiration_and_semi_expiration_boundaries(self):
        tip = 100_000
        unexpired = tip - 36_000 + 1
        # At the exact expiration boundary the name is still unexpired (but
        # necessarily semi-expired); one block older is fully expired.
        with self.assertRaises(NameSemiExpiredError):
            Commands._check_name_update_height(unexpired, tip, tip)
        with self.assertRaises(NameExpiredError):
            Commands._check_name_update_height(unexpired - 1, tip, tip)

        unsemi = tip - 31_968 + 1
        Commands._check_name_update_height(unsemi, tip, tip)
        with self.assertRaises(NameSemiExpiredError):
            Commands._check_name_update_height(unsemi - 1, tip, tip)

    def test_confirmation_and_sync_policy(self):
        local = server = 100_000
        Commands._check_name_update_height(local - 11, local, server)
        with self.assertRaises(NameUnconfirmedError):
            Commands._check_name_update_height(local - 10, local, server)
        with self.assertRaises(NotSynchronizedException):
            Commands._check_name_update_height(local - 10, local, server + 100)


if __name__ == '__main__':
    unittest.main()

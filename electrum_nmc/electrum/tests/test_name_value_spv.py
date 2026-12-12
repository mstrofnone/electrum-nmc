import asyncio
import copy
import json
import unittest
from unittest import mock

from aiorpcx import NewlineFramer
from aiorpcx.jsonrpc import JSONRPC, JSONRPCv2, ProtocolError, RPCError

from electrum import constants
from electrum.interface import (
    DEFAULT_NAME_PROOF_PAGE_MAX_BYTES, GracefulDisconnect, Interface,
    MAX_INCOMING_MSG_SIZE, NAME_PROOF_JSONRPC_ENVELOPE_RESERVE,
    NAME_PROOF_PAGE_FEATURE, NameProofPage, NameProofPageMethodNotFound,
    NameProofPageUnsupported, NotificationSession, RequestCorrupted,
    ResponseSizeJSONRPCConnection,
    parse_name_proof_page_features, parse_name_value_proof,
    parse_name_value_proof_page, validate_server_version_response)
from electrum.network import filter_version
from electrum import version
from electrum.names import name_identifier_to_scripthash
from .test_transaction import signed_blob as RAW_TX, v2_blob as RAW_TX_2
from .test_auxpow import namecoin_header_37174


SH = name_identifier_to_scripthash(b'd/example')


def make_entry(height=100, raw_tx=RAW_TX):
    return {
        'height': height,
        'tx': raw_tx,
        'tx_merkle': {'merkle': ['00' * 32], 'pos': 0},
    }


def set_page_frame_limit(interface, max_size=MAX_INCOMING_MSG_SIZE):
    interface.session.default_framer.return_value = NewlineFramer(max_size=max_size)


def response_wire_bytes(result):
    message = compact_json_bytes(
        {'jsonrpc': '2.0', 'id': 0, 'result': result},
        )
    return len(message) + 1


def compact_json_bytes(value):
    return json.dumps(
        value, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def install_page_rpc(interface, send_request):
    interface.session.send_request = send_request

    async def send_request_with_wire_bytes(method, *args, **kwargs):
        response = await send_request(method, *args, **kwargs)
        return response, response_wire_bytes(response)

    interface.session.send_request_with_wire_bytes = send_request_with_wire_bytes


def make_page_interface(frame_limit):
    interface = Interface.__new__(Interface)
    interface.negotiated_version = '1.4.3'
    interface.generation = 1
    interface.session = mock.Mock()
    set_page_frame_limit(interface, frame_limit)
    return interface


class TestProtocolNegotiation(unittest.TestCase):

    def test_supported_versions(self):
        for protocol_version in ('1.4.1', '1.4.2', '1.4.3'):
            with self.subTest(protocol_version=protocol_version):
                response = ['ElectrumX 1.16', protocol_version]
                self.assertEqual(protocol_version,
                                 validate_server_version_response(response))

    def test_malformed_and_out_of_range_versions(self):
        responses = [
            None,
            ['ElectrumX'],
            ['ElectrumX', '1.4.3', 'extra'],
            [None, '1.4.3'],
            ['ElectrumX', None],
            ['ElectrumX', 143],
            ['ElectrumX', True],
            ['ElectrumX', '1.4'],
            ['ElectrumX', '1.4.3.0'],
            ['ElectrumX', '01.4.3'],
            ['ElectrumX', '1.4.-1'],
            ['ElectrumX', '1.4.0'],
            ['ElectrumX', '1.4.4'],
            ['ElectrumX', '1.5.0'],
            ['ElectrumX', '2.0.0'],
        ]
        for response in responses:
            with self.subTest(response=response), self.assertRaises(GracefulDisconnect):
                validate_server_version_response(response)

    def test_peer_filter_uses_minimum_not_maximum(self):
        self.assertEqual(version.PROTOCOL_MIN, version.PROTOCOL_VERSION)
        servers = {
            'minimum': {'version': '1.4.1'},
            'middle': {'version': '1.4.2'},
            'maximum': {'version': '1.4.3'},
            'future': {'version': '1.4.4'},
            'old': {'version': '1.4.0'},
        }
        self.assertEqual({'minimum', 'middle', 'maximum', 'future'},
                         set(filter_version(servers)))


class TestNameProofTransport(unittest.TestCase):

    def assert_corrupted(self, response):
        with self.assertRaises(RequestCorrupted):
            parse_name_value_proof(response, SH)

    def test_valid_response_and_checkpoint_header(self):
        newest = make_entry(101)
        oldest = make_entry(100, RAW_TX_2)
        oldest['header'] = {
            'header': '00' * 80,
            'branch': ['11' * 32],
            'root': '22' * 32,
        }
        result = parse_name_value_proof({SH: [newest, oldest]}, SH)
        self.assertEqual([101, 100], [item['height'] for item in result])
        self.assertIsNot(newest, result[0])

    def test_wrong_response_container_and_key(self):
        for response in (None, [], {}, {'other': []}, {SH: [], 'other': []},
                         {SH: None}, {SH: ()}):
            with self.subTest(response=response):
                self.assert_corrupted(response)

    def test_wrong_entry_fields(self):
        for mutate in (
                lambda item: item.pop('height'),
                lambda item: item.pop('tx'),
                lambda item: item.pop('tx_merkle'),
                lambda item: item.update(tx_hash='00' * 32),
                lambda item: item.update(header=None),
        ):
            item = make_entry()
            mutate(item)
            with self.subTest(item=item):
                self.assert_corrupted({SH: [item]})

    def test_invalid_heights(self):
        for height in (0, -1, True, False, 1.0, '1', None):
            item = make_entry(height)
            with self.subTest(height=height):
                self.assert_corrupted({SH: [item]})
        for entries in ([make_entry(100), make_entry(100, RAW_TX_2)],
                        [make_entry(100), make_entry(101, RAW_TX_2)]):
            with self.subTest(entries=entries):
                self.assert_corrupted({SH: entries})

    def test_duplicate_txid(self):
        self.assert_corrupted({SH: [make_entry(101), make_entry(100)]})

    def test_invalid_and_oversized_transactions(self):
        for raw_tx in (None, True, '', '0', 'xyz', '00'):
            item = make_entry(raw_tx=raw_tx)
            with self.subTest(raw_tx=raw_tx):
                self.assert_corrupted({SH: [item]})
        with mock.patch('electrum.interface.MAX_NAME_PROOF_TX_BYTES', 10):
            self.assert_corrupted({SH: [make_entry()]})

    def test_invalid_merkle_proof(self):
        for tx_merkle in (
                None,
                {},
                {'merkle': [], 'pos': 0, 'block_height': 100},
                {'merkle': [], 'pos': True},
                {'merkle': [], 'pos': -1},
                {'merkle': (), 'pos': 0},
                {'merkle': ['00' * 32] * 31, 'pos': 0},
                {'merkle': ['00'], 'pos': 0},
                {'merkle': [True], 'pos': 0},
        ):
            item = make_entry()
            item['tx_merkle'] = tx_merkle
            with self.subTest(tx_merkle=tx_merkle):
                self.assert_corrupted({SH: [item]})

    def test_invalid_checkpoint_header(self):
        valid = {'header': '00' * 80, 'branch': [], 'root': '00' * 32}
        invalid = [
            None,
            {},
            dict(valid, extra=None),
            dict(valid, header='00' * 79),
            dict(valid, header=True),
            dict(valid, branch=()),
            dict(valid, branch=['00' * 32] * 65),
            dict(valid, branch=[False]),
            dict(valid, root='00'),
            dict(valid, root=False),
        ]
        for header in invalid:
            item = make_entry()
            item['header'] = header
            with self.subTest(header=header):
                self.assert_corrupted({SH: [item]})

    def test_oversized_history(self):
        with mock.patch('electrum.interface.MAX_NAME_PROOF_ENTRIES', 0):
            self.assert_corrupted({SH: [make_entry()]})


def make_features(**overrides):
    capability = {
        'version': 1,
        'cursor_version': 1,
        'default_max_entries': 20,
        'hard_max_entries': 100,
        'default_max_bytes': 4_000_000,
        'hard_max_bytes': 5_000_000,
        'max_cursor_bytes': 2048,
        'max_scanned': 1024,
        'max_rows': 128,
    }
    capability.update(overrides)
    return {NAME_PROOF_PAGE_FEATURE: capability}


def make_page(*, cursor=None, updates=None, complete=True,
              terminal='history_end', next_cursor=None):
    if updates is None:
        updates = [make_entry(100)]
    return {
        'version': 1,
        'scripthash': SH,
        'cp_height': 0,
        'cursor': cursor,
        'snapshot': {'height': 100, 'block_hash': '33' * 32},
        'updates': updates,
        'complete': complete,
        'terminal': terminal,
        'next_cursor': next_cursor,
    }


def make_exact_body_page(padding=512, **kwargs):
    kwargs.update(complete=False, terminal=None)
    page = make_page(next_cursor='', **kwargs)
    base_size = len(compact_json_bytes(page))
    page['next_cursor'] = 'x' * padding
    max_bytes = base_size + padding
    assert len(compact_json_bytes(page)) == max_bytes
    return page, max_bytes


def make_real_frame_interface(frame_limit):
    interface = Interface.__new__(Interface)
    interface.negotiated_version = '1.4.3'
    interface.generation = 1
    interface.debug = False
    interface.network = mock.Mock()
    interface.network.debug = False
    interface.got_disconnected = asyncio.Event()
    interface.session = NotificationSession(mock.Mock(), interface=interface)
    framer = NewlineFramer(max_size=frame_limit)
    interface.session.default_framer = mock.Mock(return_value=framer)
    return interface, framer


def install_real_frame_responses(interface, framer, responses):
    wires = []
    page_calls = []

    async def respond(message, future, request_count):
        request = json.loads(message)
        if request['method'] == 'server.features':
            result, padding = make_features(), 0
        else:
            result, padding = responses.pop(0)
            page_calls.append(request['params'])
        unframed = compact_json_bytes({
            'jsonrpc': '2.0', 'id': request['id'], 'result': result,
        }) + b' ' * padding
        wire = unframed + b'\n'
        wires.append(wire)
        framer.received_bytes(wire)
        received = await framer.receive_message()
        interface.session.connection.receive_message(received)
        return await future

    interface.session._send_concurrent = respond
    return wires, page_calls


class TestNameProofPageFeatures(unittest.TestCase):

    def test_valid_v1_capability_and_unknown_generic_features(self):
        features = make_features()
        features['future_extension'] = {'anything': True}
        capability = parse_name_proof_page_features(features)
        self.assertEqual(1, capability.version)
        self.assertEqual(100, capability.hard_max_entries)
        self.assertEqual(2048, capability.max_cursor_bytes)
        self.assertIsNone(parse_name_proof_page_features({'future_extension': {}}))

    def test_malformed_capabilities(self):
        invalid = [None, [], {NAME_PROOF_PAGE_FEATURE: None}]
        for key in ('version', 'cursor_version', 'default_max_entries',
                    'hard_max_entries', 'default_max_bytes', 'hard_max_bytes',
                    'max_cursor_bytes', 'max_scanned', 'max_rows'):
            invalid.append(make_features(**{key: True}))
            invalid.append(make_features(**{key: 0}))
        invalid.extend([
            make_features(version=2),
            make_features(cursor_version=2),
            make_features(default_max_entries=20, hard_max_entries=10),
            make_features(default_max_bytes=20, hard_max_bytes=10),
            make_features(hard_max_entries=101),
            make_features(max_rows=2**31),
        ])
        for features in invalid:
            with self.subTest(features=features), self.assertRaises(RequestCorrupted):
                parse_name_proof_page_features(features)

    def test_capability_fields_are_exact(self):
        for key in ('version', 'max_rows'):
            features = make_features()
            del features[NAME_PROOF_PAGE_FEATURE][key]
            with self.subTest(missing=key), self.assertRaises(RequestCorrupted):
                parse_name_proof_page_features(features)
        features = make_features()
        features[NAME_PROOF_PAGE_FEATURE]['unknown'] = 1
        with self.assertRaises(RequestCorrupted):
            parse_name_proof_page_features(features)


class TestNameProofPageParser(unittest.TestCase):

    def parse(self, page, **kwargs):
        kwargs.setdefault('wire_bytes', response_wire_bytes(page))
        kwargs.setdefault(
            'max_wire_bytes',
            kwargs.get('max_bytes', DEFAULT_NAME_PROOF_PAGE_MAX_BYTES)
            + NAME_PROOF_JSONRPC_ENVELOPE_RESERVE)
        return parse_name_value_proof_page(page, SH, cp_height=0, **kwargs)

    def assert_corrupted(self, page, **kwargs):
        with self.assertRaises(RequestCorrupted):
            self.parse(page, **kwargs)

    def test_valid_final_and_nonfinal_pages_are_immutable(self):
        final = self.parse(make_page())
        self.assertIsInstance(final, NameProofPage)
        self.assertEqual((100,), tuple(item['height'] for item in final.updates))
        with self.assertRaises(Exception):
            final.terminal = 'checkpoint'
        nonfinal = make_page(
            updates=[make_entry(100), make_entry(100, RAW_TX_2)],
            complete=False, terminal=None, next_cursor='next')
        parsed = self.parse(nonfinal)
        self.assertFalse(parsed.complete)
        self.assertEqual('next', parsed.next_cursor)

    def test_only_two_empty_page_forms_are_valid(self):
        first_empty = make_page(updates=[])
        self.assertEqual([], list(self.parse(first_empty).updates))
        expiration_empty = make_page(
            cursor='used', updates=[], terminal='expired_gap')
        self.assertEqual([], list(self.parse(expiration_empty, cursor='used').updates))
        invalid = [
            make_page(updates=[], terminal='expired_gap'),
            make_page(updates=[], terminal='checkpoint'),
            make_page(cursor='used', updates=[]),
            make_page(cursor='used', updates=[], terminal='checkpoint'),
            make_page(updates=[], complete=False, terminal=None, next_cursor='next'),
        ]
        for page in invalid:
            with self.subTest(page=page):
                self.assert_corrupted(page, cursor=page['cursor'])

    def test_terminal_and_cursor_invariants(self):
        invalid = [
            make_page(complete=0),
            make_page(terminal='unknown'),
            make_page(next_cursor='next'),
            make_page(complete=False),
            make_page(complete=False, next_cursor='next'),
            make_page(complete=False, terminal=None, next_cursor=''),
            make_page(complete=False, terminal=None, next_cursor=True),
            make_page(complete=False, terminal=None, next_cursor='x' * 4097),
        ]
        for page in invalid:
            with self.subTest(page=page):
                self.assert_corrupted(page)
        self.assert_corrupted(make_page(cursor='wrong'), cursor=None)
        self.assert_corrupted(make_page(next_cursor='x' * 100), max_cursor_bytes=10)

    def test_exact_fields_and_matching_identity(self):
        for key, value in (
                ('version', True), ('version', 2), ('scripthash', '00' * 32),
                ('cp_height', 1), ('cursor', 'unexpected'),
                ('snapshot', {'height': 100}), ('updates', None)):
            page = make_page()
            page[key] = value
            with self.subTest(key=key):
                self.assert_corrupted(page)
        for key in list(make_page()):
            page = make_page()
            del page[key]
            with self.subTest(missing=key):
                self.assert_corrupted(page)
        page = make_page()
        page['extra'] = None
        self.assert_corrupted(page)

    def test_snapshot_and_update_order_bounds(self):
        for snapshot in (
                None, {}, {'height': True, 'block_hash': '33' * 32},
                {'height': 100, 'block_hash': '33'},
                {'height': 99, 'block_hash': '33' * 32},
                {'height': 100, 'block_hash': '33' * 32, 'extra': 0}):
            page = make_page()
            page['snapshot'] = snapshot
            with self.subTest(snapshot=snapshot):
                self.assert_corrupted(page)
        self.assert_corrupted(make_page(updates=[
            make_entry(99), make_entry(100, RAW_TX_2)]))
        self.assert_corrupted(make_page(updates=[
            make_entry(100), make_entry(99)]))
        self.assert_corrupted(make_page(updates=[
            make_entry(100), make_entry(100, RAW_TX_2)]), max_entries=1)

    def test_checkpoint_terminal_requires_checkpoint_header(self):
        self.assert_corrupted(make_page(terminal='checkpoint'))
        entry = make_entry(100)
        entry['header'] = {'header': '00' * 80, 'branch': [], 'root': '00' * 32}
        parsed = self.parse(make_page(terminal='checkpoint', updates=[entry]))
        self.assertEqual('checkpoint', parsed.terminal)

    def test_page_encoded_byte_budget(self):
        with self.assertRaises(RequestCorrupted):
            self.parse(make_page(), max_bytes=1)

    def test_direct_parser_allows_explicit_one_byte_wire_overhead(self):
        page = make_page()
        body_bytes = len(compact_json_bytes(page))
        parsed = self.parse(
            page, max_bytes=body_bytes, wire_bytes=body_bytes + 1,
            max_wire_bytes=body_bytes + 1)
        self.assertEqual(body_bytes, parsed.encoded_bytes)
        self.assertEqual(body_bytes + 1, parsed.wire_bytes)

    def test_received_frame_exact_boundary_padding_and_escapes(self):
        page = make_page(
            complete=False, terminal=None, next_cursor='\u00e9' * 100)
        envelope = {'jsonrpc': '2.0', 'id': 7, 'result': page}
        compact = json.dumps(
            envelope, ensure_ascii=False, separators=(',', ':')).encode() + b'\n'
        escaped = json.dumps(
            envelope, ensure_ascii=True, separators=(',', ':')).encode() + b'\r\n'
        self.assertGreater(len(escaped), len(compact) + 300)
        padded = b' { "jsonrpc" : "2.0", "id" : 7, "result" : '
        padded += json.dumps(page, ensure_ascii=True).encode()
        padded += b' } ' + b' ' * 1000 + b'\n'
        for label, wire in (('escapes and CRLF', escaped), ('whitespace', padded)):
            with self.subTest(label=label):
                response = json.loads(wire)['result']
                parsed = self.parse(
                    response, wire_bytes=len(wire), max_wire_bytes=len(wire))
                self.assertEqual(len(wire), parsed.wire_bytes)
                self.assertLess(parsed.encoded_bytes, parsed.wire_bytes)
                with self.assertRaisesRegex(RequestCorrupted, 'response frame'):
                    self.parse(
                        response, wire_bytes=len(wire), max_wire_bytes=len(wire) - 1)


class TestResponseFrameAccounting(unittest.IsolatedAsyncioTestCase):

    async def test_malformed_frame_does_not_complete_or_charge_request(self):
        from aiorpcx import Request
        connection = ResponseSizeJSONRPCConnection(JSONRPCv2)
        _message, future = connection.send_request(Request('page', []))
        with self.assertRaises(ProtocolError) as caught:
            connection.receive_message(b'{not-json}')
        self.assertEqual(JSONRPC.PARSE_ERROR, caught.exception.code)
        self.assertFalse(future.done())
        self.assertFalse(hasattr(future, 'received_frame_bytes'))
        connection.cancel_pending_requests()

    async def test_sizes_follow_response_futures_not_frame_order(self):
        from aiorpcx import Request
        connection = ResponseSizeJSONRPCConnection(JSONRPCv2)
        _message, first = connection.send_request(Request('first', []))
        _message, second = connection.send_request(Request('second', []))
        notification = b'{"jsonrpc":"2.0","method":"blockchain.headers.subscribe","params":[]}'
        connection.receive_message(notification)
        second_wire = b'{ "jsonrpc" : "2.0", "id" : 1, "result" : "second" } \r'
        first_wire = b'{"jsonrpc":"2.0","id":0,"result":"\\u00e9"}'
        connection.receive_message(second_wire)
        self.assertEqual('second', second.result())
        self.assertEqual(len(second_wire) + 1, second.received_frame_bytes)
        self.assertFalse(first.done())
        connection.receive_message(first_wire)
        self.assertEqual('\u00e9', first.result())
        self.assertEqual(len(first_wire) + 1, first.received_frame_bytes)
        self.assertNotEqual(first.received_frame_bytes, second.received_frame_bytes)

    async def test_oversized_framer_message_never_completes_or_charges_future(self):
        from aiorpcx import Request
        page, _max_bytes = make_exact_body_page()
        envelope = {'jsonrpc': '2.0', 'id': 0, 'result': page}
        frame_limit = response_wire_bytes(page)
        unframed = compact_json_bytes(envelope)
        unframed += b' ' * (frame_limit + 1 - len(unframed))
        self.assertEqual(frame_limit + 1, len(unframed))
        framer = NewlineFramer(max_size=frame_limit)
        connection = ResponseSizeJSONRPCConnection(JSONRPCv2)
        _message, future = connection.send_request(Request('page', []))
        framer.received_bytes(unframed)
        with self.assertRaises(MemoryError):
            await framer.receive_message()
        self.assertFalse(future.done())
        self.assertFalse(hasattr(future, 'received_frame_bytes'))
        connection.cancel_pending_requests()

    async def test_legacy_request_shape_and_opt_in_wire_metadata(self):
        interface = mock.Mock()
        interface.debug = False
        interface.network.debug = False
        session = NotificationSession(mock.Mock(), interface=interface)
        wires = []

        async def respond(message, future, request_count):
            request = json.loads(message)
            wire = json.dumps({
                'jsonrpc': '2.0', 'id': request['id'],
                'result': {'method': request['method']},
            }).encode() + b' '
            wires.append(wire + b'\n')
            session.connection.receive_message(wire)
            return await future

        session._send_concurrent = respond
        legacy = await session.send_request('server.ping')
        self.assertEqual({'method': 'server.ping'}, legacy)
        result, wire_bytes = await session.send_request_with_wire_bytes(
            'blockchain.name.get_value_proof_page', [SH, {}])
        self.assertEqual('blockchain.name.get_value_proof_page', result['method'])
        self.assertEqual(len(wires[1]), wire_bytes)
        self.assertIsInstance(legacy, dict)


class TestNameProofRequest(unittest.IsolatedAsyncioTestCase):

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        # Preserve compatibility with Electrum's older synchronous test cases.
        asyncio.set_event_loop(asyncio.new_event_loop())

    async def test_request_uses_checkpoint_and_actual_negotiated_version(self):
        interface = Interface.__new__(Interface)
        interface.negotiated_version = '1.4.3'
        interface.session = mock.Mock()
        interface.session.send_request = mock.AsyncMock(return_value={SH: [make_entry()]})
        result = await interface.name_get_value_proof(SH)
        self.assertEqual(100, result[0]['height'])
        interface.session.send_request.assert_awaited_once_with(
            'blockchain.name.get_value_proof',
            [SH, constants.net.max_checkpoint()], timeout=None)

    async def test_request_rejects_legacy_interface(self):
        interface = Interface.__new__(Interface)
        interface.negotiated_version = '1.4.2'
        interface.session = mock.Mock()
        interface.session.send_request = mock.AsyncMock()
        with self.assertRaises(RuntimeError):
            await interface.name_get_value_proof(SH)
        interface.session.send_request.assert_not_awaited()

    async def test_page_request_caps_budgets_and_caches_features_per_generation(self):
        interface = Interface.__new__(Interface)
        interface.negotiated_version = '1.4.3'
        interface.generation = 3
        interface.session = mock.Mock()
        set_page_frame_limit(interface)
        calls = []

        async def send_request(method, *args, **kwargs):
            calls.append((method, args, kwargs))
            if method == 'server.features':
                return make_features(default_max_entries=2, hard_max_entries=2)
            return make_page()

        install_page_rpc(interface, send_request)
        result = await interface.name_get_value_proof_page(SH, cp_height=0)
        self.assertEqual('history_end', result.terminal)
        await interface.get_name_proof_page_features()
        self.assertEqual(1, sum(call[0] == 'server.features' for call in calls))
        page_call = next(call for call in calls if call[0].endswith('proof_page'))
        self.assertEqual([SH, {
            'cp_height': 0, 'cursor': None, 'max_entries': 2,
            'max_bytes': DEFAULT_NAME_PROOF_PAGE_MAX_BYTES,
        }], page_call[1][0])
        interface.generation += 1
        await interface.get_name_proof_page_features()
        self.assertEqual(2, sum(call[0] == 'server.features' for call in calls))

    async def test_page_request_uses_frame_derived_result_body_allowance(self):
        mib = 1024 * 1024
        reserve = NAME_PROOF_JSONRPC_ENVELOPE_RESERVE
        default = DEFAULT_NAME_PROOF_PAGE_MAX_BYTES
        cases = (
            ('exact default frame boundary', reserve + default, default, 8 * mib, default),
            ('one byte below boundary', reserve + default - 1, default, 8 * mib, default - 1),
            ('sub-4-MiB configured frame', reserve + 2 * mib, default, 8 * mib, 2 * mib),
            ('caller cap wins', reserve + default, mib, 8 * mib, mib),
            ('advertised cap wins', reserve + default, default, mib, mib),
            ('zero means unlimited framer', 0, default, 8 * mib, default),
        )
        for label, frame_limit, caller_cap, advertised_cap, expected in cases:
            with self.subTest(label=label):
                interface = make_page_interface(frame_limit)
                page_options = []

                async def send_request(method, *args, **kwargs):
                    if method == 'server.features':
                        return make_features(
                            default_max_bytes=min(4_000_000, advertised_cap),
                            hard_max_bytes=advertised_cap)
                    page_options.append(args[0][1])
                    return make_page()

                install_page_rpc(interface, send_request)
                await interface.name_get_value_proof_page(
                    SH, cp_height=0, max_bytes=caller_cap)
                self.assertEqual(expected, page_options[0]['max_bytes'])

    async def test_page_frame_reserve_covers_exact_jsonrpc_envelope_boundary(self):
        reserve = NAME_PROOF_JSONRPC_ENVELOPE_RESERVE
        frame_limit = 64 * 1024
        body_allowance = frame_limit - reserve
        interface = make_page_interface(frame_limit)
        page_options = []

        async def send_request(method, *args, **kwargs):
            if method == 'server.features':
                return make_features()
            page_options.append(args[0][1])
            return make_page()

        install_page_rpc(interface, send_request)
        await interface.name_get_value_proof_page(SH, cp_height=0)
        self.assertEqual(body_allowance, page_options[0]['max_bytes'])

        encode = lambda value: json.dumps(
            value, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        base_size = len(encode({'padding': ''}))
        result = {'padding': 'x' * (body_allowance - base_size)}
        self.assertEqual(body_allowance, len(encode(result)))
        envelope = encode({'jsonrpc': '2.0', 'id': 1, 'result': result})
        envelope_overhead = len(envelope) - body_allowance + 1  # newline
        self.assertLessEqual(envelope_overhead, reserve)

        # Consume the entire conservative reserve with legal JSON whitespace.
        # The resulting wire frame lands exactly on the configured boundary.
        wire = envelope + b' ' * (frame_limit - len(envelope) - 1) + b'\n'
        self.assertEqual(frame_limit, len(wire))
        framer = NewlineFramer(max_size=frame_limit)
        framer.received_bytes(wire[:-1])
        framer.received_bytes(b'\n')
        message = await framer.receive_message()
        self.assertEqual(frame_limit - 1, len(message))
        self.assertEqual(result, json.loads(message)['result'])

        # Independently confirm the configured framer rejects an unframed
        # message one byte beyond max_size; do not alter framer behavior here.
        oversized = NewlineFramer(max_size=frame_limit)
        oversized.received_bytes(b' ' * (frame_limit + 1))
        with self.assertRaises(MemoryError):
            await oversized.receive_message()

    async def test_exact_result_body_compact_and_padded_frames_end_to_end(self):
        reserve = NAME_PROOF_JSONRPC_ENVELOPE_RESERVE
        for pad_to_frame_boundary in (False, True):
            with self.subTest(pad_to_frame_boundary=pad_to_frame_boundary):
                page, max_bytes = make_exact_body_page()
                frame_limit = max_bytes + reserve
                interface, framer = make_real_frame_interface(frame_limit)
                padding = (
                    frame_limit - response_wire_bytes(page)
                    if pad_to_frame_boundary else 0)
                responses = [(page, padding)]
                wires, page_calls = install_real_frame_responses(
                    interface, framer, responses)
                parsed = await interface.name_get_value_proof_page(
                    SH, cp_height=0, max_bytes=max_bytes)
                self.assertEqual(max_bytes, parsed.encoded_bytes)
                self.assertGreater(parsed.wire_bytes, max_bytes)
                self.assertEqual(len(wires[1]), parsed.wire_bytes)
                self.assertEqual(max_bytes, page_calls[0][1]['max_bytes'])
                if pad_to_frame_boundary:
                    self.assertEqual(frame_limit, parsed.wire_bytes)

    async def test_wire_allowance_is_bounded_with_finite_and_unlimited_framers(self):
        reserve = NAME_PROOF_JSONRPC_ENVELOPE_RESERVE
        for mode in ('finite_over', 'unlimited_exact', 'unlimited_over'):
            with self.subTest(mode=mode):
                page, max_bytes = make_exact_body_page()
                allowance = max_bytes + reserve
                frame_limit = allowance + 1 if mode == 'finite_over' else 0
                target_size = allowance + 1 if mode.endswith('over') else allowance
                interface, framer = make_real_frame_interface(frame_limit)
                responses = [(page, target_size - response_wire_bytes(page))]
                wires, page_calls = install_real_frame_responses(
                    interface, framer, responses)
                request = interface.name_get_value_proof_page(
                    SH, cp_height=0, max_bytes=max_bytes)
                if mode.endswith('over'):
                    with self.assertRaisesRegex(
                            RequestCorrupted, 'received-wire allowance'):
                        await request
                else:
                    parsed = await request
                    self.assertEqual(allowance, parsed.wire_bytes)
                self.assertEqual(target_size, len(wires[1]))
                self.assertEqual(max_bytes, page_calls[0][1]['max_bytes'])

    async def test_oversized_later_page_stops_before_next_request(self):
        from electrum.network import Network
        first = make_page(complete=False, terminal=None, next_cursor='second')
        second, max_bytes = make_exact_body_page(
            cursor='second', updates=[make_entry(99, RAW_TX_2)])
        third = make_page(
            cursor=second['next_cursor'], updates=[make_entry(98)])
        reserve = NAME_PROOF_JSONRPC_ENVELOPE_RESERVE
        frame_limit = max_bytes + reserve + 1
        interface, framer = make_real_frame_interface(frame_limit)
        responses = [
            (first, 0),
            (second, frame_limit - response_wire_bytes(second)),
            (third, 0),
        ]
        wires, page_calls = install_real_frame_responses(
            interface, framer, responses)
        network = Network.__new__(Network)
        network.interface = interface
        with self.assertRaisesRegex(RequestCorrupted, 'received-wire allowance'):
            await network.name_get_value_proof_complete(
                SH, cp_height=0, max_bytes=max_bytes)
        self.assertEqual([None, 'second'], [
            call[1]['cursor'] for call in page_calls])
        self.assertEqual(frame_limit, len(wires[2]))
        self.assertEqual(1, len(responses))
        self.assertIs(third, responses[0][0])

    async def test_page_request_rejects_frame_limits_at_or_below_reserve(self):
        reserve = NAME_PROOF_JSONRPC_ENVELOPE_RESERVE
        for frame_limit in (-1, 1, reserve - 1, reserve):
            with self.subTest(frame_limit=frame_limit):
                interface = make_page_interface(frame_limit)
                interface.session.send_request = mock.AsyncMock(
                    return_value=make_features())
                with self.assertRaisesRegex(ValueError, 'NewlineFramer'):
                    await interface.name_get_value_proof_page(SH, cp_height=0)
                interface.session.send_request.assert_not_awaited()

    async def test_only_first_page_method_not_found_marks_generation_unsupported(self):
        interface = Interface.__new__(Interface)
        interface.negotiated_version = '1.4.3'
        interface.generation = 7
        interface.session = mock.Mock()
        set_page_frame_limit(interface)

        async def send_request(method, *args, **kwargs):
            if method == 'server.features':
                return make_features()
            raise RPCError(JSONRPC.METHOD_NOT_FOUND, 'unknown method')

        install_page_rpc(interface, send_request)
        with self.assertRaises(NameProofPageMethodNotFound):
            await interface.name_get_value_proof_page(SH, cp_height=0)
        self.assertIsNone(await interface.get_name_proof_page_features())
        interface._name_proof_page_unsupported_generation = None
        with self.assertRaises(RPCError):
            await interface.name_get_value_proof_page(SH, cp_height=0, cursor='next')
        self.assertIsNone(interface._name_proof_page_unsupported_generation)

    async def test_missing_page_capability_is_explicit(self):
        interface = Interface.__new__(Interface)
        interface.negotiated_version = '1.4.3'
        interface.session = mock.Mock()
        set_page_frame_limit(interface)
        interface.session.send_request = mock.AsyncMock(return_value={})
        with self.assertRaises(NameProofPageUnsupported):
            await interface.name_get_value_proof_page(SH, cp_height=0)

    async def test_checkpoint_chunk_accepts_full_auxpow_serialization(self):
        # ElectrumX 1.4.3 can return full AuxPoW headers even with a nonzero
        # checkpoint.  The authenticated chunk verifier must strip and verify
        # them instead of rejecting the response solely for exceeding 80*count.
        interface = Interface.__new__(Interface)
        interface.logger = mock.Mock()
        interface._requested_chunks = set()
        interface.session = mock.Mock()
        interface.session.send_request = mock.AsyncMock(return_value={
            'count': 1, 'max': 2016, 'hex': namecoin_header_37174,
        })
        interface.blockchain = mock.Mock()
        interface.blockchain.connect_chunk.return_value = True
        height = 18 * 2016
        result = await interface.request_chunk(height, height)
        self.assertEqual((True, 1), result)
        interface.blockchain.connect_chunk.assert_called_once_with(
            18, namecoin_header_37174,
            allow_checkpoint_auxpow=True, expected_count=1)


if __name__ == '__main__':
    unittest.main()

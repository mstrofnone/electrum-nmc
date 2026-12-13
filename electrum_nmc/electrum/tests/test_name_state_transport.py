import copy
import json
import unittest
from unittest import mock

from aiorpcx import NewlineFramer
from aiorpcx.jsonrpc import JSONRPC, RPCError

from electrum.interface import (
    MAX_NAME_STATE_RESPONSE_BYTES, NAME_PROOF_PAGE_FEATURE, NAME_STATE_PROOF_FEATURE, Interface,
    NameStateProofFeatures, RequestCorrupted,
    parse_name_state_proof_features, parse_name_state_proof_response)
from electrum.name_state_spv import (
    MAX_NAME_STATE_COINBASE_BYTES, MAX_NAME_STATE_PROOF_BYTES,
    NameStateNonCanonical, NameStatePreactivation, NameStateResourceLimit,
    NameStateUnavailable, NameStateUnsupported)

from .name_state_test_utils import make_anchor, make_record


NAME = b'd/example'


def features(**changes):
    capability = {
        'version': 1,
        'proof_format': 'nmc-radix-v1',
        'max_proof_bytes': MAX_NAME_STATE_PROOF_BYTES,
    }
    capability.update(changes)
    return {NAME_STATE_PROOF_FEATURE: capability}


def response():
    return make_anchor({NAME: make_record()}, NAME)['response']


def wire_bytes(value):
    return len(json.dumps({
        'jsonrpc': '2.0', 'id': 0, 'result': value,
    }, separators=(',', ':')).encode()) + 1


def parse(value, **kwargs):
    kwargs.setdefault('requested_commitment_hash', None)
    kwargs.setdefault('max_proof_bytes', MAX_NAME_STATE_PROOF_BYTES)
    kwargs.setdefault('wire_bytes', wire_bytes(value))
    kwargs.setdefault('max_wire_bytes', MAX_NAME_STATE_RESPONSE_BYTES + 1024)
    return parse_name_state_proof_response(value, NAME.hex(), **kwargs)


def make_interface(capability='default'):
    interface = Interface.__new__(Interface)
    interface.negotiated_version = '1.4.3'
    interface.generation = 4
    interface.session = mock.Mock()
    interface.session.default_framer.return_value = NewlineFramer(max_size=0)
    interface.server_features = None
    interface._features_generation = None
    interface._name_state_proof_features = None
    interface._name_proof_page_features = None
    server_features = (features() if capability == 'default'
                       else {} if capability is None else features(**capability))
    interface.session.send_request = mock.AsyncMock(return_value=server_features)
    return interface


class TestNameStateFeatures(unittest.TestCase):
    def test_valid_and_independent_absence(self):
        capability = parse_name_state_proof_features(features())
        self.assertEqual(NameStateProofFeatures(
            1, 'nmc-radix-v1', MAX_NAME_STATE_PROOF_BYTES), capability)
        self.assertIsNone(parse_name_state_proof_features({'other': {}}))

    def test_malformed_capabilities(self):
        invalid = [None, [], {NAME_STATE_PROOF_FEATURE: None}]
        for key in ('version', 'proof_format', 'max_proof_bytes'):
            value = features()
            del value[NAME_STATE_PROOF_FEATURE][key]
            invalid.append(value)
        invalid.extend([
            features(version=True), features(version=2),
            features(proof_format='other'), features(proof_format=1),
            features(max_proof_bytes=True), features(max_proof_bytes=0),
            features(max_proof_bytes=MAX_NAME_STATE_PROOF_BYTES + 1),
        ])
        extra = features()
        extra[NAME_STATE_PROOF_FEATURE]['root'] = '00' * 32
        invalid.append(extra)
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(RequestCorrupted):
                parse_name_state_proof_features(value)


class TestNameStateResponseParser(unittest.TestCase):
    def test_valid_response_and_pinned_hash(self):
        value = response()
        parsed = parse(value, requested_commitment_hash=value['commitment']['block_hash'])
        self.assertEqual(NAME, parsed.name)
        self.assertEqual(100, parsed.state_height)
        self.assertEqual(101, parsed.commitment_height)
        self.assertEqual(bytes.fromhex(value['proof']['bytes']), parsed.proof)

    def test_exact_envelope_and_nested_fields(self):
        mutations = []
        value = response(); value['root'] = '00' * 32; mutations.append(value)
        value = response(); del value['version']; mutations.append(value)
        value = response(); value['state']['status'] = 'active'; mutations.append(value)
        value = response(); value['commitment']['tx_merkle']['txid'] = '00' * 32; mutations.append(value)
        value = response(); value['proof']['included'] = True; mutations.append(value)
        for value in mutations:
            with self.subTest(value=value), self.assertRaises(RequestCorrupted):
                parse(value)

    def test_wrong_name_heights_hash_and_merkle_position(self):
        value = response(); value['name_hex'] = b'd/other'.hex()
        wrong_name = value
        value = response(); value['state']['height'] = 99
        bad_heights = value
        value = response(); value['commitment']['block_hash'] = 'AA' * 32
        bad_hash = value
        value = response(); value['commitment']['tx_merkle']['pos'] = 1
        bad_pos = value
        for value in (wrong_name, bad_heights, bad_hash, bad_pos):
            with self.subTest(value=value), self.assertRaises(RequestCorrupted):
                parse(value)
        value = response()
        with self.assertRaises(NameStateNonCanonical):
            parse(value, requested_commitment_hash='11' * 32)

    def test_canonical_hex_and_resource_limits(self):
        value = response(); value['proof']['bytes'] = 'AA'
        with self.assertRaises(RequestCorrupted):
            parse(value)
        value = response(); value['commitment']['coinbase'] = 1
        with self.assertRaises(NameStateResourceLimit):
            parse(value)
        value = response(); value['proof']['bytes'] = 1
        with self.assertRaises(NameStateResourceLimit):
            parse(value)
        value = response()
        with self.assertRaises(NameStateResourceLimit):
            parse(value, max_proof_bytes=len(bytes.fromhex(value['proof']['bytes'])) - 1)
        with self.assertRaises(NameStateResourceLimit):
            parse(value, wire_bytes=MAX_NAME_STATE_RESPONSE_BYTES + 1025)


class TestNameStateInterface(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def tearDownClass(cls):
        import asyncio
        asyncio.set_event_loop(asyncio.new_event_loop())

    async def test_pinned_rpc_and_feature_cache(self):
        interface = make_interface()
        value = response()
        interface.session.send_request_with_wire_bytes = mock.AsyncMock(
            return_value=(value, wire_bytes(value)))
        parsed = await interface.name_get_state_proof(NAME.hex())
        self.assertEqual(NAME, parsed.name)
        await interface.name_get_state_proof(NAME.hex())
        self.assertEqual(1, interface.session.send_request.await_count)
        calls = interface.session.send_request_with_wire_bytes.await_args_list
        self.assertEqual([
            ('blockchain.name.get_state_proof', [NAME.hex(), None]),
            ('blockchain.name.get_state_proof', [NAME.hex(), None]),
        ], [(call.args[0], call.args[1]) for call in calls])

    async def test_missing_capability_and_old_protocol_never_call_rpc(self):
        old_protocol = make_interface()
        old_protocol.negotiated_version = '1.4.2'
        for interface in (old_protocol, make_interface(None)):
            interface.session.send_request_with_wire_bytes = mock.AsyncMock()
            with self.assertRaises(NameStateUnsupported):
                await interface.name_get_state_proof(NAME.hex())
            interface.session.send_request_with_wire_bytes.assert_not_awaited()

    async def test_non_dict_features_fail_closed(self):
        interface = make_interface()
        interface.session.send_request.return_value = None
        with self.assertRaises(RequestCorrupted):
            await interface.get_name_state_proof_features()

    async def test_malformed_legacy_capability_does_not_block_state_capability(self):
        interface = make_interface()
        interface.session.send_request.return_value = {
            NAME_STATE_PROOF_FEATURE: features()[NAME_STATE_PROOF_FEATURE],
            NAME_PROOF_PAGE_FEATURE: {'version': 1},
        }
        capability = await interface.get_name_state_proof_features()
        self.assertEqual(1, capability.version)
        with self.assertRaises(RequestCorrupted):
            await interface.get_name_proof_page_features()

    async def test_generation_change_refetches_features(self):
        interface = make_interface()
        await interface.get_name_state_proof_features()
        interface.generation += 1
        interface._name_state_proof_features = None
        await interface.get_name_state_proof_features()
        self.assertEqual(2, interface.session.send_request.await_count)

    async def test_typed_errors_do_not_become_absence_or_fallback(self):
        cases = [
            (RPCError(JSONRPC.METHOD_NOT_FOUND, 'unknown method'), NameStateUnsupported),
            (RPCError(-32050, 'state_proof_unsupported'), NameStateUnsupported),
            (RPCError(-32051, 'state_proof_preactivation'), NameStatePreactivation),
            (RPCError(-32052, 'state_proof_reorg'), NameStateNonCanonical),
            (RPCError(-32053, 'state_proof_unavailable'), NameStateUnavailable),
            (RPCError(-32055, 'state_proof_resource_limit'), NameStateResourceLimit),
        ]
        for error, expected in cases:
            with self.subTest(error=error.message):
                interface = make_interface()
                interface.session.send_request_with_wire_bytes = mock.AsyncMock(side_effect=error)
                with self.assertRaises(expected):
                    await interface.name_get_state_proof(NAME.hex())

    async def test_caller_cancellation_propagates(self):
        import asyncio
        interface = make_interface()
        started = asyncio.Event()
        async def wait_forever(*args, **kwargs):
            started.set()
            await asyncio.Event().wait()
        interface.session.send_request_with_wire_bytes = wait_forever
        task = asyncio.create_task(interface.name_get_state_proof(NAME.hex()))
        await started.wait()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

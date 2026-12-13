import asyncio
import copy
import unittest
from unittest import mock

from electrum import constants
from electrum.blockchain import hash_header
from electrum.commands import Commands
from electrum.name_state_spv import (
    AbsentNameState, ActiveNameState, NameStateInterfaceChanged,
    NameStateMissingHeader, NameStateNonCanonical, NameStateStale,
    NameStateTimeout, NameStateUnsupported)
from electrum.network import Network

from .name_state_test_utils import (
    as_proof_object, make_anchor, make_header, make_record)


NAME = b'd/example'


class FakeChain:
    def __init__(self, anchor, tip_height=None):
        self.headers = {
            anchor['state_header']['block_height']: anchor['state_header'],
            anchor['commitment_header']['block_height']: anchor['commitment_header'],
        }
        self.tip_height = (anchor['commitment_header']['block_height']
                           if tip_height is None else tip_height)
        if self.tip_height > anchor['commitment_header']['block_height']:
            previous = anchor['commitment_header']
            for height in range(anchor['commitment_header']['block_height'] + 1,
                                self.tip_height + 1):
                header = make_header(height, hash_header(previous), '44' * 32)
                self.headers[height] = header
                previous = header

    def height(self):
        return self.tip_height

    def get_hash(self, height):
        return hash_header(self.headers[height])

    def read_header(self, height):
        return self.headers.get(height)

    def check_header(self, header):
        height = header['block_height']
        return height in self.headers and hash_header(header) == self.get_hash(height)


class FakeInterface:
    def __init__(self, chain, proof=None, error=None, on_call=None):
        self.blockchain = chain
        self.proof = proof
        self.error = error
        self.on_call = on_call
        self.generation = 7
        self.got_disconnected = asyncio.Event()
        self.calls = []

    async def name_get_state_proof(self, name_hex, commitment_hash, **kwargs):
        self.calls.append((name_hex, commitment_hash, kwargs))
        if self.on_call is not None:
            result = self.on_call()
            if asyncio.iscoroutine(result):
                await result
        if self.error is not None:
            raise self.error
        if asyncio.iscoroutine(self.proof):
            return await self.proof
        return self.proof


def make_network(anchor, tip_height=None, error=None, on_call=None):
    chain = FakeChain(anchor, tip_height)
    iface = FakeInterface(chain, as_proof_object(anchor['response']), error, on_call)
    network = Network.__new__(Network)
    network.interface = iface
    network._blockchain = chain
    network.bhi_lock = asyncio.Lock()
    network.config = mock.Mock()
    network.config.get.return_value = None
    return network, iface, chain


def active_result(anchor, *, historical=False, tip_height=101, tip_hash=None):
    if tip_hash is None:
        tip_hash = anchor['response']['commitment']['block_hash']
    response = anchor['response']
    return ActiveNameState(
        state_height=response['state']['height'],
        state_hash=response['state']['block_hash'],
        commitment_height=response['commitment']['height'],
        commitment_hash=response['commitment']['block_hash'],
        value=b'current-value', txid='11' * 32, vout=7, update_height=90,
        owner_script=b'\x51', outpoint=bytes(36), commitment_version=1,
        historical=historical, local_tip_height=tip_height, local_tip_hash=tip_hash)


def absent_result(anchor):
    response = anchor['response']
    return AbsentNameState(
        state_height=response['state']['height'],
        state_hash=response['state']['block_hash'],
        commitment_height=response['commitment']['height'],
        commitment_hash=response['commitment']['block_hash'],
        commitment_version=1, local_tip_height=101,
        local_tip_hash=response['commitment']['block_hash'])


class TestNameStateNetwork(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        constants.set_regtest()

    @classmethod
    def tearDownClass(cls):
        constants.set_mainnet()
        asyncio.set_event_loop(asyncio.new_event_loop())

    def anchor(self, records=None):
        return make_anchor({NAME: make_record()} if records is None else records, NAME)

    async def test_current_active_and_absent_results(self):
        for records, expected in ((None, ActiveNameState), ({}, AbsentNameState)):
            with self.subTest(expected=expected.__name__):
                anchor = self.anchor(records)
                network, iface, unused = make_network(anchor)
                result = await network.name_get_state_proof(NAME, activation_height=1)
                self.assertIsInstance(result, expected)
                self.assertFalse(result.historical)
                self.assertEqual(101, result.local_tip_height)
                self.assertEqual(anchor['response']['commitment']['block_hash'],
                                 result.local_tip_hash)
                self.assertEqual([(NAME.hex(), None)], [
                    call[:2] for call in iface.calls])

    async def test_current_rejects_older_valid_proof(self):
        anchor = self.anchor()
        network, iface, unused = make_network(anchor, tip_height=102)
        with self.assertRaises(NameStateStale):
            await network.name_get_state_proof(NAME, activation_height=1)
        self.assertEqual(1, len(iface.calls))

    async def test_historical_requires_pin_and_is_labeled(self):
        anchor = self.anchor()
        network, iface, chain = make_network(anchor, tip_height=102)
        commitment_hash = anchor['response']['commitment']['block_hash']
        result = await network.name_get_state_proof(
            NAME, commitment_block_hash=commitment_hash,
            require_current=False, activation_height=1)
        self.assertTrue(result.historical)
        self.assertEqual(102, result.local_tip_height)
        self.assertEqual(chain.get_hash(102), result.local_tip_hash)
        self.assertEqual(commitment_hash, iface.calls[0][1])
        with self.assertRaises(ValueError):
            await network.name_get_state_proof(
                NAME, require_current=False, activation_height=1)

    async def test_missing_local_header_is_not_absence(self):
        anchor = self.anchor()
        network, unused_iface, chain = make_network(anchor)
        del chain.headers[100]
        with self.assertRaises(NameStateMissingHeader) as caught:
            await network.name_get_state_proof(NAME, activation_height=1)
        self.assertEqual(100, caught.exception.height)

    async def test_noncanonical_header_is_rejected(self):
        anchor = self.anchor()
        network, unused_iface, chain = make_network(anchor)
        chain.check_header = lambda header: False
        with self.assertRaises(NameStateNonCanonical):
            await network.name_get_state_proof(NAME, activation_height=1)

    async def test_interface_change_has_no_failover(self):
        anchor = self.anchor()
        holder = {}
        replacement_anchor = self.anchor()
        replacement = FakeInterface(FakeChain(replacement_anchor),
                                    as_proof_object(replacement_anchor['response']))
        def change_interface():
            holder['network'].interface = replacement
        network, iface, unused = make_network(anchor, on_call=change_interface)
        holder['network'] = network
        with self.assertRaises(NameStateInterfaceChanged):
            await network.name_get_state_proof(NAME, activation_height=1)
        self.assertEqual(1, len(iface.calls))
        self.assertEqual([], replacement.calls)

    async def test_chain_change_midway_is_rejected(self):
        anchor = self.anchor()
        other_anchor = self.anchor()
        other_chain = FakeChain(other_anchor)
        holder = {}
        def change_chain():
            holder['network'].interface.blockchain = other_chain
            holder['network']._blockchain = other_chain
        network, unused_iface, unused_chain = make_network(anchor, on_call=change_chain)
        holder['network'] = network
        with self.assertRaises(NameStateNonCanonical):
            await network.name_get_state_proof(NAME, activation_height=1)

    async def test_server_error_does_not_call_legacy_or_replacement(self):
        anchor = self.anchor()
        network, iface, unused = make_network(
            anchor, error=NameStateUnsupported('unsupported'))
        replacement = FakeInterface(FakeChain(anchor), as_proof_object(anchor['response']))
        network.name_get_value_proof = mock.AsyncMock()
        network.name_get_value_proof_complete = mock.AsyncMock()
        with self.assertRaises(NameStateUnsupported):
            await network.name_get_state_proof(NAME, activation_height=1)
        network.name_get_value_proof.assert_not_awaited()
        network.name_get_value_proof_complete.assert_not_awaited()
        self.assertEqual([], replacement.calls)

    async def test_timeout_cancels_request(self):
        anchor = self.anchor()
        cancelled = asyncio.Event()
        async def wait_forever():
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()
        network, unused_iface, unused_chain = make_network(anchor)
        network.interface.proof = wait_forever()
        with self.assertRaises(NameStateTimeout):
            await network.name_get_state_proof(NAME, activation_height=1, timeout=0.001)
        self.assertTrue(cancelled.is_set())

    async def test_cancellation_propagates(self):
        anchor = self.anchor()
        started = asyncio.Event()
        async def wait_forever():
            started.set()
            await asyncio.Event().wait()
        network, unused_iface, unused_chain = make_network(anchor)
        network.interface.proof = wait_forever()
        task = asyncio.create_task(network.name_get_state_proof(NAME, activation_height=1))
        await started.wait()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

    async def test_activation_is_required(self):
        anchor = self.anchor()
        network, iface, unused = make_network(anchor)
        with self.assertRaises(NameStateUnsupported):
            await network.name_get_state_proof(NAME)
        self.assertEqual([], iface.calls)


class TestVerifiedNameCommand(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def tearDownClass(cls):
        asyncio.set_event_loop(asyncio.new_event_loop())

    def commands(self, result):
        commands = Commands.__new__(Commands)
        commands.daemon = None
        commands.network = mock.Mock()
        commands.network.name_get_state_proof = mock.AsyncMock(return_value=result)
        return commands

    async def test_active_result_has_both_heights_and_hashes(self):
        anchor = make_anchor({NAME: make_record()}, NAME)
        commands = self.commands(active_result(anchor))
        result = await commands.name_show_verified('d/example')
        self.assertEqual('active', result['status'])
        self.assertEqual(100, result['state_height'])
        self.assertEqual(101, result['commitment_height'])
        self.assertEqual(anchor['response']['state']['block_hash'], result['state_hash'])
        self.assertEqual(anchor['response']['commitment']['block_hash'],
                         result['commitment_hash'])
        self.assertEqual('current-value', result['value'])
        commands.network.name_get_state_proof.assert_awaited_once_with(
            NAME, commitment_block_hash=None, require_current=True, timeout=30)

    async def test_absence_is_successful_data(self):
        anchor = make_anchor({}, NAME)
        commands = self.commands(absent_result(anchor))
        result = await commands.name_show_verified('d/example')
        self.assertEqual('absent', result['status'])
        self.assertIsNone(result['value'])
        self.assertEqual(100, result['state_height'])
        self.assertNotIn('height', result)

    async def test_name_show_opt_in_does_not_use_legacy(self):
        anchor = make_anchor({}, NAME)
        commands = self.commands(absent_result(anchor))
        commands.network.get_history_for_scripthash = mock.AsyncMock()
        result = await commands.name_show('d/example', require_consensus_proof=True)
        self.assertEqual('absent', result['status'])
        commands.network.get_history_for_scripthash.assert_not_awaited()

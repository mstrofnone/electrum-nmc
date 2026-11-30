import asyncio
import copy
import unittest
from unittest import mock

from electrum import constants
from electrum.interface import (GracefulDisconnect, Interface, RequestCorrupted,
                                parse_name_value_proof,
                                validate_server_version_response)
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

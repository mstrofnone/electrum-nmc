import unittest

from electrum.interface import GracefulDisconnect, validate_server_version_response
from electrum.network import filter_version
from electrum import version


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


if __name__ == '__main__':
    unittest.main()

import unittest

from windows_pairing_identity import build_pairing_self_info, parse_mac, select_pairing_macs


class WindowsPairingIdentityTests(unittest.TestCase):
    def test_uses_primary_ethernet_and_distinct_wifi_address(self):
        result = select_pairing_macs([
            {'kind': 'Ethernet', 'description': 'Hyper-V Virtual Ethernet Adapter',
             'up': True, 'gateway': True, 'mac': '02-00-00-00-00-01'},
            {'kind': 'Wireless80211', 'description': 'Intel Wi-Fi Adapter',
             'up': False, 'gateway': False, 'mac': '02-00-00-00-00-02'},
            {'kind': 'Wireless80211', 'description': 'Microsoft Wi-Fi Direct Virtual Adapter',
             'up': True, 'gateway': False, 'mac': '02-00-00-00-00-03'},
        ])
        self.assertEqual(result, {
            'mac': bytes.fromhex('020000000001'),
            'wifiMAC': bytes.fromhex('020000000002'),
        })

    def test_wifi_is_primary_fallback_when_ethernet_is_unavailable(self):
        result = select_pairing_macs([
            {'kind': 'Wireless80211', 'description': 'Intel Wi-Fi Adapter',
             'up': True, 'gateway': True, 'mac': '02:00:00:00:00:02'},
        ])
        self.assertEqual(result, {
            'mac': bytes.fromhex('020000000002'),
            'wifiMAC': bytes.fromhex('020000000002'),
        })

    def test_active_wifi_route_wins_over_virtual_ethernet_without_gateways(self):
        adapters = [
            {'kind': 'Ethernet', 'up': True, 'gateway': False, 'mac': '020000000001'},
            {'kind': 'Ethernet', 'up': True, 'gateway': False, 'mac': '020000000002'},
            {'kind': 'Wireless80211', 'up': False, 'gateway': False, 'mac': '020000000003'},
            {'kind': 'Wireless80211', 'up': True, 'gateway': True, 'mac': '020000000004'},
        ]
        result = select_pairing_macs(adapters)
        self.assertEqual(result['mac'], bytes.fromhex('020000000004'))
        self.assertEqual(result['wifiMAC'], result['mac'])
        adapters[3]['gateway'] = False
        with self.assertRaisesRegex(ValueError, 'Ambiguous Ethernet'):
            select_pairing_macs(adapters)

    def test_ambiguous_primary_routes_fail_closed(self):
        adapters = [
            {'kind': 'Ethernet', 'description': 'Adapter A', 'up': True,
             'gateway': True, 'mac': '02-00-00-00-00-01'},
            {'kind': 'Ethernet', 'description': 'Adapter B', 'up': True,
             'gateway': True, 'mac': '02-00-00-00-00-02'},
        ]
        with self.assertRaisesRegex(ValueError, 'Ambiguous'):
            select_pairing_macs(adapters)

    def test_rejects_non_unicast_or_wrong_length_addresses(self):
        for value in ('01-00-00-00-00-01', '00-00-00-00-00-00', '02-00-00'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_mac(value)

    def test_native_self_info_is_normalized_and_exact(self):
        self.assertEqual(build_pairing_self_info('host', {
            'mac': bytes.fromhex('020000000001'),
            'wifiMAC': bytes.fromhex('020000000002'),
        }), {'name': 'host', 'mac': '020000000001', 'wifiMAC': '020000000002'})
        for name in ('', 'bad\nname', 'x' * 129):
            with self.subTest(name=name), self.assertRaises(ValueError):
                build_pairing_self_info(name, {'mac': bytes.fromhex('020000000001')})


if __name__ == '__main__':
    unittest.main()

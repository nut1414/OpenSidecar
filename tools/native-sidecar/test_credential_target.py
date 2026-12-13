import hashlib
import unittest
from credential_target_probe import measured_target


class TargetTests(unittest.TestCase):
    def devices(self, serial='00008027-0011223344556677'):
        return [{'Properties': {'ConnectionType': 'USB', 'ProductID': 0x12ab, 'SerialNumber': serial}}]

    def test_matches_same_udid_formatting_and_preserves_exact_hashes(self):
        instance = 'USB\\VID_05AC&PID_12AB\\000080270011223344556677'
        result = measured_target(instance, self.devices())
        self.assertEqual(result['instance_hash'], hashlib.sha256(instance.encode()).hexdigest())
        self.assertEqual(result['usb_binding'], hashlib.sha256(b'00008027-0011223344556677').hexdigest())
        self.assertNotIn('SerialNumber', result)

    def test_different_device_same_pid_and_ambiguous_inventory_rejected(self):
        instance = 'USB\\VID_05AC&PID_12AB\\000080270011223344556677'
        for devices in (self.devices('00008027-0011223344556678'), [], self.devices()*2):
            with self.assertRaises(ValueError): measured_target(instance, devices)

    def test_non_usb_child_wrong_pid_and_malformed_identifier_rejected(self):
        instance = 'USB\\VID_05AC&PID_12AB\\000080270011223344556677'
        for candidate in (instance.replace('12AB', '12AC'), instance.replace('12AB', '12AB&MI_01'), None):
            with self.assertRaises(ValueError): measured_target(candidate, self.devices())
        for serial in ('private-name', None, 'g'*24):
            with self.assertRaises(ValueError): measured_target(instance, self.devices(serial))

import unittest

from companion_auth import unpack_tlv
from companion_public_pairing_probe import public_setup_frame, public_wire, PublicPasswordInput, OBSERVATION_SECONDS
from ncm_ipv6_probe import run
from opack_inspect import decode
try:
    import srptools  # noqa: F401
    from rp_srp_proof import SrpProof
except ModuleNotFoundError:
    raise unittest.SkipTest('srptools is optional; install it to run the RemotePairing SRP tests')


class PublicPairingTests(unittest.TestCase):
    def test_start_matches_native_public_envelope(self):
        frame = public_setup_frame()
        message = decode(frame[4:])
        self.assertEqual(frame[0], 3)
        self.assertEqual(message['_x'], 1)
        self.assertNotIn('_pwTy', message)
        self.assertNotIn('_auTy', message)
        self.assertEqual(unpack_tlv(message['_pd']), {0: b'\x00', 6: b'\x01'})

    def test_next_messages_keep_native_public_envelope(self):
        frame = public_wire({6: b'\x03', 3: b'p' * 384, 4: b'm' * 64}, 2)
        message = decode(frame[4:])
        self.assertEqual(frame[0], 4)
        self.assertEqual(message['_x'], 2)
        self.assertNotIn('_pwTy', message)
        self.assertNotIn('_auTy', message)
        self.assertEqual(unpack_tlv(message['_pd'])[6], b'\x03')

    def test_firmware_password_is_supplied_once(self):
        source = PublicPasswordInput()
        self.assertEqual(source.input_kind, 'public_profile_password')
        self.assertEqual(source.poll(), 'public')
        self.assertIsNone(source.poll())

    def test_firmware_password_is_accepted_by_srp_client(self):
        client = SrpProof(password='public', private=b'\x01' * 32)
        self.assertEqual(client.state, 'new')
        client.discard()

    def test_hardware_observation_budget_is_supported(self):
        # The shared runner rejects values above 30 unless waiting for a human PIN.
        self.assertEqual(OBSERVATION_SECONDS, 30)
        with self.assertRaises(ValueError):
            run(None, None, seconds=31)


if __name__ == '__main__':
    unittest.main()

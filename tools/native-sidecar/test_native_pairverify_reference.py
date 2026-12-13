"""Independent synthetic peer for the production C++ Pair-Verify client.

Run with --native-exe PATH after scripts/test-native-companion-srp.ps1.
Uses no project crypto, TLV, OPACK, or Pair-Verify helpers; no device access.
RFC 8032 public test seed only. Pipe payloads are never printed by this runner.
This checks the ordinary profile, not Apple's selection of that profile.
"""
import argparse
from pathlib import Path
import queue
import subprocess
import threading
import unittest

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

EXE = None
SEED = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
HOST, PEER = b'reference-host', b'reference-peer'


def public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def tlv(fields):
    # All reference fields are deliberately shorter than a fragmentation boundary.
    return b''.join(bytes((tag, len(value))) + value for tag, value in fields.items())


def fields(data):
    result = {}
    while data:
        if len(data) < 2 or data[0] in result or data[1] > len(data) - 2:
            raise ValueError('Invalid reference TLV shape')
        tag, length = data[:2]
        result[tag], data = data[2:2 + length], data[2 + length:]
    return result


def response(pairing):
    # Fixed dictionary {_pd: data, _x: 0}; length prefix is big endian,
    # OPACK data length is little endian. No production serializer involved.
    payload = b'\xe2\x43_pd\x92' + len(pairing).to_bytes(2, 'little') + pairing + b'\x42_x\x08'
    return b'\x06' + len(payload).to_bytes(3, 'big') + payload


def request(line, kind):
    data = bytes.fromhex(line)
    if data[0] != kind or int.from_bytes(data[1:4], 'big') != len(data) - 4:
        raise ValueError('Invalid native frame header')
    count, offset, result = data[4] - 0xe0, 5, {}
    if count not in (2, 3):
        raise ValueError('Unexpected dictionary')
    for _ in range(count):
        length = data[offset] - 0x40
        if not 0 <= length <= 32:
            raise ValueError('Unexpected key encoding')
        offset += 1
        key = data[offset:offset + length].decode('ascii')
        offset += length
        tag = data[offset]
        offset += 1
        if 8 <= tag <= 47:
            value = tag - 8
        else:
            if 0x70 <= tag <= 0x90:
                length = tag - 0x70
            elif tag in (0x91, 0x92):
                width = tag - 0x90
                length = int.from_bytes(data[offset:offset + width], 'little')
                offset += width
            else:
                raise ValueError('Unexpected value encoding')
            value = data[offset:offset + length]
            if len(value) != length:
                raise ValueError('Truncated value')
            offset += length
        if key in result:
            raise ValueError('Duplicate key')
        result[key] = value
    if offset != len(data):
        raise ValueError('Trailing frame data')
    return result


@unittest.skipUnless(EXE, 'Run explicitly with --native-exe; no implicit build or hardware access')
class NativeReferenceTests(unittest.TestCase):
    def run_exchange(self, auth, failure=None, profile='ordinary', omit=False, callback=False):
        process = subprocess.Popen([str(EXE), '--pairverify-reference', str(auth), profile] + (['callback-flags1'] if callback else ['omit'] if omit else []),
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, text=True)
        lines = queue.Queue()
        def pump():
            for line in process.stdout:
                lines.put(line.strip())
        reader = threading.Thread(target=pump, daemon=True)
        reader.start()
        def read():
            return lines.get(timeout=15)
        def send(data):
            process.stdin.write(data.hex() + '\n')
            process.stdin.flush()
        try:
            m1 = request(read(), 5)
            self.assertEqual(set(m1), {'_pd', '_x'} if omit else {'_pd', '_x', '_auTy'})
            self.assertEqual(m1['_x'], 0)
            if not omit: self.assertEqual(m1['_auTy'], auth)
            first = fields(m1['_pd'])
            self.assertEqual(set(first), {6, 3, 25} if callback else {6, 3})
            if callback: self.assertEqual(first[25], b'\x01')
            self.assertEqual(first[6], b'\x01')
            ctrl = first[3]
            server = x25519.X25519PrivateKey.from_private_bytes(bytes(range(32)))
            acc = public(server)
            secret = server.exchange(x25519.X25519PublicKey.from_public_bytes(ctrl))
            cipher = ChaCha20Poly1305(HKDF(algorithm=hashes.SHA512(), length=32,
                salt=b'Pair-Verify-Encrypt-Salt', info=b'Pair-Verify-Encrypt-Info').derive(secret))
            signer = ed25519.Ed25519PrivateKey.from_private_bytes(SEED)
            peer = b'changed-peer' if failure in ('rotated-peer', 'peer-id-tampered') else PEER
            signed_peer = PEER if failure == 'peer-id-tampered' else peer
            signing = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32))) if failure == 'peer-key' else signer
            signed_message = acc + signed_peer + ctrl
            if failure == 'two-ephemeral': signed_message = acc + ctrl
            if failure == 'reversed-ephemeral': signed_message = ctrl + acc
            proof_fields = {1: peer, 10: signing.sign(signed_message)}
            if callback:
                proof_fields = {10: signing.sign(acc + ctrl), 25: b'\x01'}
                if failure == 'missing-flags': proof_fields.pop(25)
                if failure == 'wrong-flags': proof_fields[25] = b'\x02'
                if failure == 'extra-id': proof_fields[1] = PEER
            sealed = cipher.encrypt(b'\0' * 4 + b'PV-Msg02', tlv(proof_fields), None)
            if failure == 'm2-tag':
                sealed = sealed[:-1] + bytes((sealed[-1] ^ 1,))
            send(response(tlv({6: b'\x02', 3: acc, 5: sealed})))
            answer = read()
            if failure in ('peer-id-tampered', 'peer-key', 'm2-tag', 'two-ephemeral', 'reversed-ephemeral', 'missing-flags', 'wrong-flags', 'extra-id'):
                self.assertTrue(answer == 'M2_REJECTED', 'Native client did not reject invalid M2')
                candidates = read()
                if failure == 'two-ephemeral': self.assertEqual(candidates, 'M2_CANDIDATES 1 0')
                if failure == 'reversed-ephemeral': self.assertEqual(candidates, 'M2_CANDIDATES 0 1')
                if failure == 'peer-key' and omit and not callback: self.assertEqual(candidates, 'M2_CANDIDATES 0 0')
            else:
                m3 = request(answer, 6)
                self.assertEqual(set(m3), {'_pd', '_x'})
                self.assertEqual(m3['_x'], 0)
                outer = fields(m3['_pd'])
                self.assertEqual(set(outer), {6, 5})
                self.assertEqual(outer[6], b'\x03')
                plain = cipher.decrypt(b'\0' * 4 + b'PV-Msg03', outer[5], None)
                proof = fields(plain)
                signature_only = profile == 'signature-only'
                self.assertEqual(set(proof), {10} if signature_only else {1, 10})
                if not signature_only:
                    self.assertEqual(proof[1], HOST)
                self.assertEqual(len(proof[10]), 64)
                transcript = ctrl + (b'' if signature_only else HOST) + acc
                expected = signer.sign(transcript)
                self.assertEqual(proof[10], expected)
                self.assertEqual(plain, tlv({10: expected} if signature_only else {1: HOST, 10: expected}))
                opposite = ctrl + (HOST if signature_only else b'') + acc
                for altered in (ctrl + b'wrong-host' + acc, acc + (b'' if signature_only else HOST) + ctrl, opposite):
                    with self.assertRaises(InvalidSignature):
                        signer.public_key().verify(proof[10], altered)
                with self.assertRaises(InvalidSignature):
                    ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32))).public_key().verify(
                        proof[10], transcript)
                with self.assertRaises(InvalidTag):
                    cipher.decrypt(b'\0' * 4 + b'PV-Msg02', outer[5], None)
                with self.assertRaises(InvalidTag):
                    cipher.decrypt(b'\0' * 4 + b'PV-Msg03', outer[5][:-1] + bytes((outer[5][-1] ^ 1,)), None)
                final = {6: b'\x04'}
                if failure == 'm4-error': final[7] = b'\x02'
                if failure == 'm4-state': final[6] = b'\x03'
                if failure == 'state3-error4': final = {6: b'\x03', 7: b'\x04'}
                send(response(tlv(final)))
                expected_status = 'M4_REJECTED_KEYS_CLEARED' if failure in ('m4-error', 'm4-state', 'state3-error4') else 'M4_ACCEPTED'
                self.assertTrue(read() == expected_status, 'Unexpected native M4 outcome')
            self.assertEqual(process.wait(timeout=15), 0)
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=15)
            process.stdin.close()
            reader.join(timeout=5)
            process.stdout.close()

    def test_callback_flags1_profile(self):
        for failure in (None, 'peer-key', 'm2-tag', 'missing-flags', 'wrong-flags', 'extra-id', 'm4-error', 'm4-state', 'state3-error4'):
            with self.subTest(scenario=failure or 'accepted'):
                self.run_exchange(8, failure, profile='signature-only', omit=True, callback=True)

    def test_candidate_match_still_rejects_m2(self):
        for failure in ('two-ephemeral', 'reversed-ephemeral'):
            self.run_exchange(8, failure, profile='signature-only', omit=True)

    def test_native_omitted_auth(self):
        for failure in (None, 'rotated-peer', 'peer-id-tampered', 'peer-key', 'm2-tag', 'm4-error', 'm4-state', 'state3-error4'):
            with self.subTest(scenario=failure or 'accepted'):
                self.run_exchange(8, failure, profile='signature-only', omit=True)

    def test_native_ordinary_profile(self):
        for auth in (4, 8):
            for failure in (None, 'rotated-peer', 'peer-id-tampered', 'peer-key', 'm2-tag', 'm4-error', 'm4-state', 'state3-error4'):
                with self.subTest(auth_type=auth, scenario=failure or 'accepted'):
                    self.run_exchange(auth, failure)

    def test_native_signature_only_profile(self):
        for auth in (4, 8):
            for failure in (None, 'rotated-peer', 'peer-id-tampered', 'peer-key', 'm2-tag', 'm4-error', 'm4-state', 'state3-error4'):
                with self.subTest(auth_type=auth, scenario=failure or 'accepted'):
                    self.run_exchange(auth, failure, profile='signature-only')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-exe', type=Path, required=True)
    args = parser.parse_args()
    EXE = args.native_exe.resolve(strict=True)
    NativeReferenceTests.__unittest_skip__ = False
    unittest.main(argv=['test_native_pairverify_reference'], verbosity=2)

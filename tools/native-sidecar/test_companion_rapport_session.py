import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from companion_auth import PairVerifyClient, derive, pack_tlv, unpack_tlv
from companion_rapport_session import CompanionRapportEndpoint
from identity_proof import verify_proof
from ncm_tcp_probe import ACK, SYN, tcp_frame
from opack_inspect import decode, encode
from rapport_requests import RapportRequestLedger
from rapport_stream import RapportStreamState
from rapport_stream_start import begin_udp_nwpath_stream_start
from test_ipv6_link import COOKIE, HOST, MAC, PEER, PEER_MAC


CLIENT_ID = b"windows-native-test"
PEER_ID = b"ipad-companion-test"


def raw_public(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def pair_verify_response(frame_type, envelope):
    body = encode(envelope)
    return bytes((frame_type,)) + len(body).to_bytes(3, "big") + body


class CompanionRapportSessionTests(unittest.TestCase):
    def setUp(self):
        self.peer_signer = ed25519.Ed25519PrivateKey.generate()
        self.local_signer = ed25519.Ed25519PrivateKey.generate()
        self.verifier = PairVerifyClient(
            CLIENT_ID, PEER_ID, raw_public(self.peer_signer),
            lambda data: self.local_signer.sign(data), auth_type=8,
        )
        self.ledger = RapportRequestLedger()
        self.entry = self.ledger.begin("_systemInfo", {"_test": True})
        self.endpoint = CompanionRapportEndpoint(
            peer=str(PEER), port=49164, source_port=49153, sequence=123,
            mac=MAC, address=HOST, cookie=COOKIE,
            verifier=self.verifier, ledger=self.ledger,
            request_entry=self.entry, frame_tag=0x08, bt_high_priority=False,
            identity_proof_role="client",
        )
        self.endpoint.phase = "ready"
        self.endpoint.neighbor_verified = self.endpoint.echo_verified = True
        self.endpoint.peer_mac = PEER_MAC
        self.peer_seq = 99
        self.peer_verify_key = None
        self.peer_rapport = None

    def test_system_info_requires_explicit_proof_role_before_start(self):
        verifier = PairVerifyClient(
            CLIENT_ID, PEER_ID, raw_public(self.peer_signer),
            lambda data: self.local_signer.sign(data), auth_type=8,
        )
        with self.assertRaisesRegex(ValueError, "identity-proof role"):
            CompanionRapportEndpoint(
                peer=str(PEER), port=49164, source_port=49153, sequence=123,
                mac=MAC, address=HOST, cookie=COOKIE,
                verifier=verifier, ledger=self.ledger,
                request_entry=self.entry, frame_tag=0x08,
                bt_high_priority=False,
            )
        self.assertEqual(verifier.state, "new")

    def test_system_info_requires_session_paired_auth8_and_client_role(self):
        verifier = PairVerifyClient(
            CLIENT_ID, PEER_ID, raw_public(self.peer_signer),
            lambda data: self.local_signer.sign(data), auth_type=4,
        )
        with self.assertRaisesRegex(ValueError, "auth type 8"):
            CompanionRapportEndpoint(
                peer=str(PEER), port=49164, source_port=49153, sequence=123,
                mac=MAC, address=HOST, cookie=COOKIE,
                verifier=verifier, ledger=self.ledger,
                request_entry=self.entry, frame_tag=0x08,
                bt_high_priority=False, identity_proof_role="client",
            )
        self.assertEqual(verifier.state, "new")
        verifier = PairVerifyClient(
            CLIENT_ID, PEER_ID, raw_public(self.peer_signer),
            lambda data: self.local_signer.sign(data), auth_type=8,
        )
        with self.assertRaisesRegex(ValueError, "identity-proof role client"):
            CompanionRapportEndpoint(
                peer=str(PEER), port=49164, source_port=49153, sequence=123,
                mac=MAC, address=HOST, cookie=COOKIE,
                verifier=verifier, ledger=self.ledger,
                request_entry=self.entry, frame_tag=0x08,
                bt_high_priority=False, identity_proof_role="server",
            )
        self.assertEqual(verifier.state, "new")

    def test_system_info_must_be_the_first_and_only_system_info_request(self):
        ledger = RapportRequestLedger()
        first = ledger.begin("_streamStart", {"_test": True})
        second = ledger.begin("_systemInfo", {"_test": True})
        verifier = PairVerifyClient(
            CLIENT_ID, PEER_ID, raw_public(self.peer_signer),
            lambda data: self.local_signer.sign(data), auth_type=8,
        )
        with self.assertRaisesRegex(ValueError, "first and only"):
            CompanionRapportEndpoint(
                peer=str(PEER), port=49164, source_port=49153, sequence=123,
                mac=MAC, address=HOST, cookie=COOKIE,
                verifier=verifier, ledger=ledger, request_entry=first,
                followup_entries=(second,), frame_tag=0x08,
                bt_high_priority=False, identity_proof_role="client",
            )
        self.assertEqual(verifier.state, "new")

    def peer_tcp(self, seq, ack, flags, payload=b""):
        return tcp_frame(
            PEER_MAC, MAC, PEER, HOST, 49164, 49153, seq, ack, flags,
            payload=payload,
        )

    @staticmethod
    def tcp_payload(frame):
        body_length = int.from_bytes(frame[18:20], "big")
        body = frame[54:54 + body_length]
        header_length = (body[12] >> 4) * 4
        return body[13], body[header_length:]

    def connect(self):
        syn = self.endpoint.feed(b"", 1)[0]
        self.endpoint.frame_sent(syn)
        m1 = self.endpoint.feed(self.peer_tcp(99, 124, SYN | ACK), 2)[0]
        self.endpoint.frame_sent(m1)
        _, m1_wire = self.tcp_payload(m1)
        self.assertEqual(m1_wire[0], 5)
        m1_envelope = decode(m1_wire[4:])
        client_public = unpack_tlv(m1_envelope["_pd"])[3]

        self.peer_ephemeral = x25519.X25519PrivateKey.generate()
        self.peer_ephemeral_public = raw_public(self.peer_ephemeral)
        shared = self.peer_ephemeral.exchange(
            x25519.X25519PublicKey.from_public_bytes(client_public)
        )
        self.peer_verify_key = derive(
            shared, "Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info"
        )
        signature = self.peer_signer.sign(
            self.peer_ephemeral_public + PEER_ID + client_public
        )
        proof = pack_tlv({1: PEER_ID, 10: signature})
        encrypted_proof = ChaCha20Poly1305(self.peer_verify_key).encrypt(
            bytes(4) + b"PV-Msg02", proof, None
        )
        m2 = pair_verify_response(6, {
            "_pd": pack_tlv({
                6: b"\x02", 3: self.peer_ephemeral_public,
                5: encrypted_proof,
            }),
            "_x": 0,
        })
        ack_m1 = 124 + len(m1_wire)
        actions = self.endpoint.feed(self.peer_tcp(100, ack_m1, ACK | 8, m2), 3)
        self.assertEqual([self.tcp_payload(item)[0] for item in actions], [ACK, ACK | 8])
        m3_flags, m3_wire = self.tcp_payload(actions[-1])
        self.assertEqual(m3_flags, ACK | 8)
        self.assertEqual(m3_wire[0], 6)
        m3 = decode(m3_wire[4:])
        m3_plaintext = ChaCha20Poly1305(self.peer_verify_key).decrypt(
            bytes(4) + b"PV-Msg03", unpack_tlv(m3["_pd"])[5], None
        )
        self.assertEqual(unpack_tlv(m3_plaintext)[1], CLIENT_ID)
        self.endpoint.frame_sent(actions[-1])

        m4 = pair_verify_response(6, {"_pd": pack_tlv({6: b"\x04"}), "_x": 0})
        ack_m3 = 124 + len(m1_wire) + len(m3_wire)
        next_actions = self.endpoint.feed(
            self.peer_tcp(100 + len(m2), ack_m3, ACK | 8, m4), 4
        )
        self.assertTrue(any(self.tcp_payload(item)[0] == ACK | 8 for item in next_actions))
        request_segment = next(item for item in next_actions if self.tcp_payload(item)[0] == ACK | 8)
        _, encrypted_request = self.tcp_payload(request_segment)
        self.endpoint.frame_sent(request_segment)

        client_key = derive(shared, "", "ClientEncrypt-main")
        server_key = derive(shared, "", "ServerEncrypt-main")
        self.peer_rapport = RapportStreamState.from_keys(server_key, client_key)
        self.entry = self.endpoint.request_entry
        self.assertTrue(verify_proof(
            shared, "client", self.local_signer.public_key(),
            self.entry.request["_sigRP"],
        ))
        self.assertIsNone(self.verifier._secret)
        self.assertTrue(self.ledger.is_pending(self.entry))
        self.assertTrue(self.endpoint.companion_verified)
        self.assertTrue(self.endpoint.peer_signature_verified)
        self.assertEqual(self.endpoint.pair_verify_state, "waiting_rapport")
        return m2, m4, m1_wire, m3_wire, encrypted_request

    def test_pairverify_m1_m4_then_encrypted_rapport_stays_on_same_tcp_stream(self):
        m2, m4, m1_wire, m3_wire, encrypted_request = self.connect()
        frame_tag, plaintext = self.peer_rapport.decrypt_frame(encrypted_request)
        self.assertEqual(frame_tag, 0x08)
        self.assertEqual(decode(plaintext)["_i"], "_systemInfo")

        response = self.peer_rapport.encrypt_frame(
            0x08, encode({"_x": self.entry.xid, "_i": "_systemInfo", "ok": True})
        )
        expected_ack = 124 + len(self.endpoint.request)
        peer_data_seq = 100 + len(m2) + len(m4)
        outgoing = self.endpoint.feed(
            self.peer_tcp(peer_data_seq, expected_ack, ACK | 8, response), 5
        )
        self.assertTrue(self.endpoint.companion_verified)
        self.assertEqual(self.endpoint.rapport_response.envelope["ok"], True)
        self.assertEqual(self.ledger.pending_count, 0)
        report = self.endpoint.summary(5)["companion_rapport"]
        self.assertTrue(report["companion_authenticated"])
        self.assertTrue(report["identity_proof_generated"])
        self.assertFalse(report["native_session_verified"])
        self.assertTrue(any(self.tcp_payload(frame)[0] == ACK | 4 for frame in outgoing))

    def test_untrusted_peer_signature_stops_before_m3_or_rapport_request(self):
        syn = self.endpoint.feed(b"", 1)[0]
        self.endpoint.frame_sent(syn)
        m1 = self.endpoint.feed(self.peer_tcp(99, 124, SYN | ACK), 2)[0]
        self.endpoint.frame_sent(m1)
        _, m1_wire = self.tcp_payload(m1)
        client_public = unpack_tlv(decode(m1_wire[4:])["_pd"])[3]
        peer_ephemeral = x25519.X25519PrivateKey.generate()
        peer_public = raw_public(peer_ephemeral)
        shared = peer_ephemeral.exchange(x25519.X25519PublicKey.from_public_bytes(client_public))
        key = derive(shared, "Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info")
        invalid_proof = pack_tlv({1: PEER_ID, 10: bytes(64)})
        encrypted = ChaCha20Poly1305(key).encrypt(bytes(4) + b"PV-Msg02", invalid_proof, None)
        m2 = pair_verify_response(6, {
            "_pd": pack_tlv({6: b"\x02", 3: peer_public, 5: encrypted}), "_x": 0,
        })
        outgoing = self.endpoint.feed(
            self.peer_tcp(100, 124 + len(m1_wire), ACK | 8, m2), 3
        )
        self.assertFalse(self.endpoint.peer_signature_verified)
        self.assertFalse(self.endpoint.companion_verified)
        self.assertFalse(any(self.tcp_payload(frame)[0] == ACK | 8 for frame in outgoing))
        self.assertEqual(self.ledger.pending_count, 0)
        self.assertFalse(self.endpoint.summary(3)["companion_rapport"]["native_session_verified"])

    def test_system_info_then_type3_share_authenticated_rapport_stream(self):
        self.ledger = RapportRequestLedger()
        self.entry = self.ledger.begin("_systemInfo", {"_test": True})
        self.followup = begin_udp_nwpath_stream_start(
            self.ledger, stream_id="synthetic-session", local_port=49152,
            stream_flags=2, traffic_flags=0,
        )
        self.verifier = PairVerifyClient(
            CLIENT_ID, PEER_ID, raw_public(self.peer_signer),
            lambda data: self.local_signer.sign(data), auth_type=8,
        )
        self.endpoint = CompanionRapportEndpoint(
            peer=str(PEER), port=49164, source_port=49153, sequence=123,
            mac=MAC, address=HOST, cookie=COOKIE,
            verifier=self.verifier, ledger=self.ledger,
            request_entry=self.entry, followup_entries=(self.followup,),
            frame_tag=0x08, bt_high_priority=False, identity_proof_role="client",
        )
        self.endpoint.phase = "ready"
        self.endpoint.neighbor_verified = self.endpoint.echo_verified = True
        self.endpoint.peer_mac = PEER_MAC

        m2, m4, _, _, first_request = self.connect()
        first_tag, first_plaintext = self.peer_rapport.decrypt_frame(first_request)
        self.assertEqual(first_tag, 0x08)
        self.assertEqual(decode(first_plaintext)["_i"], "_systemInfo")

        peer_seq = 100 + len(m2) + len(m4)
        first_response = self.peer_rapport.encrypt_frame(
            0x08, encode({"_x": self.entry.xid, "_i": "_systemInfo", "ok": True})
        )
        first_ack = 124 + len(self.endpoint.request)
        actions = self.endpoint.feed(
            self.peer_tcp(peer_seq, first_ack, ACK | 8, first_response), 5
        )
        next_segment = next(
            frame for frame in actions if self.tcp_payload(frame)[0] == ACK | 8
        )
        _, second_request = self.tcp_payload(next_segment)
        self.endpoint.frame_sent(next_segment)
        second_tag, second_plaintext = self.peer_rapport.decrypt_frame(second_request)
        self.assertEqual(second_tag, 0x08)
        second_envelope = decode(second_plaintext)
        self.assertEqual(second_envelope["_i"], "_streamStart")
        self.assertEqual(second_envelope["_x"], self.followup.xid)
        self.assertEqual(self.endpoint.pair_verify_state, "waiting_rapport")
        self.assertIsNone(self.endpoint.rapport_response)

        second_response = self.peer_rapport.encrypt_frame(
            0x08, encode({"_x": self.followup.xid, "_i": "_streamStart", "ok": True})
        )
        second_ack = 124 + len(self.endpoint.request)
        final_actions = self.endpoint.feed(
            self.peer_tcp(peer_seq + len(first_response), second_ack, ACK | 8, second_response), 6
        )
        self.assertEqual(len(self.endpoint.rapport_responses), 2)
        self.assertEqual(self.endpoint.rapport_response.envelope["_i"], "_streamStart")
        self.assertEqual(self.ledger.pending_count, 0)
        report = self.endpoint.summary(6)["companion_rapport"]
        self.assertTrue(report["identity_proof_generated"])
        self.assertEqual(report["rapport_response_count"], 2)
        self.assertFalse(report["native_session_verified"])
        self.assertTrue(any(self.tcp_payload(frame)[0] == ACK | 4 for frame in final_actions))


if __name__ == "__main__":
    unittest.main()

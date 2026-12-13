"""Parameterized RFC 6184 H.264 RTP packetization for Annex-B access units.

The payload type, SSRC, packet MTU, starting sequence/ROC, and timestamp are
caller inputs. This module does not assert that Sidecar negotiates RFC 6184's
non-interleaved mode or any particular values for those inputs.
"""

from __future__ import annotations

from dataclasses import dataclass

from srtp_suite5 import transform_rtp_packet


RTP_HEADER_SIZE = 12
H264_FU_A_TYPE = 28
MAX_SEQUENCE = 0xFFFF
MAX_ROC = 0xFFFFFFFF


@dataclass(frozen=True)
class RtpPacket:
    """One RTP packet and its SRTP packet index."""

    data: bytes
    sequence: int
    rollover_counter: int
    packet_index: int
    timestamp: int
    marker: bool

    def encrypt_suite5(self, key: bytes, session_salt: bytes) -> bytes:
        """Return the packet with its RTP payload encrypted by suite 5.

        The observed `_RTPSendRTP` path leaves the fixed 12-byte RTP header
        clear. The caller must provide the confirmed session key and salt.
        Suite 5 is AUTH_NONE and appends no authentication tag.
        """
        return transform_rtp_packet(
            key,
            session_salt,
            int.from_bytes(self.data[8:12], "big"),
            self.packet_index,
            self.data,
            RTP_HEADER_SIZE,
        )


def split_annex_b_access_unit(access_unit: bytes) -> tuple[bytes, ...]:
    """Split a byte-stream access unit into its non-empty H.264 NAL units."""
    if not isinstance(access_unit, bytes):
        raise TypeError("access_unit must be bytes")

    starts: list[tuple[int, int]] = []
    pos = 0
    while pos < len(access_unit):
        one = access_unit.find(b"\x01", pos + 2)
        while one >= 0 and access_unit[one - 2 : one] != b"\x00\x00":
            one = access_unit.find(b"\x01", one + 1)
        if one < 0:
            break
        marker = one - 2
        while marker > pos and access_unit[marker - 1] == 0:
            marker -= 1
        starts.append((marker, one + 1))
        pos = one + 1

    if not starts:
        raise ValueError("access unit contains no Annex-B start code")
    if any(byte != 0 for byte in access_unit[:starts[0][0]]):
        raise ValueError("nonzero bytes precede the first Annex-B start code")

    nal_units: list[bytes] = []
    for index, (_, start) in enumerate(starts):
        end = starts[index + 1][0] if index + 1 < len(starts) else len(access_unit)
        nal = access_unit[start:end]
        if not nal:
            raise ValueError("Annex-B access unit contains an empty NAL unit")
        if nal[0] & 0x80:
            raise ValueError("H.264 NAL forbidden_zero_bit is set")
        nal_units.append(nal)
    return tuple(nal_units)


class H264RtpPacketizer:
    """Packetize Annex-B access units as RTP/AVP H.264, non-interleaved mode.

    One NALU is sent directly when it fits. Oversized NALUs are fragmented
    into FU-A payloads. STAP aggregation and DON interleaving are omitted.
    ``mtu`` caps the RTP packet bytes (header plus payload), excluding UDP/IP.
    """

    def __init__(
        self,
        *,
        payload_type: int,
        ssrc: int,
        mtu: int,
        initial_sequence: int,
        initial_roc: int = 0,
    ) -> None:
        for name, value, maximum in (
            ("payload_type", payload_type, 0x7F),
            ("ssrc", ssrc, 0xFFFFFFFF),
            ("initial_sequence", initial_sequence, MAX_SEQUENCE),
            ("initial_roc", initial_roc, MAX_ROC),
        ):
            if type(value) is not int or not 0 <= value <= maximum:
                raise ValueError(f"{name} is out of range")
        if type(mtu) is not int or mtu < RTP_HEADER_SIZE + 3:
            raise ValueError("mtu must allow a 12-byte RTP header and FU-A data")

        self.payload_type = payload_type
        self.ssrc = ssrc
        self.mtu = mtu
        self.sequence = initial_sequence
        self.rollover_counter = initial_roc
        self._exhausted = False

    def _advance_index(self) -> None:
        if self.sequence == MAX_SEQUENCE:
            if self.rollover_counter == MAX_ROC:
                self._exhausted = True
            else:
                self.rollover_counter += 1
            self.sequence = 0
        else:
            self.sequence += 1

    def _make_packet(self, payload: bytes, timestamp: int, marker: bool) -> RtpPacket:
        if self._exhausted:
            raise OverflowError("48-bit SRTP packet index exhausted")
        sequence = self.sequence
        roc = self.rollover_counter
        first = 0x80
        second = (0x80 if marker else 0) | self.payload_type
        header = bytes((first, second)) + sequence.to_bytes(2, "big")
        header += timestamp.to_bytes(4, "big") + self.ssrc.to_bytes(4, "big")
        packet = RtpPacket(
            data=header + payload,
            sequence=sequence,
            rollover_counter=roc,
            packet_index=(roc << 16) | sequence,
            timestamp=timestamp,
            marker=marker,
        )
        self._advance_index()
        return packet

    def packetize(self, access_unit: bytes, *, timestamp: int) -> tuple[RtpPacket, ...]:
        """Packetize one access unit; timestamp uses the caller's 90 kHz clock."""
        if type(timestamp) is not int or not 0 <= timestamp <= 0xFFFFFFFF:
            raise ValueError("timestamp must be an unsigned 32-bit value")
        nal_units = split_annex_b_access_unit(access_unit)
        max_payload = self.mtu - RTP_HEADER_SIZE
        payloads: list[bytes] = []

        for nal in nal_units:
            if len(nal) <= max_payload:
                payloads.append(nal)
                continue

            fragment_data_size = max_payload - 2
            if len(nal) < 2:
                raise ValueError("cannot fragment an H.264 NAL without payload data")
            fu_indicator = (nal[0] & 0xE0) | H264_FU_A_TYPE
            nal_type = nal[0] & 0x1F
            source = memoryview(nal)[1:]
            offset = 0
            while offset < len(source):
                end = min(offset + fragment_data_size, len(source))
                start_bit = 0x80 if offset == 0 else 0
                end_bit = 0x40 if end == len(source) else 0
                fu_header = start_bit | end_bit | nal_type
                payloads.append(bytes((fu_indicator, fu_header)) + source[offset:end])
                offset = end

        return tuple(
            self._make_packet(payload, timestamp, marker=(index == len(payloads) - 1))
            for index, payload in enumerate(payloads)
        )


def encrypt_rtp_packets_suite5(
    packets: tuple[RtpPacket, ...], key: bytes, session_salt: bytes
) -> tuple[bytes, ...]:
    """Encrypt packet payloads while retaining clear RTP headers."""
    if not isinstance(packets, tuple) or any(not isinstance(p, RtpPacket) for p in packets):
        raise TypeError("packets must be a tuple of RtpPacket values")
    return tuple(packet.encrypt_suite5(key, session_salt) for packet in packets)

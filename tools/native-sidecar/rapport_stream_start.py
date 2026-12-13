"""Build the recovered RPConnection `_streamStart` request body locally.

This helper allocates a request in the Rapport xid ledger. It does not create
Companion trust, select a transport socket, encrypt a frame, or send bytes.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from rapport_requests import OutstandingRequest, RapportRequestLedger


STREAM_START_REQUEST_ID = "_streamStart"
RP_CONNECTION_STREAM_TYPE = 2
UDP_NWPATH_STREAM_TYPE = 3
STREAM_KEY_SIZE = 32
MAX_TRAFFIC_FLAGS = 0xFFFFFFFF
MAX_STREAM_PORT = 0xFFFF
STREAM_MAC_ADDRESS_SIZE = 6


@dataclass(frozen=True)
class UdpNwPathStreamStartResponse:
    """Validated peer values needed after a type-3 `_streamStart` reply.

    The native type-3 server originates a 32-byte random NSData value and the
    client requires at least 32 bytes, then stores the object as a whole. Its
    cryptographic role is not established, so keep it opaque.
    """

    address: str
    port: int
    stream_key: bytes
    mac_address: bytes | None


def parse_udp_nwpath_stream_start_response(
    response_options: Mapping[str, Any],
) -> UdpNwPathStreamStartResponse:
    """Validate the recovered address, port, key, and optional MAC reply data.

    The native server originates a 32-byte random `_streamKey`; the client
    requires at least 32 bytes and assigns the full NSData value to session
    state. Preserve the complete value because its cryptographic role is
    unresolved. MAC data, when present, must be exactly six bytes. Address
    parsing and interface-specific connection construction remain downstream.
    """

    if not isinstance(response_options, Mapping):
        raise TypeError("response_options must be a mapping")

    address = response_options.get("_streamAddr")
    if not isinstance(address, str) or not address:
        raise ValueError("response _streamAddr must be a nonempty string")

    port = response_options.get("_streamPort")
    if type(port) is not int or not 1 <= port <= MAX_STREAM_PORT:
        raise ValueError("response _streamPort must be a nonzero 16-bit port")

    stream_key = response_options.get("_streamKey")
    if not isinstance(stream_key, bytes) or len(stream_key) < STREAM_KEY_SIZE:
        raise ValueError("response _streamKey must contain at least 32 bytes")

    mac_address = response_options.get("_streamMACAddr")
    if mac_address is not None and (
        not isinstance(mac_address, bytes)
        or len(mac_address) != STREAM_MAC_ADDRESS_SIZE
    ):
        raise ValueError("response _streamMACAddr must be exactly 6 bytes")

    return UdpNwPathStreamStartResponse(
        address=address,
        port=port,
        stream_key=stream_key,
        mac_address=mac_address,
    )


def begin_rpconnection_stream_start(
    ledger: RapportRequestLedger,
    *,
    stream_id: str,
    local_public_key: bytes,
    traffic_flags: int,
    service_type: str | None = None,
    response_handler: Callable[[Mapping[str, Any]], Any] | None = None,
) -> OutstandingRequest:
    """Create a pending internal type-2 `_streamStart` request.

    The request ID and body fields match the exact-build RPStreamSession
    caller. `local_public_key` is the ephemeral 32-byte X25519 public key;
    callers must keep its private half local to the session.
    """

    if not isinstance(ledger, RapportRequestLedger):
        raise TypeError("ledger must be a RapportRequestLedger")
    if not isinstance(stream_id, str) or not stream_id:
        raise ValueError("stream_id must be a nonempty string")
    if not isinstance(local_public_key, bytes):
        raise TypeError("local_public_key must be bytes")
    if len(local_public_key) != STREAM_KEY_SIZE:
        raise ValueError("local_public_key must be exactly 32 bytes")
    if type(traffic_flags) is not int or not 0 <= traffic_flags <= MAX_TRAFFIC_FLAGS:
        raise ValueError("traffic_flags must be an unsigned 32-bit integer")
    if service_type is not None and (
        not isinstance(service_type, str) or not service_type
    ):
        raise ValueError("service_type must be None or a nonempty string")
    if response_handler is not None and not callable(response_handler):
        raise TypeError("response_handler must be callable")

    body: dict[str, Any] = {
        "_streamID": stream_id,
        "_streamKey": local_public_key,
        "_streamType": RP_CONNECTION_STREAM_TYPE,
        "_tf": traffic_flags,
    }
    if service_type is not None:
        body["_streamSrv"] = service_type
    return ledger.begin(
        STREAM_START_REQUEST_ID,
        body,
        response_handler=response_handler,
    )


def begin_udp_nwpath_stream_start(
    ledger: RapportRequestLedger,
    *,
    stream_id: str,
    local_port: int,
    stream_flags: int,
    traffic_flags: int,
    local_address: str | None = None,
    local_mac_address: bytes | None = None,
    service_type: str | None = None,
    response_handler: Callable[[Mapping[str, Any]], Any] | None = None,
) -> OutstandingRequest:
    """Create the recovered internal type-3 UDP Network Path request body.

    ContinuityDisplay passes app-layer ``(3, 2)`` to Relay; the wrapped
    RPStreamSession retains type 3 and enters this distinct NWPath branch.
    Endpoint and interface-derived values must come from the caller. This
    helper performs no endpoint discovery, transport, or device I/O.
    """

    if not isinstance(ledger, RapportRequestLedger):
        raise TypeError("ledger must be a RapportRequestLedger")
    if not isinstance(stream_id, str) or not stream_id:
        raise ValueError("stream_id must be a nonempty string")
    if type(local_port) is not int or not 1 <= local_port <= MAX_STREAM_PORT:
        raise ValueError("local_port must be a nonzero TCP/UDP port")
    if type(stream_flags) is not int or not 0 <= stream_flags <= MAX_TRAFFIC_FLAGS:
        raise ValueError("stream_flags must be an unsigned 32-bit integer")
    if type(traffic_flags) is not int or not 0 <= traffic_flags <= MAX_TRAFFIC_FLAGS:
        raise ValueError("traffic_flags must be an unsigned 32-bit integer")
    if local_address is not None and (
        not isinstance(local_address, str) or not local_address
    ):
        raise ValueError("local_address must be None or a nonempty string")
    if local_mac_address is not None and not isinstance(local_mac_address, bytes):
        raise TypeError("local_mac_address must be bytes or None")
    if service_type is not None and (
        not isinstance(service_type, str) or not service_type
    ):
        raise ValueError("service_type must be None or a nonempty string")
    if response_handler is not None and not callable(response_handler):
        raise TypeError("response_handler must be callable")

    body: dict[str, Any] = {
        "_streamID": stream_id,
        "_streamPort": local_port,
        "_streamType": UDP_NWPATH_STREAM_TYPE,
        "_streamFlags": stream_flags,
        "_tf": traffic_flags,
    }
    if local_address is not None:
        body["_streamAddr"] = local_address
    if local_mac_address is not None:
        body["_streamMACAddr"] = local_mac_address
    if service_type is not None:
        body["_streamSrv"] = service_type
    return ledger.begin(
        STREAM_START_REQUEST_ID,
        body,
        response_handler=response_handler,
    )

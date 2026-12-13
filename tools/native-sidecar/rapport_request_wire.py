"""Serialize the recovered base iPadOS 18 encrypted Rapport request envelope.

This builds local bytes only. It does not establish Companion trust, select a
frame mode, open a transport, or send a request to a peer.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from opack_inspect import encode
from rapport_requests import MAX_XID, OutstandingRequest
from rapport_stream import RapportStreamState


MESSAGE_TYPE_REQUEST = 2


def build_request_envelope(
    request: OutstandingRequest, *, bt_high_priority: bool
) -> dict[str, Any]:
    """Build the base native request envelope from a pending ledger entry.

    `_c` is the request body, `_i` its request ID, `_t` the native numeric
    request type, `_x` the unsigned 32-bit xid, and `_btHP` the boolean
    high-priority marker. Process and caller-option metadata are intentionally
    outside this base profile; callers must not invent them.
    """

    if not isinstance(request, OutstandingRequest):
        raise TypeError("request must be an OutstandingRequest")
    if type(request.xid) is not int or not 1 <= request.xid <= MAX_XID:
        raise ValueError("request xid must be a nonzero unsigned 32-bit integer")
    if not isinstance(request.request_id, str) or not request.request_id:
        raise ValueError("request ID must be a nonempty string")
    if not isinstance(request.request, Mapping):
        raise TypeError("request body must be a mapping")
    if type(bt_high_priority) is not bool:
        raise TypeError("bt_high_priority must be bool")

    return {
        "_c": dict(request.request),
        "_i": request.request_id,
        "_t": MESSAGE_TYPE_REQUEST,
        "_x": request.xid,
        "_btHP": bt_high_priority,
    }


def encode_request_payload(
    request: OutstandingRequest, *, bt_high_priority: bool
) -> bytes:
    """Encode one base request envelope as bounded OPACK plaintext."""

    return encode(build_request_envelope(request, bt_high_priority=bt_high_priority))


def encrypt_request_frame(
    request: OutstandingRequest,
    stream: RapportStreamState,
    *,
    frame_tag: int,
    bt_high_priority: bool,
) -> bytes:
    """Encrypt one request using a caller-selected native frame tag.

    The caller must have established the correct authenticated stream keys,
    direction, frame mode, and frame tag for its RPConnection session.
    """

    plaintext = encode_request_payload(request, bt_high_priority=bt_high_priority)
    return stream.encrypt_frame(frame_tag, plaintext)

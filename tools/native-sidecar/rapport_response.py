"""Compose an already-routed encrypted Rapport response with xid correlation.

This receive helper deliberately does not classify stream frames as requests or
responses. The caller must establish that the native RPConnection routing path
delivered this frame to its response receiver before calling it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from opack_inspect import DecodeError, decode
from rapport_requests import OutstandingRequest, RapportRequestLedger
from rapport_stream import RapportStreamState


@dataclass(frozen=True)
class RapportResponse:
    """Authenticated plaintext envelope and the matching pending request."""

    frame_tag: int
    envelope: Mapping[str, Any]
    request: OutstandingRequest | None


def receive_response(
    frame: bytes,
    stream: RapportStreamState,
    ledger: RapportRequestLedger,
) -> RapportResponse:
    """Decrypt and decode a response frame, then consume its native ``_x``.

    The frame tag is returned as metadata only; tags 0x08 and 0x0c are both
    accepted by the stream layer and neither establishes response semantics.
    Authentication, OPACK structure, and dictionary shape must all validate
    before an outstanding request can be removed from the ledger.

    A syntactically valid but unknown/stale xid yields ``request=None``. The
    response envelope remains available for diagnostics, but must not trigger
    a request callback.
    """

    tag, plaintext = stream.decrypt_frame(frame)
    envelope = decode(plaintext)
    if not isinstance(envelope, Mapping):
        raise DecodeError("Rapport response OPACK root must be a dictionary")
    request = ledger.take_response(envelope)
    return RapportResponse(tag, envelope, request)

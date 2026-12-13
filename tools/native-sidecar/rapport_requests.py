"""Native Rapport request-ID allocation and response correlation.

This module models the RPConnection outstanding-request table only. It does
not serialize OPACK dictionaries or send/encrypt frames; callers must use the
wire schema recovered for their message before transmitting anything.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping


MAX_XID = 0xFFFFFFFF
XID_FIELD = "_x"


@dataclass(frozen=True)
class OutstandingRequest:
    """The callback state retained until one matching response arrives."""

    xid: int
    request_id: str
    request: Any
    options: Mapping[str, Any]
    response_handler: Callable[[Mapping[str, Any]], Any] | None = None


class RapportRequestLedger:
    """Allocate native 32-bit xids and consume each response at most once."""

    def __init__(self, last_xid: int = 0) -> None:
        if type(last_xid) is not int or not 0 <= last_xid <= MAX_XID:
            raise ValueError("last_xid must be an unsigned 32-bit integer")
        self._last_xid = last_xid
        self._pending: dict[int, OutstandingRequest] = {}

    @property
    def pending_count(self) -> int:
        return len(self._pending)

    def is_pending(self, request: OutstandingRequest) -> bool:
        """Return whether ``request`` is this ledger's exact live entry."""
        return (
            isinstance(request, OutstandingRequest)
            and self._pending.get(request.xid) is request
        )

    def replace_request(
        self, request: OutstandingRequest, body: Mapping[str, Any]
    ) -> OutstandingRequest:
        """Replace a live entry's body without changing its xid or callback."""
        if not isinstance(body, Mapping):
            raise TypeError("request body must be a mapping")
        if not self.is_pending(request):
            raise ValueError("request entry is not this ledger's live entry")
        replacement = OutstandingRequest(
            xid=request.xid,
            request_id=request.request_id,
            request=dict(body),
            options=request.options,
            response_handler=request.response_handler,
        )
        self._pending[request.xid] = replacement
        return replacement

    def begin(
        self,
        request_id: str,
        request: Any,
        *,
        options: Mapping[str, Any] | None = None,
        response_handler: Callable[[Mapping[str, Any]], Any] | None = None,
    ) -> OutstandingRequest:
        """Reserve a nonzero xid and retain its response state."""
        if not isinstance(request_id, str) or not request_id:
            raise ValueError("request_id must be a nonempty string")
        if options is not None and not isinstance(options, Mapping):
            raise TypeError("options must be a mapping")
        if response_handler is not None and not callable(response_handler):
            raise TypeError("response_handler must be callable")

        xid = (self._last_xid + 1) & MAX_XID
        if xid == 0:
            xid = 1
        if xid in self._pending:
            raise RuntimeError("native xid wrapped onto an outstanding request")

        self._last_xid = xid
        entry = OutstandingRequest(
            xid=xid,
            request_id=request_id,
            request=request,
            options=dict(options or {}),
            response_handler=response_handler,
        )
        self._pending[xid] = entry
        return entry

    def take_response(
        self, envelope: Mapping[str, Any]
    ) -> OutstandingRequest | None:
        """Remove and return the entry named by the native ``_x`` field.

        Missing, malformed, unknown, duplicate, and stale response IDs fail
        closed by returning ``None``. The caller invokes the returned handler
        only after any additional response validation has passed.
        """
        if not isinstance(envelope, Mapping):
            return None
        xid = envelope.get(XID_FIELD)
        if type(xid) is not int or not 0 <= xid <= MAX_XID:
            return None
        return self._pending.pop(xid, None)

    def cancel(self, xid: int) -> OutstandingRequest | None:
        """Remove a request whose transport or timeout path has terminated."""
        if type(xid) is not int or not 0 <= xid <= MAX_XID:
            return None
        return self._pending.pop(xid, None)

"""The one error type every x64dbg RPC layer raises.

Split out of client.py so the transport, the frame codec, the dispatch path and
the request wrappers can share it without importing the client back. Callers
keep importing ``XdbgRpcError`` from
``headless_re_mcp.backends.x64dbg.client``, which re-exports it here.
"""

from __future__ import annotations

from typing import Any

JsonObject = dict[str, Any]


class XdbgRpcError(RuntimeError):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        details: JsonObject | None = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.details = details or {}
        self.retryable = retryable

    @classmethod
    def from_payload(cls, payload: object) -> XdbgRpcError:
        if not isinstance(payload, dict):
            return cls("rpc_protocol_error", "x64dbg returned an invalid error payload")
        details = payload.get("details")
        return cls(
            str(payload.get("code", "backend_error")),
            str(payload.get("message", "x64dbg RPC request failed")),
            details=details if isinstance(details, dict) else {},
            retryable=bool(payload.get("retryable", False)),
        )

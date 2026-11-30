"""The ``request`` entry point and its single-deadline frame exchange.

Split out of client.py. The gate order is load-bearing -- closed, worker exit,
capability, reconnect, window check -- and tests pin each arm, so this is the
same code at a different path. It reaches the rest of the client through the
seams declared below.
"""

from __future__ import annotations

import subprocess
import time
from threading import RLock
from typing import TYPE_CHECKING, Any

from headless_re_mcp.backends.x64dbg.errors import XdbgRpcError
from headless_re_mcp.backends.x64dbg.limits import MAX_FRAME_BYTES
from headless_re_mcp.backends.x64dbg.transport import (
    _NamedPipeTransport,
    decode_response_frame,
    encode_request_frame,
)

if TYPE_CHECKING:
    from collections import deque

    from headless_re_mcp.core.hidden_desktop import DesktopProcess

JsonObject = dict[str, Any]

_PROTOCOL = "headless-re-xdbg"
_PROTOCOL_VERSION = 1
_MAX_FRAME_BYTES = MAX_FRAME_BYTES
_MAX_DISPATCH_TIMEOUT_MS = 30_000


class _RequestDispatchMixin:
    """Send one RPC call and validate the response envelope."""

    _request_lock: RLock
    _closed: bool
    _process: subprocess.Popen[str] | DesktopProcess
    _capabilities: frozenset[str]
    _transport: _NamedPipeTransport | None
    _request_id: int
    _stdout_log: deque[str]
    _stderr_log: deque[str]
    _observed_windows_dropped: int

    if TYPE_CHECKING:

        def _reconnect(self) -> None: ...

        def _observe_windows(self) -> None: ...

        def _note_debuggee_pid(self, payload: JsonObject) -> None: ...

        def _diagnostics(self) -> JsonObject: ...

    def request(
        self,
        method: str,
        params: JsonObject | None = None,
        *,
        timeout: float = 10.0,
    ) -> JsonObject:
        with self._request_lock:
            if self._closed:
                raise XdbgRpcError("session_closed", "x64dbg RPC client is closed")
            if self._process.poll() is not None:
                raise self._process_exit_error()
            # Checked before reconnecting: a call the worker cannot serve should
            # fail immediately rather than after spending the reconnect timeout
            # only to be rejected anyway.
            if method not in self._capabilities and not method.startswith("rpc."):
                raise XdbgRpcError(
                    "capability_unavailable",
                    f"x64dbg RPC does not provide {method}",
                    details={"capability": method},
                )
            if self._transport is None:
                # Heal here rather than in _request: the call that hit the fault
                # already failed, and replaying it could run a state-changing
                # operation twice. Only later calls get the rebuilt connection.
                self._reconnect()
            self._observe_windows()
            return self._request(method, params or {}, timeout=timeout)

    def _request(self, method: str, params: JsonObject, *, timeout: float) -> JsonObject:
        transport = self._transport
        if transport is None:
            raise XdbgRpcError("rpc_unavailable", "x64dbg RPC transport is unavailable")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self._request_id += 1
        request_id = str(self._request_id)
        dispatch_timeout_ms = min(
            _MAX_DISPATCH_TIMEOUT_MS,
            max(1, int(timeout * 1000)),
        )
        payload = {
            "protocol": _PROTOCOL,
            "version": _PROTOCOL_VERSION,
            "id": request_id,
            "method": method,
            "params": params,
            "timeout_ms": dispatch_timeout_ms,
        }
        frame = encode_request_frame(payload)
        # One deadline for the whole exchange. Given to each I/O separately, the
        # write, the length read and the body read each got the full timeout, so
        # a caller asking for ten seconds could wait thirty and every bound in
        # the tool catalog was worth three times what it said. The IDA worker
        # already runs a single deadline across its exchange.
        deadline = time.monotonic() + timeout

        def remaining() -> float:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(f"x64dbg RPC call exceeded {timeout:g}s")
            return left

        try:
            transport.write_all(frame, timeout=remaining())
            response_size = int.from_bytes(transport.read_exact(4, timeout=remaining()), "little")
            if response_size <= 0 or response_size > _MAX_FRAME_BYTES:
                raise XdbgRpcError("rpc_protocol_error", "RPC response frame length is invalid")
            response_raw = transport.read_exact(response_size, timeout=remaining())
        except (OSError, TimeoutError, BrokenPipeError) as exc:
            transport.close()
            self._transport = None
            if self._process.poll() is not None:
                raise self._process_exit_error() from exc
            raise XdbgRpcError(
                "rpc_transport_error",
                f"x64dbg RPC transport failed: {exc}",
                details=self._diagnostics(),
                # The worker outlived the fault, so the next call rebuilds the
                # connection instead of failing for the rest of the session.
                retryable=True,
            ) from exc

        response = decode_response_frame(response_raw)
        if (
            response.get("protocol") != _PROTOCOL
            or response.get("version") != _PROTOCOL_VERSION
            or response.get("id") != request_id
            or not isinstance(response.get("ok"), bool)
        ):
            raise XdbgRpcError("rpc_protocol_error", "RPC response envelope is invalid")
        if response["ok"] is not True:
            raise XdbgRpcError.from_payload(response.get("error"))
        result = response.get("result")
        if not isinstance(result, dict):
            raise XdbgRpcError("rpc_protocol_error", "RPC result must be an object")
        self._observe_windows()
        self._note_debuggee_pid(result)
        return result

    def _process_exit_error(self) -> XdbgRpcError:
        return XdbgRpcError(
            "worker_exited",
            f"x64dbg exited unexpectedly with code {self._process.poll()}",
            details=self._diagnostics(),
            retryable=True,
        )

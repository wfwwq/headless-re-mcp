"""The bounded ``trace.*`` lifecycle and its result guard.

Split out of client.py. A trace result is the one payload the client refuses to
pass through unexamined: recording state, artifact path and the three budgets
must all come back as requested, and the counters/stop reason are normalised
before the caller sees them. Moved verbatim.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from headless_re_mcp.backends.x64dbg.errors import XdbgRpcError

JsonObject = dict[str, Any]


class _TraceRequestsMixin:
    """Start, stop and inspect a bounded trace."""

    if TYPE_CHECKING:

        def request(
            self,
            method: str,
            params: JsonObject | None = None,
            *,
            timeout: float = 10.0,
        ) -> JsonObject: ...

    def trace_start(
        self,
        path: str | Path,
        *,
        max_events: int = 10_000,
        timeout_ms: int = 60_000,
        max_file_bytes: int = 16 * 1024 * 1024,
        timeout: float = 10.0,
    ) -> JsonObject:
        trace_path = Path(path)
        if not trace_path.is_absolute():
            raise ValueError("trace path must be absolute")
        if type(max_events) is not int or not 1 <= max_events <= 1_000_000:
            raise ValueError("max_events must be between 1 and 1000000")
        if type(timeout_ms) is not int or not 1 <= timeout_ms <= 3_600_000:
            raise ValueError("timeout_ms must be between 1 and 3600000")
        if type(max_file_bytes) is not int or not 1 <= max_file_bytes <= 256 * 1024 * 1024:
            raise ValueError("max_file_bytes must be between 1 and 268435456")
        result = self.request(
            "trace.start",
            {
                "path": str(trace_path),
                "max_events": max_events,
                "timeout_ms": timeout_ms,
                "max_file_bytes": max_file_bytes,
            },
            timeout=timeout,
        )
        self._validate_trace_result(
            result,
            path=trace_path,
            max_events=max_events,
            timeout_ms=timeout_ms,
            max_file_bytes=max_file_bytes,
            recording=True,
        )
        return result

    def trace_stop(self, *, timeout: float = 10.0) -> JsonObject:
        result = self.request("trace.stop", timeout=timeout)
        if result.get("initialized") is not False:
            self._validate_trace_result(result, recording=False)
        return result

    def trace_cancel(self, *, timeout: float = 10.0) -> JsonObject:
        """Cancel the active trace; the bounded partial artifact is retained."""
        return self.trace_stop(timeout=timeout)

    def trace_status(self, *, timeout: float = 10.0) -> JsonObject:
        result = self.request("trace.status", timeout=timeout)
        if result.get("initialized") is not False:
            self._validate_trace_result(result)
        return result

    @staticmethod
    def _validate_trace_result(
        result: JsonObject,
        *,
        path: Path | None = None,
        max_events: int | None = None,
        timeout_ms: int | None = None,
        max_file_bytes: int | None = None,
        recording: bool | None = None,
    ) -> None:
        if type(result.get("recording")) is not bool:
            raise XdbgRpcError(
                "rpc_protocol_error",
                "x64dbg returned a trace result without boolean recording state",
            )
        if recording is not None and result["recording"] is not recording:
            raise XdbgRpcError(
                "rpc_protocol_error",
                "x64dbg returned an unexpected trace recording state",
                details={"expected": recording, "actual": result["recording"]},
            )
        if path is not None:
            returned = result.get("path")
            try:
                actual_path = Path(str(returned)).resolve()
            except (OSError, ValueError, TypeError) as exc:
                raise XdbgRpcError(
                    "rpc_protocol_error", "x64dbg returned an invalid trace path"
                ) from exc
            if actual_path != path.resolve():
                raise XdbgRpcError(
                    "rpc_protocol_error",
                    "x64dbg returned a different trace path",
                    details={"expected": str(path), "actual": str(returned)},
                )
        expected = {
            "max_events": max_events,
            "timeout_ms": timeout_ms,
            "max_file_bytes": max_file_bytes,
        }
        for key, value in expected.items():
            if value is not None and result.get(key) != value:
                raise XdbgRpcError(
                    "rpc_protocol_error",
                    f"x64dbg returned an unexpected {key}",
                    details={"expected": value, "actual": result.get(key)},
                )
        for key in ("events_written", "file_bytes", "elapsed_ms"):
            if result.get(key) is None:
                result[key] = 0
            if type(result.get(key)) is not int or int(result[key]) < 0:
                raise XdbgRpcError("rpc_protocol_error", f"x64dbg returned an invalid {key}")
        if not isinstance(result.get("stop_reason"), str) or not result["stop_reason"]:
            result["stop_reason"] = "none"
        if not isinstance(result.get("stop_reason"), str):
            raise XdbgRpcError("rpc_protocol_error", "x64dbg returned no trace stop reason")

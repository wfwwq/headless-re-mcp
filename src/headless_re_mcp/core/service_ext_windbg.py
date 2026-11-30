"""WinDbg/cdb service methods (optional backend).

Dump analysis is available on Windows only, and the live variants target the
session's debuggee pid and nothing else. Every entry point resolves its client
through ``_windbg_client`` so the platform and cdb path are checked in one place
before a debugger process starts.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from headless_re_mcp.backends.windbg.client import WindbgClient, WindbgError
from headless_re_mcp.backends.x64dbg.client import XdbgRpcError
from headless_re_mcp.config import Settings
from headless_re_mcp.core.models import Result
from headless_re_mcp.core.results import _failure, _success
from headless_re_mcp.core.service_ext_support import (
    _record_backend,
    _require_debuggee_pid,
    _timeline_append,
)
from headless_re_mcp.core.session import SessionRegistry
from headless_re_mcp.platform_support import unsupported_on_platform_details

JsonObject = dict[str, Any]


class WindbgAnalysisMixin:
    """WinDbg dump and live debuggee queries."""

    settings: Settings
    registry: SessionRegistry

    def windbg_open_dump(
        self,
        dump_path: str,
        commands: list[str] | None = None,
        timeout: float = 60.0,
        kernel: bool = False,
    ) -> Result[JsonObject]:
        try:
            client = _windbg_client(self)
            data = client.open_dump(
                Path(dump_path),
                commands or ["lm"],
                timeout=timeout,
                kernel=kernel,
            )
            return _success(data, backend="windbg")
        except WindbgError as exc:
            return _failure(XdbgRpcError(exc.code, exc.message, details=dict(exc.details)))
        except BaseException as exc:
            return _failure(exc)

    def windbg_threads(self, dump_path: str, timeout: float = 60.0) -> Result[JsonObject]:
        try:
            client = _windbg_client(self)
            return _success(client.threads(Path(dump_path), timeout=timeout), backend="windbg")
        except WindbgError as exc:
            return _failure(XdbgRpcError(exc.code, exc.message, details=dict(exc.details)))
        except BaseException as exc:
            return _failure(exc)

    def windbg_modules(self, dump_path: str, timeout: float = 60.0) -> Result[JsonObject]:
        try:
            client = _windbg_client(self)
            return _success(client.modules(Path(dump_path), timeout=timeout), backend="windbg")
        except WindbgError as exc:
            return _failure(XdbgRpcError(exc.code, exc.message, details=dict(exc.details)))
        except BaseException as exc:
            return _failure(exc)

    def windbg_disasm(
        self,
        dump_path: str,
        address: str | int,
        length: int = 16,
        timeout: float = 60.0,
    ) -> Result[JsonObject]:
        try:
            client = _windbg_client(self)
            return _success(
                client.disasm(Path(dump_path), address, length=length, timeout=timeout),
                backend="windbg",
            )
        except WindbgError as exc:
            return _failure(XdbgRpcError(exc.code, exc.message, details=dict(exc.details)))
        except BaseException as exc:
            return _failure(exc)

    def windbg_attach(self, session_id: str, timeout: float = 30.0) -> Result[JsonObject]:
        try:
            pid = _require_debuggee_pid(self, session_id)
            client = _windbg_client(self)
            data = client.attach(pid, allowed_pid=pid, timeout=timeout)
            _record_backend(self, session_id, "windbg", pid=pid)
            _timeline_append(
                self, session_id, "windbg.attach", "windbg noninvasive attach probe", pid=pid
            )
            return _success(data, session_id=session_id, backend="windbg")
        except WindbgError as exc:
            return _failure(
                XdbgRpcError(exc.code, exc.message, details=dict(exc.details)),
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def windbg_live_threads(self, session_id: str, timeout: float = 30.0) -> Result[JsonObject]:
        try:
            pid = _require_debuggee_pid(self, session_id)
            client = _windbg_client(self)
            data = client.live_threads(pid, allowed_pid=pid, timeout=timeout)
            _timeline_append(
                self, session_id, "windbg.live_threads", "windbg live threads", pid=pid
            )
            return _success(data, session_id=session_id, backend="windbg")
        except WindbgError as exc:
            return _failure(
                XdbgRpcError(exc.code, exc.message, details=dict(exc.details)),
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def windbg_live_modules(self, session_id: str, timeout: float = 30.0) -> Result[JsonObject]:
        try:
            pid = _require_debuggee_pid(self, session_id)
            client = _windbg_client(self)
            data = client.live_modules(pid, allowed_pid=pid, timeout=timeout)
            _timeline_append(
                self, session_id, "windbg.live_modules", "windbg live modules", pid=pid
            )
            return _success(data, session_id=session_id, backend="windbg")
        except WindbgError as exc:
            return _failure(
                XdbgRpcError(exc.code, exc.message, details=dict(exc.details)),
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def windbg_live_disasm(
        self,
        session_id: str,
        address: str | int,
        length: int = 16,
        timeout: float = 30.0,
    ) -> Result[JsonObject]:
        try:
            pid = _require_debuggee_pid(self, session_id)
            client = _windbg_client(self)
            data = client.live_disasm(
                pid, address, allowed_pid=pid, length=length, timeout=timeout
            )
            _timeline_append(
                self,
                session_id,
                "windbg.live_disasm",
                "windbg live disasm",
                pid=pid,
                address=str(address),
            )
            return _success(data, session_id=session_id, backend="windbg")
        except WindbgError as exc:
            return _failure(
                XdbgRpcError(exc.code, exc.message, details=dict(exc.details)),
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)


def _windbg_client(service: Any) -> WindbgClient:
    """Resolve the cdb client through ``service_ext``.

    The suite substitutes both ``service_ext.WindbgClient`` and
    ``service_ext.is_windows_host`` to reach the dump paths on a non-Windows
    host, so both are resolved there at call time.
    """
    from headless_re_mcp.core import service_ext

    if not service_ext.is_windows_host():
        raise WindbgError(
            "unsupported_on_platform",
            "WinDbg/cdb is available only on Windows",
            **unsupported_on_platform_details("windbg"),
        )
    cdb = getattr(service.settings, "cdb", None)
    allow_kernel = bool(getattr(service.settings, "windbg_allow_kernel", False))
    return service_ext.WindbgClient(Path(cdb) if cdb else None, allow_kernel=allow_kernel)

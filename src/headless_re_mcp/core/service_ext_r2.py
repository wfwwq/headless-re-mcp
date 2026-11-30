"""radare2 service methods (optional backend).

Every entry point is a whitelisted command set run against the session binary;
there is no raw command passthrough. A session that is closing, closed or
failed is refused before r2 starts, so a late call cannot leave an r2 process
behind for a session that is already gone.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from headless_re_mcp.backends.r2.client import R2Client, R2Error
from headless_re_mcp.backends.x64dbg.client import XdbgRpcError
from headless_re_mcp.config import Settings
from headless_re_mcp.core.models import Result, SessionState
from headless_re_mcp.core.results import _failure, _success
from headless_re_mcp.core.service_ext_support import _record_backend, _timeline_append
from headless_re_mcp.core.session import InvalidStateTransition, SessionRegistry

JsonObject = dict[str, Any]


def _r2_client(service: Any) -> R2Client:
    """Build the r2 client through ``service_ext``.

    The suite substitutes ``service_ext.R2Client`` so these paths run without
    radare2, so the class is resolved there at call time rather than bound into
    this module. It is also the one place the configured binary is applied.
    """
    from headless_re_mcp.core import service_ext

    exe = getattr(service.settings, "r2", None)
    return service_ext.R2Client(Path(exe) if exe else None)


class R2AnalysisMixin:
    """radare2 queries over the session binary."""

    settings: Settings
    registry: SessionRegistry

    def r2_open(self, session_id: str, timeout: float = 30.0) -> Result[JsonObject]:
        try:
            session = self.registry.get(session_id)
            if session.state in {
                SessionState.CLOSING,
                SessionState.CLOSED,
                SessionState.FAILED,
            }:
                raise InvalidStateTransition(
                    f"r2.open cannot run in {session.state.value} state"
                )
            client = _r2_client(self)
            data = client.open(session.require_binary(), timeout=timeout)
            session = self.registry.get(session_id)
            if session.state in {
                SessionState.CLOSING,
                SessionState.CLOSED,
                SessionState.FAILED,
            }:
                raise InvalidStateTransition(
                    f"r2.open cannot run in {session.state.value} state"
                )
            _record_backend(self, session_id, "radare2", endpoint="pipe")
            _timeline_append(self, session_id, "r2.open", "r2 binary open validated")
            return _success(data, session_id=session_id, backend="radare2")
        except R2Error as exc:
            return _failure(
                XdbgRpcError(exc.code, exc.message, details=dict(exc.details)),
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def r2_info(self, session_id: str, timeout: float = 30.0) -> Result[JsonObject]:
        return _r2_request(self, session_id, ["i"], timeout=timeout)

    def r2_functions(self, session_id: str, timeout: float = 30.0) -> Result[JsonObject]:
        return _r2_request(self, session_id, ["aa", "aflj"], timeout=timeout)

    def r2_strings(self, session_id: str, timeout: float = 30.0) -> Result[JsonObject]:
        return _r2_request(self, session_id, ["izj"], timeout=timeout)

    def r2_imports(self, session_id: str, timeout: float = 30.0) -> Result[JsonObject]:
        return _r2_request(self, session_id, ["iij"], timeout=timeout)

    def r2_exports(self, session_id: str, timeout: float = 30.0) -> Result[JsonObject]:
        return _r2_request(self, session_id, ["iEj"], timeout=timeout)

    def r2_disasm(
        self, session_id: str, address: int, count: int = 32, timeout: float = 30.0
    ) -> Result[JsonObject]:
        try:
            session = self.registry.get(session_id)
            if session.state in {
                SessionState.CLOSING,
                SessionState.CLOSED,
                SessionState.FAILED,
            }:
                raise InvalidStateTransition(
                    f"r2.disasm cannot run in {session.state.value} state"
                )
            client = _r2_client(self)
            data = client.disasm(session.require_binary(), address, count=count, timeout=timeout)
            session = self.registry.get(session_id)
            if session.state in {
                SessionState.CLOSING,
                SessionState.CLOSED,
                SessionState.FAILED,
            }:
                raise InvalidStateTransition(
                    f"r2.disasm cannot run in {session.state.value} state"
                )
            _timeline_append(
                self, session_id, "r2.disasm", "r2 disasm", address=address, count=count
            )
            return _success(data, session_id=session_id, backend="radare2")
        except R2Error as exc:
            return _failure(
                XdbgRpcError(exc.code, exc.message, details=dict(exc.details)),
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def r2_xrefs(self, session_id: str, address: int, timeout: float = 30.0) -> Result[JsonObject]:
        try:
            session = self.registry.get(session_id)
            if session.state in {
                SessionState.CLOSING,
                SessionState.CLOSED,
                SessionState.FAILED,
            }:
                raise InvalidStateTransition(
                    f"r2.xrefs cannot run in {session.state.value} state"
                )
            client = _r2_client(self)
            data = client.xrefs(session.require_binary(), address, timeout=timeout)
            session = self.registry.get(session_id)
            if session.state in {
                SessionState.CLOSING,
                SessionState.CLOSED,
                SessionState.FAILED,
            }:
                raise InvalidStateTransition(
                    f"r2.xrefs cannot run in {session.state.value} state"
                )
            _timeline_append(self, session_id, "r2.xrefs", "r2 xrefs", address=address)
            return _success(data, session_id=session_id, backend="radare2")
        except R2Error as exc:
            return _failure(
                XdbgRpcError(exc.code, exc.message, details=dict(exc.details)),
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)


def _r2_request(
    service: Any, session_id: str, commands: list[str], *, timeout: float
) -> Result[JsonObject]:
    try:
        session = service.registry.get(session_id)
        if session.state in {
            SessionState.CLOSING,
            SessionState.CLOSED,
            SessionState.FAILED,
        }:
            raise InvalidStateTransition(
                f"r2 request cannot run in {session.state.value} state"
            )
        client = _r2_client(service)
        data = client.run(session.require_binary(), commands, timeout=timeout)
        session = service.registry.get(session_id)
        if session.state in {
            SessionState.CLOSING,
            SessionState.CLOSED,
            SessionState.FAILED,
        }:
            raise InvalidStateTransition(
                f"r2 request cannot run in {session.state.value} state"
            )
        _record_backend(service, session_id, "radare2", endpoint="pipe")
        _timeline_append(
            service, session_id, "r2.request", "r2 whitelist command", commands=commands
        )
        return _success(data, session_id=session_id, backend="radare2")
    except R2Error as exc:
        return _failure(
            XdbgRpcError(exc.code, exc.message, details=dict(exc.details)),
            session_id=session_id,
        )
    except BaseException as exc:
        return _failure(exc, session_id=session_id)

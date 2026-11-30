"""Ghidra service methods (optional backend).

Analysis and every export run as a headless subprocess against a per-session
project under the artifact root, and an export the backend wrote is registered
as an artifact so retention can reclaim it. A terminal session is refused before
the JVM work starts.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from headless_re_mcp.backends.ghidra.client import GhidraClient, GhidraError
from headless_re_mcp.backends.x64dbg.client import XdbgRpcError
from headless_re_mcp.config import Settings
from headless_re_mcp.core.models import Result, SessionState
from headless_re_mcp.core.results import _failure, _success
from headless_re_mcp.core.service_ext_support import (
    _record_artifact,
    _record_backend,
    _timeline_append,
)
from headless_re_mcp.core.session import InvalidStateTransition, SessionRegistry, file_sha256

JsonObject = dict[str, Any]


def _ghidra_client(service: Any) -> GhidraClient:
    """Build the Ghidra client through ``service_ext``.

    The suite substitutes ``service_ext.GhidraClient`` so these paths run
    without a JVM, so the class is resolved there at call time rather than bound
    into this module.
    """
    from headless_re_mcp.core import service_ext

    return service_ext.GhidraClient(home=getattr(service.settings, "ghidra_home", None))


class GhidraAnalysisMixin:
    """Ghidra analysis and exports for the session binary."""

    settings: Settings
    registry: SessionRegistry

    def ghidra_analyze(self, session_id: str, timeout: float = 120.0) -> Result[JsonObject]:
        try:
            session = self.registry.get(session_id)
            if session.state in {
                SessionState.CLOSING,
                SessionState.CLOSED,
                SessionState.FAILED,
            }:
                raise InvalidStateTransition(
                    f"ghidra.analyze cannot run in {session.state.value} state"
                )
            client = _ghidra_client(self)
            project = self.settings.artifact_root.expanduser().resolve() / "ghidra" / session_id
            data = client.analyze_binary(session.require_binary(), project, timeout=timeout)
            session = self.registry.get(session_id)
            if session.state in {
                SessionState.CLOSING,
                SessionState.CLOSED,
                SessionState.FAILED,
            }:
                raise InvalidStateTransition(
                    f"ghidra.analyze cannot run in {session.state.value} state"
                )
            _record_backend(self, session_id, "ghidra", endpoint=str(project))
            _timeline_append(self, session_id, "ghidra.analyze", "ghidra analyze finished")
            return _success(data, session_id=session_id, backend="ghidra")
        except GhidraError as exc:
            return _failure(
                XdbgRpcError(exc.code, exc.message, details=dict(exc.details)),
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def ghidra_functions(
        self, session_id: str, limit: int = 256, timeout: float = 180.0
    ) -> Result[JsonObject]:
        return _ghidra_export(self, session_id, "functions", limit=limit, timeout=timeout)

    def ghidra_symbols(
        self, session_id: str, limit: int = 256, timeout: float = 180.0
    ) -> Result[JsonObject]:
        return _ghidra_export(self, session_id, "symbols", limit=limit, timeout=timeout)

    def ghidra_xrefs(
        self, session_id: str, address: str | int, limit: int = 256, timeout: float = 180.0
    ) -> Result[JsonObject]:
        return _ghidra_export(
            self, session_id, "xrefs", limit=limit, address=address, timeout=timeout
        )

    def ghidra_decompile(
        self, session_id: str, address: str | int, timeout: float = 180.0
    ) -> Result[JsonObject]:
        return _ghidra_export(self, session_id, "decompile", address=address, timeout=timeout)


def _ghidra_export(
    service: Any,
    session_id: str,
    mode: str,
    *,
    limit: int = 256,
    address: str | int | None = None,
    timeout: float = 180.0,
) -> Result[JsonObject]:
    try:
        session = service.registry.get(session_id)
        if session.state in {
            SessionState.CLOSING,
            SessionState.CLOSED,
            SessionState.FAILED,
        }:
            raise InvalidStateTransition(
                f"ghidra.{mode} cannot run in {session.state.value} state"
            )
        client = _ghidra_client(service)
        project = service.settings.artifact_root.expanduser().resolve() / "ghidra" / session_id
        if mode == "functions":
            data = client.functions(session.require_binary(), project, limit=limit, timeout=timeout)
        elif mode == "symbols":
            data = client.symbols(session.require_binary(), project, limit=limit, timeout=timeout)
        elif mode == "xrefs":
            if address is None:
                raise GhidraError("invalid_params", "address required for ghidra.xrefs")
            data = client.xrefs(
                session.require_binary(), project, address, limit=limit, timeout=timeout
            )
        elif mode == "decompile":
            if address is None:
                raise GhidraError("invalid_params", "address required for ghidra.decompile")
            data = client.decompile(session.require_binary(), project, address, timeout=timeout)
        else:
            raise GhidraError("invalid_params", "unknown ghidra export mode", mode=mode)
        session = service.registry.get(session_id)
        if session.state in {
            SessionState.CLOSING,
            SessionState.CLOSED,
            SessionState.FAILED,
        }:
            raise InvalidStateTransition(
                f"ghidra.{mode} cannot run in {session.state.value} state"
            )
        _record_backend(service, session_id, "ghidra", endpoint=str(project))
        _timeline_append(service, session_id, f"ghidra.{mode}", f"ghidra {mode} export")
        export_path = data.get("export_path")
        if isinstance(export_path, str) and Path(export_path).is_file():
            exported = Path(export_path)
            # Hashed in chunks like every other artifact here: a full-program
            # decompilation is the one export big enough to matter.
            art = _record_artifact(
                service,
                session_id=session_id,
                kind=f"ghidra_{mode}",
                path=export_path,
                sha256=file_sha256(exported),
                source=f"ghidra.{mode}",
                size=exported.stat().st_size,
            )
            data["artifact_id"] = art["id"]
        return _success(data, session_id=session_id, backend="ghidra")
    except GhidraError as exc:
        return _failure(
            XdbgRpcError(exc.code, exc.message, details=dict(exc.details)),
            session_id=session_id,
        )
    except BaseException as exc:
        return _failure(exc, session_id=session_id)

"""Local frida service methods (single pid, PE sessions).

A local hook or memory read is bounded to the session's own debuggee pid: the
pid comes from the dynamic state, and the client is handed the same pid as its
allowed boundary, so a stale session cannot address another process. Device
frida (spawn/attach over USB, emulator or remote) is a separate surface in
``service_frida`` with its own per-session authorization record.

The client is built through ``_frida_client``, which resolves the class against
``service_ext``: that is the module a test substitutes to exercise these paths
without a frida runtime.
"""

from __future__ import annotations

from typing import Any

from headless_re_mcp.backends.frida.client import FridaClient, FridaError
from headless_re_mcp.backends.x64dbg.client import XdbgRpcError
from headless_re_mcp.core.models import Result, SessionState
from headless_re_mcp.core.results import _failure, _success
from headless_re_mcp.core.service_ext_support import (
    _record_backend,
    _require_debuggee_pid,
    _timeline_append,
)
from headless_re_mcp.core.session import InvalidStateTransition, SessionRegistry

JsonObject = dict[str, Any]


def _frida_client() -> FridaClient:
    """Build the frida client through ``service_ext``.

    The suite substitutes ``service_ext.FridaClient`` to run the hook path
    without a frida runtime, so the class is resolved there at call time rather
    than bound into this module.
    """
    from headless_re_mcp.core import service_ext

    return service_ext.FridaClient()


class FridaAnalysisMixin:
    """Local, single-pid frida probes for the session debuggee."""

    registry: SessionRegistry

    def frida_attach(self, session_id: str) -> Result[JsonObject]:
        try:
            pid = _require_debuggee_pid(self, session_id)
            client = _frida_client()
            data = client.attach(pid, allowed_pid=pid)
            _record_backend(self, session_id, "frida", pid=pid)
            _timeline_append(self, session_id, "frida.attach", "frida probe attach", pid=pid)
            return _success(data, session_id=session_id, backend="frida")
        except FridaError as exc:
            return _failure(
                XdbgRpcError(exc.code, exc.message, details=dict(exc.details)),
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def frida_modules(self, session_id: str, limit: int = 64) -> Result[JsonObject]:
        try:
            pid = _require_debuggee_pid(self, session_id)
            client = _frida_client()
            data = client.modules(pid, allowed_pid=pid, limit=limit)
            _timeline_append(
                self, session_id, "frida.modules", "frida modules listed", count=data.get("count")
            )
            return _success(data, session_id=session_id, backend="frida")
        except FridaError as exc:
            return _failure(
                XdbgRpcError(exc.code, exc.message, details=dict(exc.details)),
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def frida_exports(
        self, session_id: str, module_name: str, limit: int = 64
    ) -> Result[JsonObject]:
        try:
            pid = _require_debuggee_pid(self, session_id)
            client = _frida_client()
            data = client.exports(pid, module_name, allowed_pid=pid, limit=limit)
            _timeline_append(
                self,
                session_id,
                "frida.exports",
                "frida exports listed",
                module=module_name,
                count=data.get("count"),
            )
            return _success(data, session_id=session_id, backend="frida")
        except FridaError as exc:
            return _failure(
                XdbgRpcError(exc.code, exc.message, details=dict(exc.details)),
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def frida_memory_read(
        self, session_id: str, address: int, size: int
    ) -> Result[JsonObject]:
        try:
            pid = _require_debuggee_pid(self, session_id)
            client = _frida_client()
            data = client.memory_read(pid, address, size, allowed_pid=pid)
            return _success(data, session_id=session_id, backend="frida")
        except FridaError as exc:
            return _failure(
                XdbgRpcError(exc.code, exc.message, details=dict(exc.details)),
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def frida_hook_template(self, session_id: str, template: str = "noop") -> Result[JsonObject]:
        try:
            client = _frida_client()
            # A device-connected session (APK/web) hooks its authorised device
            # pid; a PE session keeps the local single-pid behaviour unchanged.
            session = self.registry.get(session_id)
            auth = session.metadata.get("frida_authorized")
            if isinstance(auth, dict) and auth.get("pids"):
                # Enforce the same open-session invariant the other device frida
                # ops get from _frida_auth: a retained CLOSING/CLOSED/FAILED
                # session still resolves and still carries frida_authorized
                # (close transitions state but never clears metadata), so without
                # this a late hook.template would inject a script into a device
                # process for a session that is already gone. The PE branch below
                # is already guarded -- _require_debuggee_pid fails once the
                # debuggee is cleared on close.
                if session.state in {
                    SessionState.CLOSING,
                    SessionState.CLOSED,
                    SessionState.FAILED,
                }:
                    raise InvalidStateTransition(
                        f"frida.hook.template cannot run in {session.state.value} state"
                    )
                pid = int(auth["pids"][-1])
                data = client.hook_template_device(
                    auth.get("device_id"), pid, template, allowed_pids=auth.get("pids", [])
                )
            else:
                pid = _require_debuggee_pid(self, session_id)
                data = client.hook_template(pid, template, allowed_pid=pid)
            _timeline_append(
                self,
                session_id,
                "frida.hook",
                "frida hook template injected as a probe (not resident)",
                template=template,
            )
            return _success(data, session_id=session_id, backend="frida")
        except FridaError as exc:
            return _failure(
                XdbgRpcError(exc.code, exc.message, details=dict(exc.details)),
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

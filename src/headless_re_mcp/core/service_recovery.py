"""Session recovery: re-open dead backends, or rebuild a failed session.

Recovery is deliberate rather than implicit. A crashed dynamic backend comes
back attached to nothing, so the caller decides whether to relaunch, and a
FAILED session is rebuilt as a fresh one over the same binary instead of being
revived with invariants that already broke. Behaviour is unchanged by the move.

The declarations below name the members this mixin borrows from the rest of
``AnalysisService``; mypy checks them against the real definitions."""

from __future__ import annotations

from contextlib import suppress
from typing import TYPE_CHECKING, Any

from headless_re_mcp.backends.x64dbg.client import XdbgRpcError
from headless_re_mcp.core.application_services import ApplicationServices
from headless_re_mcp.core.health import BackendHealthMonitor
from headless_re_mcp.core.models import BackendKind, Result, RpcError, SessionState
from headless_re_mcp.core.results import _failure, _success
from headless_re_mcp.core.runtime_state import (
    BackendRuntimeOwner,
    BackendRuntimePhase,
    WorkflowStateOwner,
)
from headless_re_mcp.core.session import InvalidStateTransition, SessionRegistry
from headless_re_mcp.workflows.runtime import WorkflowRuntime

if TYPE_CHECKING:
    from headless_re_mcp.core.service_backends import _BackendRuntime

JsonObject = dict[str, Any]


class RecoveryMixin:
    """session.recover and the replacement rebuild behind a FAILED session."""

    registry: SessionRegistry
    services: ApplicationServices
    _runtime_owner: BackendRuntimeOwner[_BackendRuntime]
    _workflow_owner: WorkflowStateOwner[WorkflowRuntime]
    _health: BackendHealthMonitor

    if TYPE_CHECKING:

        def create_session(
            self, binary: str, target: str | None = None
        ) -> Result[JsonObject]: ...

        def close_session(self, session_id: str) -> Result[JsonObject]: ...

        def open_static(self, session_id: str) -> Result[JsonObject]: ...

        def open_dynamic(self, session_id: str) -> Result[JsonObject]: ...

        def _stop_event_drain(self, runtime: _BackendRuntime) -> None: ...

        def _finalize_trace_after_worker_loss(self, session_id: str, *, reason: str) -> None: ...

    def session_recover(
        self,
        session_id: str,
        backends: list[str] | None = None,
    ) -> Result[JsonObject]:
        """Re-open backends whose worker process died, without resuming execution.

        Recovery is deliberate rather than implicit: a crashed dynamic backend
        comes back attached to nothing, so the caller decides whether to relaunch.
        Live backends are kept as-is, and by default only backends this session
        already had are restored.
        """
        try:
            session = self.registry.get(session_id)
            if session.state in {SessionState.CLOSING, SessionState.CLOSED}:
                raise InvalidStateTransition(
                    f"session cannot be recovered in {session.state.value} state"
                )
            if backends:
                requested = _recover_backend_kinds(backends)
            else:
                # A crashed backend is dropped from session.backends, so the
                # runtime phase is the only durable "this died" signal.
                attached = set(session.backends)
                requested = tuple(
                    kind
                    for kind in (BackendKind.IDA, BackendKind.X64DBG)
                    if kind in attached
                    or self._runtime_owner.phase(session_id, kind)
                    is BackendRuntimePhase.FAILED
                )
            if session.state is SessionState.FAILED:
                # FAILED is terminal by design, so recovery rebuilds the session
                # instead of quietly reviving one whose invariants already broke.
                return self._recover_by_replacement(
                    session_id,
                    str(session.locator or session.binary or ""),
                    requested,
                )

            entries: list[JsonObject] = []
            for kind in requested:
                backend = self._runtime_owner.get(session_id, kind)
                if backend is not None and self._worker_is_alive(backend):
                    entries.append(self._restore_backend_transport(kind, backend))
                    continue
                if backend is not None:
                    # A worker can die without anything having called into it, so
                    # the runtime is still registered and reconnecting would say
                    # "kept" about a process that no longer exists. IDA makes this
                    # unmissable: its transport is the worker's own pipes, so there
                    # is nothing to rebuild and the caller would be told the
                    # session recovered right before the next call fails.
                    self._discard_dead_runtime(session_id, kind)
                entries.append(self._reopen_backend(session_id, kind))
            return self._recover_outcome(
                {
                    "backends": entries,
                    "requested": [kind.value for kind in requested],
                    "replaced": False,
                    "session_id": session_id,
                    "recovered": sum(
                        1
                        for item in entries
                        if item["action"] in {"reopened", "reconnected"} and item["ok"]
                    ),
                    "kept": sum(1 for item in entries if item["action"] == "kept"),
                    "failed": sum(1 for item in entries if not item["ok"]),
                },
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    @staticmethod
    def _recover_outcome(payload: JsonObject, *, session_id: str) -> Result[JsonObject]:
        """Fail the envelope when any requested backend did not come back.

        Callers that only read ``ok`` used to treat a replacement with
        ``failed > 0`` as recovered and keep issuing calls against a dead id.
        """
        try:
            failed = int(payload.get("failed") or 0)
        except (TypeError, ValueError):
            failed = 0
        if failed <= 0:
            return _success(payload, session_id=session_id)
        return Result[JsonObject](
            ok=False,
            data=payload,
            error=RpcError(
                code="recovery_failed",
                message=f"recovery finished with {failed} failed backend(s)",
                details={"session_id": session_id, "failed": failed},
                retryable=True,
            ),
            meta={"session_id": session_id},
        )

    @staticmethod
    def _worker_is_alive(runtime: _BackendRuntime) -> bool:
        """Treat a worker that reports no exit code as running.

        A backend that does not expose ``exit_code`` cannot be judged dead, and
        inventing a death would tear down a session that is working.
        """
        return getattr(runtime.worker, "exit_code", None) is None

    def _discard_dead_runtime(self, session_id: str, kind: BackendKind) -> None:
        """Drop the registration of a worker whose process is gone.

        Unlike ``_fail_runtime`` this leaves the session state alone: recovery is
        about to open a replacement, and moving the session to FAILED here would
        make the very next open refuse to run.
        """
        runtime = self._runtime_owner.pop(session_id, kind)
        if runtime is None:
            return
        if kind == BackendKind.X64DBG:
            self._stop_event_drain(runtime)
        with suppress(BaseException):
            runtime.worker.terminate()
        if kind == BackendKind.X64DBG:
            self._workflow_owner.clear(session_id)
            self._finalize_trace_after_worker_loss(session_id, reason="worker_died")
        self._health.forget(session_id)
        with suppress(KeyError, InvalidStateTransition):
            self.registry.detach_backend(session_id, kind)

    @staticmethod
    def _restore_backend_transport(kind: BackendKind, runtime: _BackendRuntime) -> JsonObject:
        """Rebuild a live backend's dropped connection, or report it as healthy.

        A transport fault kills the connection but not the worker, so the
        backend is still registered. Reporting it as kept would leave the caller
        with a session that fails every later call and a recovery tool that
        claims there was nothing to do.
        """
        worker = runtime.worker
        reconnect = getattr(worker, "reconnect", None)
        connected = getattr(worker, "transport_connected", True)
        if connected or not callable(reconnect):
            return {"backend": kind.value, "action": "kept", "ok": True}
        entry: JsonObject = {"backend": kind.value, "action": "reconnected", "ok": True}
        try:
            reconnect()
        except BaseException as exc:  # noqa: BLE001 - reported per backend
            entry["ok"] = False
            entry["error"] = {"code": type(exc).__name__, "message": str(exc)}
        return entry

    def _reopen_backend(self, session_id: str, kind: BackendKind) -> JsonObject:
        opened = (
            self.open_static(session_id)
            if kind == BackendKind.IDA
            else self.open_dynamic(session_id)
        )
        entry: JsonObject = {
            "backend": kind.value,
            "action": "reopened",
            "ok": bool(opened.ok),
        }
        if not opened.ok and opened.error is not None:
            entry["error"] = opened.error.model_dump(mode="json")
        return entry

    def _recover_by_replacement(
        self,
        session_id: str,
        binary: str,
        requested: tuple[BackendKind, ...],
    ) -> Result[JsonObject]:
        """Rebuild a failed session as a fresh one over the same binary."""
        # Snapshot facts first: close_session may trim the old id, and a
        # surviving IDA worker still holds the database lock until that close.
        knowledge = self.services.artifacts.list_knowledge(session_id, limit=500)
        with suppress(BaseException):
            self.close_session(session_id)
        created = self.create_session(binary)
        if not created.ok or created.data is None:
            return created
        payload = created.data.get("session")
        if not isinstance(payload, dict):
            raise XdbgRpcError(
                "rpc_protocol_error",
                "session creation did not return a session object",
            )
        replacement_id = str(payload["id"])
        self._rebind_recovered_knowledge(knowledge, replacement_id)
        entries: list[JsonObject] = []
        for kind in requested:
            if entries and not entries[-1]["ok"]:
                # One failed backend marks the whole session failed, so opening
                # the next one would only add a confusing cascade error.
                entries.append(
                    {
                        "backend": kind.value,
                        "action": "skipped",
                        "ok": False,
                        "reason": "an earlier backend failed, leaving the session unusable",
                    }
                )
                continue
            entries.append(self._reopen_backend(replacement_id, kind))
        return self._recover_outcome(
            {
                "backends": entries,
                "requested": [kind.value for kind in requested],
                "replaced": True,
                "previous_session_id": session_id,
                "session_id": replacement_id,
                "recovered": sum(1 for item in entries if item["ok"]),
                "kept": 0,
                "failed": sum(1 for item in entries if not item["ok"]),
            },
            session_id=replacement_id,
        )

    def _rebind_recovered_knowledge(
        self,
        snapshot: JsonObject,
        replacement_id: str,
    ) -> None:
        """Replay facts onto the replacement id after a FAILED session rebuild."""
        entries = snapshot.get("entries")
        if not isinstance(entries, list):
            return
        for item in entries:
            if not isinstance(item, dict):
                continue
            kind = item.get("kind")
            key = item.get("key")
            value = item.get("value")
            if not isinstance(kind, str) or not isinstance(key, str):
                continue
            payload = value if isinstance(value, dict) else {}
            with suppress(BaseException):
                self.services.artifacts.record_knowledge(
                    session_id=replacement_id,
                    kind=kind,
                    key=key,
                    value=payload,
                )


def _recover_backend_kinds(backends: list[str]) -> tuple[BackendKind, ...]:
    """Normalise caller backend names, rejecting anything unrecognised."""
    kinds: list[BackendKind] = []
    for raw in backends:
        name = str(raw).strip().casefold()
        if name in {"ida", "static"}:
            kind = BackendKind.IDA
        elif name in {"x64dbg", "dynamic"}:
            kind = BackendKind.X64DBG
        else:
            raise ValueError("backends entries must be one of: ida, static, x64dbg, dynamic")
        if kind not in kinds:
            kinds.append(kind)
    return tuple(kinds)

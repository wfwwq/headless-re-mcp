"""Backend worker protocols, the per-session runtime, and the open/close switch.

A session owns at most one static (IDA) and one dynamic (x64dbg) worker. This
module declares what a worker has to provide, the runtime record that pairs it
with its event cursors and locks, and the open, abandon, observe and close
paths that register and release one. Behaviour is unchanged by the move.

The declarations below name the members this mixin borrows from the rest of
``AnalysisService``; mypy checks them against the real definitions."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from threading import Event, RLock
from typing import TYPE_CHECKING, Any, Protocol, cast

from headless_re_mcp.backends.apk import ApkClient
from headless_re_mcp.backends.ida.client import IdaWorkerClient
from headless_re_mcp.backends.x64dbg.client import XdbgRpcError
from headless_re_mcp.config import Settings
from headless_re_mcp.core.event_drain import EventDrainPump
from headless_re_mcp.core.event_log import PersistentDebugEventLog
from headless_re_mcp.core.events import DebugEventBatch, DebugEventCursor
from headless_re_mcp.core.health import BackendHealthMonitor
from headless_re_mcp.core.models import (
    Architecture,
    BackendHandle,
    BackendKind,
    Result,
    RpcError,
    Session,
    SessionState,
    TargetKind,
    TargetMismatch,
)
from headless_re_mcp.core.repository import AnalysisRepository
from headless_re_mcp.core.results import _failure, _success
from headless_re_mcp.core.retention import ArtifactRetention
from headless_re_mcp.core.runtime_state import (
    BackendRuntimeOwner,
    DebuggeeSnapshot,
    DebuggeeStateOwner,
    UnpackStateOwner,
    WorkflowStateOwner,
)
from headless_re_mcp.core.service_ext import note_session_closed
from headless_re_mcp.core.session import InvalidStateTransition, SessionRegistry
from headless_re_mcp.platform_support import unsupported_on_platform_details
from headless_re_mcp.unpack.session import UnpackSessionState
from headless_re_mcp.workflows.runtime import WorkflowRuntime, create_workflow_runtime

if TYPE_CHECKING:
    from headless_re_mcp.core.runtime_state import TraceStateOwner

JsonObject = dict[str, Any]


class BackendWorker(Protocol):
    @property
    def pid(self) -> int: ...

    @property
    def capabilities(self) -> frozenset[str]: ...

    @property
    def metadata(self) -> JsonObject: ...

    def request(
        self,
        command: str,
        params: JsonObject | None = None,
        *,
        timeout: float = 120.0,
    ) -> JsonObject: ...

    def close(self, *, timeout: float = 15.0) -> None: ...

    def terminate(self) -> None: ...


class DynamicWorker(BackendWorker, Protocol):
    def read_events(
        self,
        cursor: int,
        *,
        limit: int = 100,
        timeout: float = 10.0,
    ) -> DebugEventBatch: ...

    def wait_for_state(
        self,
        states: set[str],
        *,
        timeout: float = 30.0,
        after_event_sequence: int | None = None,
        transition_event_kinds: frozenset[str] = frozenset(),
    ) -> JsonObject: ...


StaticWorker = BackendWorker
StaticWorkerFactory = Callable[[Session, Settings], BackendWorker]
DynamicWorkerFactory = Callable[[Session, Settings], DynamicWorker]


@dataclass(slots=True)
class _BackendRuntime:
    worker: BackendWorker
    lock: RLock = field(default_factory=RLock)
    event_cursor: DebugEventCursor | None = None
    # Drain cursor runs ahead of event_cursor and fills event_log for true replay.
    drain_cursor: DebugEventCursor | None = None
    event_log: PersistentDebugEventLog | None = None
    event_drain_pump: EventDrainPump | None = None
    drain_lock: RLock = field(default_factory=RLock)
    consume_peek_cursor: int | None = None
    # Set when an event batch reports dropped>0; cleared by a fresh modules.list.
    snapshot_resync_required: bool = False
    navigation_cancel: Event = field(default_factory=Event)


class BackendsMixin:
    """Open, abandon, observe and close the workers behind a session."""

    settings: Settings
    registry: SessionRegistry
    repository: AnalysisRepository
    _lock: RLock
    _static_worker_factory: StaticWorkerFactory
    _dynamic_worker_factory: DynamicWorkerFactory
    _runtime_owner: BackendRuntimeOwner[_BackendRuntime]
    _workflow_owner: WorkflowStateOwner[WorkflowRuntime]
    _unpack_owner: UnpackStateOwner[UnpackSessionState]
    _debuggee_owner: DebuggeeStateOwner
    _trace_owner: TraceStateOwner[Any]
    _health: BackendHealthMonitor
    _retention: ArtifactRetention

    if TYPE_CHECKING:

        def close_session(self, session_id: str) -> Result[JsonObject]: ...

        def _clear_unpack_cancel(self, session_id: str) -> None: ...

        def _forget_session_work_dirs(self, session_id: str) -> None: ...

        def _forget_session_debug_events(self, session_id: str) -> None: ...

        def _finalize_trace_after_worker_loss(self, session_id: str, *, reason: str) -> None: ...

    def _open_static(self, session_id: str) -> Result[JsonObject]:
        return self._open_backend(
            session_id,
            kind=BackendKind.IDA,
            metadata_key="static",
            worker_prefix="ida",
            endpoint_scheme="stdio",
            factory=self._static_worker_factory,
        )

    def _open_dynamic(self, session_id: str) -> Result[JsonObject]:
        return self._open_backend(
            session_id,
            kind=BackendKind.X64DBG,
            metadata_key="dynamic",
            worker_prefix="x64dbg",
            endpoint_scheme="xdbg-rpc",
            factory=self._dynamic_worker_factory,
        )

    def _open_backend(
        self,
        session_id: str,
        *,
        kind: BackendKind,
        metadata_key: str,
        worker_prefix: str,
        endpoint_scheme: str,
        factory: StaticWorkerFactory,
    ) -> Result[JsonObject]:
        from headless_re_mcp.core.service import PersistentDebugEventLog

        opening_session = False
        try:
            # Claim under the lock, then let go of it. begin_open is itself the
            # atomic claim, so holding the service-wide lock across the launch
            # bought nothing and cost everything else its turn: an IDA worker has
            # 300 seconds to start, and every other session's open and close
            # waited behind it.
            with self._lock:
                session = self.registry.get(session_id)
                existing = self._runtime_owner.get(session_id, kind)
                if existing is not None:
                    if session.state in {
                        SessionState.CLOSING,
                        SessionState.CLOSED,
                        SessionState.FAILED,
                    }:
                        raise InvalidStateTransition(
                            f"cannot reuse {kind.value} in {session.state.value} state"
                        )
                    return _success(
                        {
                            "session": _session_json(session),
                            "backend": existing.worker.metadata,
                            "reused": True,
                        }
                    )
                if session.state not in {
                    SessionState.CREATED,
                    SessionState.READY,
                    SessionState.RUNNING,
                    SessionState.SUSPENDED,
                }:
                    raise InvalidStateTransition(
                        f"{metadata_key}.open cannot run in {session.state.value} state"
                    )

                opening_session = session.state == SessionState.CREATED
                if opening_session:
                    self.registry.transition(session_id, SessionState.OPENING)
                self._runtime_owner.begin_open(session_id, kind)

            launched: BackendWorker | None = None
            event_log: PersistentDebugEventLog | None = None
            drain_cursor: DebugEventCursor | None = None
            event_cursor: DebugEventCursor | None = None
            try:
                launched = factory(session, self.settings)
                if launched is None:
                    raise RuntimeError("backend factory returned no worker")
                if kind == BackendKind.X64DBG:
                    event_cursor = DebugEventCursor()
                    drain_cursor = DebugEventCursor()
                    log_dir = self.settings.artifact_root / "debug-events" / session_id
                    event_log = PersistentDebugEventLog(log_dir / "events.sqlite3")
            except BaseException as exc:
                self._abandon_open(
                    session_id, kind, opening_session=opening_session, cause=exc
                )
                self._release_partial_backend_open(launched, event_log)
                raise
            worker = launched

            with self._lock:
                runtime: _BackendRuntime | None = None
                try:
                    # Re-checked because the lock was released: a session that was
                    # already READY can be closed while its second backend starts,
                    # and registering into it would leak this worker.
                    current = self.registry.get(session_id)
                    if current.state in {SessionState.CLOSING, SessionState.CLOSED}:
                        raise InvalidStateTransition(
                            f"session was closed while {kind.value} was opening"
                        )
                    workflow = (
                        create_workflow_runtime() if kind == BackendKind.X64DBG else None
                    )
                    runtime = _BackendRuntime(
                        worker,
                        event_cursor=event_cursor,
                        drain_cursor=drain_cursor,
                        event_log=event_log,
                    )
                    if (
                        kind == BackendKind.X64DBG
                        and event_log is not None
                        and drain_cursor is not None
                        and hasattr(worker, "read_events")
                        and bool(getattr(self.settings, "debug_event_background_drain", True))
                    ):
                        pump = EventDrainPump(
                            cast(DynamicWorker, worker),
                            drain_cursor,
                            event_log,
                            lock=runtime.drain_lock,
                        )
                        runtime.event_drain_pump = pump
                        pump.start()
                    self._runtime_owner.put(session_id, kind, runtime)
                    if self._health.interval_s > 0:
                        self._health.start()
                    if workflow is not None:
                        self._workflow_owner.put(session_id, workflow)
                    handle = BackendHandle(
                        kind=kind,
                        worker_id=f"{worker_prefix}:{session_id}",
                        pid=worker.pid,
                        endpoint=f"{endpoint_scheme}://pid/{worker.pid}",
                        capabilities=worker.capabilities,
                    )
                    self.registry.attach_backend(session_id, handle)
                    self.registry.update_metadata(
                        session_id,
                        {metadata_key: worker.metadata, "restored": False},
                    )
                    if opening_session:
                        current = self.registry.transition(session_id, SessionState.READY)
                    else:
                        current = self.registry.get(session_id)
                except BaseException as exc:
                    self._abandon_open(
                        session_id, kind, opening_session=opening_session, cause=exc
                    )
                    if runtime is not None:
                        self._stop_event_drain(runtime)
                    self._release_partial_backend_open(worker, event_log)
                    raise
            return _success(
                {
                    "session": _session_json(current),
                    "backend": worker.metadata,
                    "reused": False,
                }
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id, backend=kind.value)

    def _abandon_open(
        self,
        session_id: str,
        kind: BackendKind,
        *,
        opening_session: bool,
        cause: BaseException | None = None,
    ) -> None:
        """Release a claim that will not become a runtime."""
        with self._lock:
            self._runtime_owner.fail(session_id, kind)
            if opening_session:
                # A refused PE open on an APK/web session is not a crashed
                # worker. FAILED would brick later tools on that session.
                target = (
                    SessionState.CREATED
                    if isinstance(cause, TargetMismatch)
                    else SessionState.FAILED
                )
                with suppress(KeyError, InvalidStateTransition):
                    self.registry.transition(session_id, target)

    @staticmethod
    def _release_partial_backend_open(
        worker: BackendWorker | None,
        event_log: PersistentDebugEventLog | None,
    ) -> None:
        """Tear down a worker/log that never became a registered runtime."""
        if event_log is not None:
            with suppress(BaseException):
                event_log.close()
        if worker is not None:
            with suppress(BaseException):
                worker.terminate()

    def _close_session(self, session_id: str) -> Result[JsonObject]:
        result: Result[JsonObject]
        runtimes: list[tuple[BackendKind, Any]] = []
        session: Session | None = None
        web_backend = None
        proxy_backend = None
        apk_binary = None
        with self._lock:
            try:
                session = self.registry.get(session_id)
                if session.state == SessionState.CLOSED:
                    result = _success({"session": _session_json(session), "already_closed": True})
                    note_session_closed(self, session_id, result)
                    return result
                if session.state is SessionState.OPENING:
                    # Opening no longer holds the service-wide lock, so a close
                    # can arrive mid-launch instead of queueing behind it. Say
                    # what to do about it rather than leaving the caller with the
                    # state machine's "opening -> closing is not allowed".
                    raise InvalidStateTransition(
                        "session is still opening its first backend; "
                        "close it once that open returns"
                    )
                self.registry.transition(session_id, SessionState.CLOSING)
                runtimes = self._runtime_owner.pop_session(session_id)
                self._health.forget(session_id)
                self._workflow_owner.clear(session_id)
                self._unpack_owner.clear(session_id)
                self._clear_unpack_cancel(session_id)
                self._debuggee_owner.clear(session_id)
                web_backend = getattr(self, "_web_backend", None)
                proxy_backend = getattr(self, "_proxy_backend", None)
                if session.target is TargetKind.APK and session.binary is not None:
                    apk_binary = session.binary
            except BaseException as exc:
                result = _failure(exc, session_id=session_id)
                note_session_closed(self, session_id, result)
                return result

        # Browser/proxy teardown can block for tens of seconds. Doing it under
        # the service lock froze every other session; a throw after pop_session
        # also leaked the debugger workers. Both stay outside the lock and
        # cannot skip the worker-close loop below.
        if web_backend is not None:
            with suppress(BaseException):
                web_backend.close(session_id)
        if proxy_backend is not None:
            with suppress(BaseException):
                proxy_backend.stop(session_id)
        if apk_binary is not None:
            with suppress(BaseException):
                ApkClient.release(apk_binary)
        self._forget_session_work_dirs(session_id)

        close_errors: list[tuple[BackendKind, BaseException]] = []
        for kind, runtime in runtimes:
            if kind == BackendKind.X64DBG:
                self._stop_event_drain(runtime)
            with runtime.lock:
                try:
                    runtime.worker.close()
                except BaseException as exc:
                    close_errors.append((kind, exc))
                    # Terminate is already the fallback for a failed close, and
                    # it can throw in its own right: on Windows the worker's
                    # temporary userdir is often still held when it runs. Letting
                    # that escape stranded the session in CLOSING, which accepts
                    # only CLOSED or FAILED, after the runtime had already been
                    # popped and nothing held the worker any more.
                    with suppress(BaseException):
                        runtime.worker.terminate()
            if kind == BackendKind.X64DBG:
                self._finalize_trace_after_worker_loss(
                    session_id,
                    reason="session_closed" if not close_errors else "worker_close_failed",
                )

        # Cleared only now: the loop above is what finalises and registers a
        # trace whose worker went away, and it needs the state to do it.
        self._trace_owner.clear(session_id)
        # Drain/log must be closed first -- Windows will not unlink an open
        # sqlite file. The file is not an artifact, so GC never sees it.
        self._forget_session_debug_events(session_id)

        # A caller that closes sessions one at a time never reaches close_all, so
        # without this the sweep thread outlives every backend it existed for.
        if not self._runtime_owner.snapshot():
            self._health.stop()
        self._release_adb_forwards_if_idle()

        assert session is not None
        try:
            for kind in tuple(session.backends):
                self.registry.detach_backend(session_id, kind)
            if close_errors:
                self.registry.transition(session_id, SessionState.FAILED)
            closed = self.registry.transition(session_id, SessionState.CLOSED)
        except BaseException as exc:
            result = _failure(exc, session_id=session_id)
            note_session_closed(self, session_id, result)
            return result
        if close_errors:
            kind, error = close_errors[0]
            result = _failure(
                error,
                session_id=session_id,
                backend=kind.value,
                state=closed.state.value,
                close_error_count=len(close_errors),
            )
            note_session_closed(self, session_id, result)
            return result
        result = _success({"session": _session_json(closed), "already_closed": False})
        note_session_closed(self, session_id, result)
        # Closing a session is the natural retention checkpoint: it is the moment
        # an analysis stops producing artifacts, and it is infrequent enough that
        # a throttled collection never lands on a hot path.
        self._retention.maybe_collect(self.repository)
        self._release_adb_forwards_if_idle()
        return result

    def close_all(self) -> Result[JsonObject]:
        session_ids = [session.id for session in self.registry.list()]
        errors: list[JsonObject] = []
        closed = 0
        for session_id in session_ids:
            result = self.close_session(session_id)
            if result.ok:
                closed += 1
            elif result.error is not None:
                errors.append(
                    {
                        "session_id": session_id,
                        "error": result.error.model_dump(mode="json"),
                    }
                )
        self._health.stop()
        web_backend = getattr(self, "_web_backend", None)
        if web_backend is not None:
            web_backend.close_all()
        proxy_backend = getattr(self, "_proxy_backend", None)
        if proxy_backend is not None:
            proxy_backend.close_all()
        adb_backend = getattr(self, "_adb_backend", None)
        if adb_backend is not None:
            with suppress(BaseException):
                adb_backend.release_forwards()
        if errors:
            return Result[JsonObject](
                ok=False,
                error=RpcError(
                    code="close_all_failed",
                    message="one or more sessions failed to close cleanly",
                    details={"closed": closed, "errors": errors},
                ),
            )
        return _success({"closed": closed})

    def _release_adb_forwards_if_idle(self) -> None:
        """Drop process-owned adb forwards once no Android session remains."""
        live = [
            session
            for session in self.registry.list()
            if session.target is TargetKind.APK
            and session.state
            not in {SessionState.CLOSED, SessionState.FAILED, SessionState.CLOSING}
        ]
        if live:
            return
        adb_backend = getattr(self, "_adb_backend", None)
        if adb_backend is None:
            return
        with suppress(BaseException):
            adb_backend.release_forwards()

    def _require_current_runtime(
        self,
        session_id: str,
        kind: BackendKind,
        runtime: _BackendRuntime,
    ) -> None:
        if not self._runtime_owner.is_current(session_id, kind, runtime):
            raise InvalidStateTransition(f"session backend is closing: {session_id}")

    def _observe_debuggee_state(self, session_id: str, state: JsonObject) -> JsonObject:
        session = self.registry.get(session_id)
        handle = session.backends.get(BackendKind.X64DBG)
        debugger_pid = handle.pid if handle is not None else None
        return cast(
            JsonObject,
            self._debuggee_owner.observe(
                session_id,
                state,
                debugger_pid=debugger_pid,
            ),
        )

    def _annotate_debuggee_pids(
        self,
        session_id: str,
        state: JsonObject,
    ) -> JsonObject:
        """Attach debuggee/debugger PID fields without changing lifecycle state."""
        session = self.registry.get(session_id)
        handle = session.backends.get(BackendKind.X64DBG)
        process_id = state.get("process_id")
        snapshot = DebuggeeSnapshot(
            state=str(state.get("state") or "unknown"),
            debuggee_pid=(
                process_id if isinstance(process_id, int) and process_id > 0 else None
            ),
            debugger_pid=handle.pid if handle is not None else None,
        )
        return cast(JsonObject, DebuggeeStateOwner.annotate(state, snapshot))

    def _stop_event_drain(self, runtime: _BackendRuntime) -> None:
        pump = runtime.event_drain_pump
        runtime.event_drain_pump = None
        if pump is not None:
            with suppress(Exception):
                pump.stop()
        log = runtime.event_log
        runtime.event_log = None
        if log is not None:
            with suppress(Exception):
                log.close()


def _create_ida_worker(session: Session, settings: Settings) -> StaticWorker:
    return IdaWorkerClient(session.require_pe(), settings)


def _create_xdbg_worker(session: Session, settings: Settings) -> DynamicWorker:
    from headless_re_mcp.core.service import XdbgClient, os

    session.require_pe()
    if os.name != "nt":
        raise XdbgRpcError(
            "unsupported_on_platform",
            "x64dbg headless RPC is available only on Windows",
            details=unsupported_on_platform_details("x64dbg"),
        )
    architecture = session.require_architecture()
    executable = {
        Architecture.X86: settings.x64dbg_headless_x86,
        Architecture.X64: settings.x64dbg_headless_x64,
    }[architecture]
    if executable is None:
        variable = (
            "HEADLESS_RE_X64DBG_HEADLESS_X86"
            if architecture == Architecture.X86
            else "HEADLESS_RE_X64DBG_HEADLESS_X64"
        )
        raise XdbgRpcError(
            "backend_unavailable",
            f"x64dbg {architecture.value} headless executable is not configured",
            details={"environment_variable": variable},
        )
    return XdbgClient(
        executable,
        architecture,
        hidden_desktop=settings.hidden_desktop,
    )


def _session_json(session: Session) -> JsonObject:
    value = session.model_dump(mode="json")
    if not isinstance(value, dict):
        raise TypeError("session model did not serialize to an object")
    return value

from __future__ import annotations

import os as os  # noqa: F401 - re-exported; the x64dbg factory reads it here
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from math import isfinite
from threading import Event
from time import monotonic, sleep
from typing import Any, Literal, cast

from headless_re_mcp.backends.adb import AdbBackend
from headless_re_mcp.backends.ida.client import IdaWorkerError
from headless_re_mcp.backends.proxy import ProxyBackend
from headless_re_mcp.backends.web import WebBackend
from headless_re_mcp.backends.x64dbg.client import XdbgClient as XdbgClient
from headless_re_mcp.backends.x64dbg.client import XdbgRpcError
from headless_re_mcp.backends.x64dbg.stealth import (
    apply_profile as apply_profile,
)
from headless_re_mcp.backends.x64dbg.stealth import (
    inspect_layout as inspect_layout,
)
from headless_re_mcp.backends.x64dbg.stealth import (
    stealth_hint_profile as stealth_hint_profile,
)
from headless_re_mcp.config import Settings
from headless_re_mcp.core.addressing import (
    AddressSyncError,
    ModuleMapping,
    RebasedModuleMapping,
    build_main_module_mapping,
    build_rebased_module_mapping,
)
from headless_re_mcp.core.application_services import (
    ApplicationServices,
    ArtifactApplicationService,
    DynamicApplicationService,
    InteractionApplicationService,
    RuntimeApplicationService,
)
from headless_re_mcp.core.event_drain import drain_native_into_log
from headless_re_mcp.core.event_log import (
    PersistentDebugEventLog as PersistentDebugEventLog,
)
from headless_re_mcp.core.events import (
    DEFAULT_DEBUG_EVENT_BATCH,
    MAX_DEBUG_EVENT_BATCH,
    DebugEventBatch,
    DebugEventCursor,
    DebugEventProtocolError,
)
from headless_re_mcp.core.health import BackendHealthMonitor
from headless_re_mcp.core.limits import (
    MAX_WORKFLOW_TIMEOUT,
)
from headless_re_mcp.core.models import (
    BackendKind,
    ModuleSelector,
    Result,
    RpcError,
    SessionState,
    TargetKind,
)
from headless_re_mcp.core.readiness import readiness_report as readiness_report
from headless_re_mcp.core.repository import AnalysisRepository, SqliteAnalysisRepository
from headless_re_mcp.core.results import _failure, _success
from headless_re_mcp.core.retention import (
    DEFAULT_MAX_TOTAL_BYTES,
    ArtifactRetention,
    UsageCache,
)
from headless_re_mcp.core.runtime_state import (
    BackendRuntimeOwner,
    DebuggeeStateOwner,
    TraceStateOwner,
    UnpackStateOwner,
    WorkflowStateOwner,
)
from headless_re_mcp.core.service_apk import ApkAnalysisMixin
from headless_re_mcp.core.service_artifacts import (
    ArtifactsMixin,
)
from headless_re_mcp.core.service_artifacts import (
    _exeinfope_log_path as _exeinfope_log_path,
)
from headless_re_mcp.core.service_artifacts import (
    _is_safe_session_segment as _is_safe_session_segment,
)
from headless_re_mcp.core.service_artifacts import (
    _session_artifact_roots as _session_artifact_roots,
)
from headless_re_mcp.core.service_artifacts import (
    _session_owns_artifact_path as _session_owns_artifact_path,
)
from headless_re_mcp.core.service_artifacts import (
    _write_die_artifact as _write_die_artifact,
)
from headless_re_mcp.core.service_artifacts import (
    _write_exeinfope_artifact as _write_exeinfope_artifact,
)
from headless_re_mcp.core.service_backends import (
    BackendsMixin,
    DynamicWorkerFactory,
    StaticWorkerFactory,
    _create_ida_worker,
    _create_xdbg_worker,
    _session_json,
)
from headless_re_mcp.core.service_backends import (
    BackendWorker as BackendWorker,
)
from headless_re_mcp.core.service_backends import (
    DynamicWorker as DynamicWorker,
)
from headless_re_mcp.core.service_backends import (
    StaticWorker as StaticWorker,
)
from headless_re_mcp.core.service_backends import (
    _BackendRuntime as _BackendRuntime,
)
from headless_re_mcp.core.service_detect import DetectAnalysisMixin
from headless_re_mcp.core.service_device import DeviceAnalysisMixin
from headless_re_mcp.core.service_dotnet import DotnetAnalysisMixin
from headless_re_mcp.core.service_dynamic_inspect import DynamicInspectMixin
from headless_re_mcp.core.service_ext import (
    _DEBUG_EVENT_BUDGET_PER_BATCH,
    ExtAnalysisMixin,
    _timeline_append,
    note_session_created,
)
from headless_re_mcp.core.service_frida import FridaDeviceMixin
from headless_re_mcp.core.service_health import HealthMixin
from headless_re_mcp.core.service_jsre import JsReAnalysisMixin
from headless_re_mcp.core.service_proxy import ProxyAnalysisMixin
from headless_re_mcp.core.service_recovery import RecoveryMixin
from headless_re_mcp.core.service_static import StaticAnalysisMixin
from headless_re_mcp.core.service_stealth import StealthMixin
from headless_re_mcp.core.service_trace import (
    TraceMixin,
    _instruction_pointer,
    _TraceArtifactState,
)
from headless_re_mcp.core.service_ui import UiAutomationMixin
from headless_re_mcp.core.service_unpack import UnpackMixin
from headless_re_mcp.core.service_unpack_cli import UnpackCliMixin
from headless_re_mcp.core.service_web import WebAnalysisMixin
from headless_re_mcp.core.service_workflow import WorkflowAnalysisMixin
from headless_re_mcp.core.service_workspace import WorkspaceMixin
from headless_re_mcp.core.session import (
    InvalidStateTransition,
    SessionRegistry,
    hydrate_persisted_sessions,
)
from headless_re_mcp.core.windows import (
    is_pid_alive,
)
from headless_re_mcp.detection.die import DieScanResult, scan_with_die
from headless_re_mcp.detection.exeinfope import (
    ExeinfopeScanResult,
    scan_with_exeinfope,
)
from headless_re_mcp.dotnet.de4dot import run_de4dot
from headless_re_mcp.dotnet.net_reactor_slayer import (
    run_net_reactor_slayer,
)
from headless_re_mcp.unpack.scylla import (
    run_scylla,
)
from headless_re_mcp.unpack.session import (
    UnpackSessionState,
)
from headless_re_mcp.unpack.upx import (
    UpxResult,
    test_upx,
    unpack_upx,
)
from headless_re_mcp.unpack.vmp_dumper import (
    run_vmp_dumper,
)
from headless_re_mcp.unpack.xvlkc import (
    run_xvlkc,
)
from headless_re_mcp.workflows.breakpoints import (
    BreakpointOperation,
    BreakpointOperationKind,
)
from headless_re_mcp.workflows.engine import (
    WorkflowState,
    WorkflowTransition,
    cancel_workflow_navigation,
    consume_workflow_events,
    start_workflow_navigation,
    timeout_workflow_navigation,
)
from headless_re_mcp.workflows.executor import (
    WorkflowExecutionError,
    execute_workflow_transition,
)
from headless_re_mcp.workflows.models import WorkflowInvariantError
from headless_re_mcp.workflows.navigation import EventPattern, NavigationStatus
from headless_re_mcp.workflows.runtime import (
    WorkflowRunStatus,
    WorkflowRuntime,
    advance_workflow_runtime,
    fail_workflow_runtime,
)

JsonObject = dict[str, Any]


DieScanner = Callable[..., DieScanResult]
ExeinfopeScanner = Callable[..., ExeinfopeScanResult]
UpxTester = Callable[..., UpxResult]
UpxUnpacker = Callable[..., UpxResult]


@dataclass(slots=True)
class _ServiceWorkflowPort:
    service: AnalysisService
    session_id: str
    runtime: _BackendRuntime

    def resume(self, *, timeout: float) -> None:
        self.service._workflow_resume_locked(self.session_id, self.runtime, timeout=timeout)

    def ensure_paused(self, *, timeout: float) -> None:
        self.service._workflow_ensure_paused_locked(
            self.session_id,
            self.runtime,
            timeout=timeout,
        )

    def apply_breakpoint(
        self,
        operation: BreakpointOperation,
        *,
        timeout: float,
    ) -> None:
        self.service._workflow_apply_breakpoint_locked(
            self.session_id,
            self.runtime,
            operation,
            timeout=timeout,
        )

    def refresh_modules(
        self,
        selectors: Mapping[str, ModuleSelector],
        *,
        timeout: float,
    ) -> dict[str, RebasedModuleMapping | None]:
        return self.service._workflow_refresh_modules_locked(
            self.session_id,
            self.runtime,
            selectors,
            timeout=timeout,
        )


# rpc_transport_error is deliberately absent: the client raises it only after
# confirming the worker is still running (a dead one raises worker_exited), so it
# means the connection broke and not the backend. Failing the runtime for it
# terminated x64dbg and the debuggee it owned, destroying the very session the
# next call would have reconnected.
_FATAL_WORKER_ERRORS = frozenset(
    {
        "analyzer_window_detected",
        "rpc_peer_mismatch",
        "rpc_protocol_error",
        "worker_exited",
        "worker_protocol_error",
    }
)
# Consumer-side cursor bookkeeping must not map to rpc_protocol_error: that
# code is fatal and would tear down x64dbg and the debuggee it still owns.
_CONSUMER_CURSOR_ERROR = "event_cursor_inconsistent"
_MAX_WORKFLOW_EVENT_BUDGET = 100_000
_OEP_REGION_SNAPSHOT_LIMIT = 512
_RUN_CONTROL_TRANSITION_EVENTS: dict[str, frozenset[str]] = {
    "debug.resume": frozenset({"debug.resumed"}),
    "debug.step_into": frozenset({"debug.resumed", "debug.stepped"}),
    "debug.step_over": frozenset({"debug.resumed", "debug.stepped"}),
}


class AnalysisService(
    DynamicInspectMixin,
    UiAutomationMixin,
    TraceMixin,
    UnpackMixin,
    StaticAnalysisMixin,
    DetectAnalysisMixin,
    DotnetAnalysisMixin,
    UnpackCliMixin,
    WorkflowAnalysisMixin,
    ApkAnalysisMixin,
    DeviceAnalysisMixin,
    FridaDeviceMixin,
    JsReAnalysisMixin,
    WebAnalysisMixin,
    ProxyAnalysisMixin,
    WorkspaceMixin,
    ExtAnalysisMixin,
    RecoveryMixin,
    BackendsMixin,
    StealthMixin,
    ArtifactsMixin,
    HealthMixin,
):
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        registry: SessionRegistry | None = None,
        worker_factory: StaticWorkerFactory | None = None,
        static_worker_factory: StaticWorkerFactory | None = None,
        dynamic_worker_factory: DynamicWorkerFactory | None = None,
        die_scanner: DieScanner | None = None,
        exeinfope_scanner: ExeinfopeScanner | None = None,
        upx_tester: UpxTester | None = None,
        upx_unpacker: UpxUnpacker | None = None,
        de4dot_runner: Any | None = None,
        net_reactor_slayer_runner: Any | None = None,
        xvlkc_runner: Any | None = None,
        vmp_dumper_runner: Any | None = None,
        scylla_runner: Any | None = None,
        repository: AnalysisRepository | None = None,
    ) -> None:
        if worker_factory is not None and static_worker_factory is not None:
            raise ValueError("configure worker_factory or static_worker_factory, not both")
        self.settings = settings or Settings.load()
        self.registry = registry or SessionRegistry()
        self._static_worker_factory = static_worker_factory or worker_factory or _create_ida_worker
        self._dynamic_worker_factory = dynamic_worker_factory or _create_xdbg_worker
        self._die_scanner = die_scanner or scan_with_die
        self._exeinfope_scanner = exeinfope_scanner or scan_with_exeinfope
        self._upx_tester = upx_tester or test_upx
        self._upx_unpacker = upx_unpacker or unpack_upx
        self._de4dot_runner = de4dot_runner or run_de4dot
        self._net_reactor_slayer_runner = net_reactor_slayer_runner or run_net_reactor_slayer
        self._xvlkc_runner = xvlkc_runner or run_xvlkc
        self._vmp_dumper_runner = vmp_dumper_runner or run_vmp_dumper
        self._scylla_runner = scylla_runner or run_scylla
        self.repository = repository or SqliteAnalysisRepository(self.settings.artifact_root)
        hydrate_persisted_sessions(self.registry, self.repository)
        # Long-lived optional backends are owned here so concurrent tool calls
        # cannot each construct one. Both constructors are cheap and import
        # nothing: playwright and mitmproxy are only imported on first use.
        self._web_backend = WebBackend()
        self._proxy_backend = ProxyBackend()
        self._adb_backend = AdbBackend(getattr(self.settings, "adb", None))
        self._runtime_owner: BackendRuntimeOwner[_BackendRuntime] = BackendRuntimeOwner()
        self._workflow_owner: WorkflowStateOwner[WorkflowRuntime] = WorkflowStateOwner()
        self._unpack_owner: UnpackStateOwner[UnpackSessionState] = UnpackStateOwner()
        self._unpack_cancel_events: dict[str, Event] = {}
        self._trace_owner: TraceStateOwner[_TraceArtifactState] = TraceStateOwner()
        self._debuggee_owner = DebuggeeStateOwner(self.registry)

        # Compatibility views for callers and existing tests. Ownership stays in the
        # dedicated state components above; new code must use those components.
        self._runtimes = self._runtime_owner.items
        self._terminal_workflows = self._workflow_owner.terminal
        self._unpack_sessions = self._unpack_owner.sessions
        self._unpack_protect_snapshots = self._unpack_owner.protection_snapshots
        self._trace_sessions = self._trace_owner.sessions
        self._lock = self._runtime_owner.lock
        # Started when the first backend opens, so a service that never opens one
        # does not leave a sweep thread behind.
        self._health = BackendHealthMonitor(
            self._runtime_owner,
            interval_s=float(getattr(self.settings, "health_check_interval_s", 5.0)),
        )
        self._retention = ArtifactRetention(
            max_total_bytes=int(
                getattr(self.settings, "artifact_max_total_bytes", DEFAULT_MAX_TOTAL_BYTES)
            )
        )
        self._artifact_usage = UsageCache()
        self.services = ApplicationServices(
            runtime=RuntimeApplicationService(self, self._runtime_owner),
            dynamic=DynamicApplicationService(self, self._debuggee_owner),
            interaction=InteractionApplicationService(self),
            artifacts=ArtifactApplicationService(self, self.repository),
            workflow_state=self._workflow_owner,
            unpack_state=self._unpack_owner,
            trace_state=self._trace_owner,
        )

    def create_session(self, binary: str, target: str | None = None) -> Result[JsonObject]:
        try:
            kind = TargetKind(target) if target else None
            session = self.registry.create(binary, target=kind)
            result = _success({"session": _session_json(session)})
            note_session_created(self, binary, result)
            return result
        except BaseException as exc:
            return _failure(exc)

    def get_session(self, session_id: str) -> Result[JsonObject]:
        try:
            return _success({"session": _session_json(self.registry.get(session_id))})
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def list_sessions(self, offset: int = 0, limit: int | None = None) -> Result[JsonObject]:
        """Page the in-process session list.

        Closed sessions are already capped in the registry. Open ones are not,
        and session.list used to return every one of them. Measured at 3000
        open web sessions: 878 KiB. A page of 100 is 29 KiB. ``limit=None``
        keeps the unpaged reply for the web console, which is not the agent.
        """
        sessions = [_session_json(session) for session in self.registry.list()]
        total = len(sessions)
        start = max(0, int(offset))
        if limit is None:
            page = sessions[start:]
        else:
            cap = max(1, min(int(limit), 1000))
            page = sessions[start : start + cap]
        return _success(
            {
                "sessions": page,
                "count": len(page),
                "total": total,
                "offset": start,
                "has_more": start + len(page) < total,
            }
        )

    def open_static(self, session_id: str) -> Result[JsonObject]:
        return self.services.runtime.open_static(session_id)

    def open_dynamic(self, session_id: str) -> Result[JsonObject]:
        try:
            already_open = session_id in self._runtime_owner.active_session_ids(
                BackendKind.X64DBG
            )
            stealth = (
                {}
                if already_open
                else self._prepare_launch_stealth(session_id, stealth_profile=None)
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id, backend=BackendKind.X64DBG.value)
        stealth.pop("implicit_open", None)
        opened = self.services.runtime.open_dynamic(session_id)
        if opened.ok and opened.data is not None and stealth:
            data = dict(opened.data)
            data.update(stealth)
            return _success(
                data, session_id=session_id, backend=BackendKind.X64DBG.value
            )
        return opened

    def close_session(self, session_id: str) -> Result[JsonObject]:
        return self.services.runtime.close_session(session_id)

    def _unpack_cancel_event(self, session_id: str) -> Event:
        """Return the session's unpack-cancel latch, creating one only while live.

        Creation is serialized with close's CLOSING transition under the
        service lock: an unpack operation racing a close used to re-insert an
        Event after close had cleared it, retaining one latch per closed
        session forever. An existing latch is still returned in terminal
        states so unpack.cancel can stop an in-flight orchestration after a
        backend failure.
        """
        with self._lock:
            event = self._unpack_cancel_events.get(session_id)
            if event is not None:
                return event
            self._require_session_live_for_unpack(session_id)
            event = Event()
            self._unpack_cancel_events[session_id] = event
            return event

    def _reset_unpack_cancel(self, session_id: str) -> Event:
        with self._lock:
            self._require_session_live_for_unpack(session_id)
            event = Event()
            self._unpack_cancel_events[session_id] = event
            return event

    def _require_session_live_for_unpack(self, session_id: str) -> None:
        session = self.registry.get(session_id)
        if session.state in {
            SessionState.CLOSING,
            SessionState.CLOSED,
            SessionState.FAILED,
        }:
            raise InvalidStateTransition(
                f"unpack operation cannot run in {session.state.value} state"
            )

    def _signal_unpack_cancel(self, session_id: str) -> None:
        self._unpack_cancel_event(session_id).set()

    def _clear_unpack_cancel(self, session_id: str) -> None:
        event = self._unpack_cancel_events.pop(session_id, None)
        if event is not None:
            event.set()

    def dynamic_state(self, session_id: str) -> Result[JsonObject]:
        return self.services.dynamic.state(session_id)

    def _dynamic_state(self, session_id: str) -> Result[JsonObject]:
        result = self._dynamic_request(session_id, "debug.state")
        if not result.ok or result.data is None:
            return result
        annotated = self._observe_debuggee_state(session_id, dict(result.data))
        return Result[JsonObject](ok=True, data=annotated, error=None, meta=dict(result.meta))

    def dynamic_events(
        self,
        session_id: str,
        *,
        limit: int = DEFAULT_DEBUG_EVENT_BATCH,
        timeout: float = 10.0,
        advance_consume_cursor: bool = False,
    ) -> Result[JsonObject]:
        if type(limit) is not int or not 1 <= limit <= MAX_DEBUG_EVENT_BATCH:
            return _failure(
                ValueError(f"limit must be between 1 and {MAX_DEBUG_EVENT_BATCH}"),
                session_id=session_id,
            )
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not isfinite(timeout)
            or not 0 < timeout <= 30.0
        ):
            return _failure(
                ValueError("timeout must be greater than 0 and at most 30 seconds"),
                session_id=session_id,
            )
        # The poll budget starts before the lock, not after: a 100 ms peek used
        # to queue indefinitely behind a 30-second run-control call that owned
        # the runtime, blocked on a wait the caller never asked to share.
        deadline = monotonic() + float(timeout)
        try:
            runtime = self._runtime(session_id, BackendKind.X64DBG)
            if not runtime.lock.acquire(timeout=max(0.0, deadline - monotonic())):
                raise XdbgRpcError(
                    "timeout",
                    "dynamic.events timed out acquiring the runtime lock",
                    details={"timeout_seconds": float(timeout)},
                    retryable=True,
                )
            try:
                self._require_current_runtime(session_id, BackendKind.X64DBG, runtime)
                if "events.read" not in runtime.worker.capabilities:
                    raise XdbgRpcError(
                        "capability_unavailable",
                        "backend does not provide events.read",
                        details={"capability": "events.read"},
                    )
                cursor = runtime.event_cursor
                drain_cursor = runtime.drain_cursor
                event_log = runtime.event_log
                if cursor is None or drain_cursor is None or event_log is None:
                    raise XdbgRpcError(
                        "rpc_protocol_error",
                        "dynamic runtime has no durable event log",
                    )
                dynamic = cast(DynamicWorker, runtime.worker)
                waiting = self._workflow_navigation_is_waiting(session_id)
                if waiting:
                    # Navigate owns the native ring while WAITING. Serving the
                    # durable log only avoids a second events.read that desyncs
                    # the cursor and used to fail the runtime. Consume advances a
                    # private peek mark; dynamic.events keeps reading from the
                    # navigate-owned cursor so a peek still sees the same page.
                    if advance_consume_cursor:
                        peek_at = (
                            runtime.consume_peek_cursor
                            if runtime.consume_peek_cursor is not None
                            else cursor.value
                        )
                        served = event_log.read_after(peek_at, limit=limit)
                        runtime.consume_peek_cursor = served.batch.next_cursor
                    else:
                        served = event_log.read_after(cursor.value, limit=limit)
                else:
                    runtime.consume_peek_cursor = None
                    # Catch up durable log from the native ring (short polls).
                    drain_native_into_log(
                        dynamic,
                        drain_cursor,
                        event_log,
                        timeout=0.05,
                        max_rounds=64,
                    )
                    served = event_log.read_after(cursor.value, limit=limit)
                    if not served.batch.events and not served.unrecovered_gap:
                        # Long-poll once for new native events, then serve from
                        # the log.  Only the wall-clock remainder is spent here;
                        # the lock wait above already consumed part of the budget.
                        poll_remaining = deadline - monotonic()
                        if poll_remaining > 0:
                            drain_native_into_log(
                                dynamic,
                                drain_cursor,
                                event_log,
                                timeout=poll_remaining,
                                max_rounds=1,
                            )
                            served = event_log.read_after(cursor.value, limit=limit)
                batch = served.batch
                if not waiting:
                    try:
                        cursor.advance(batch)
                    except DebugEventProtocolError as exc:
                        raise XdbgRpcError(
                            _CONSUMER_CURSOR_ERROR,
                            f"x64dbg event cursor is inconsistent: {exc}",
                        ) from exc
                    self._consume_workflow_batch_locked(
                        session_id,
                        runtime,
                        batch,
                        # ``timeout`` bounds the native events.read long-poll.  A UI
                        # burst peek may intentionally use 50 ms, but consuming the
                        # resulting breakpoint event can require a bounded
                        # ensure-paused transition.  Reusing the peek timeout made
                        # that transition fail reliably under full-suite load.
                        timeout=max(5.0, float(timeout)),
                    )
                    if batch.dropped > 0 or served.unrecovered_gap:
                        runtime.snapshot_resync_required = True
                workflow_id = self._require_workflow(session_id).id
                payload = batch.to_dict()
                payload["durable_log"] = True
                payload["replayed_from_store"] = bool(batch.events) and batch.dropped == 0
                payload["unrecovered_gap"] = served.unrecovered_gap
            finally:
                runtime.lock.release()
            result = _success(
                payload,
                session_id=session_id,
                backend=BackendKind.X64DBG.value,
                workflow_id=workflow_id,
            )
            if result.ok and result.data:
                events = result.data.get("events") or []
                # Timeline mirror remains opt-in; durable sqlite log is always on.
                if bool(getattr(self.settings, "persist_debug_events", False)):
                    for event in events[:_DEBUG_EVENT_BUDGET_PER_BATCH]:
                        if not isinstance(event, dict):
                            continue
                        _timeline_append(
                            self,
                            session_id,
                            "debug.event",
                            str(event.get("kind") or "event"),
                            kind=event.get("kind"),
                            data=event.get("data") if isinstance(event.get("data"), dict) else {},
                        )
            return result
        except XdbgRpcError as exc:
            if exc.code in _FATAL_WORKER_ERRORS:
                self._fail_runtime(session_id, BackendKind.X64DBG, failure=exc)
            return _failure(exc, session_id=session_id, backend=BackendKind.X64DBG.value)
        except BaseException as exc:
            return _failure(exc, session_id=session_id, backend=BackendKind.X64DBG.value)

    def dynamic_wait(
        self,
        session_id: str,
        state: str,
        *,
        timeout: float = 30.0,
    ) -> Result[JsonObject]:
        if state not in {"idle", "running", "paused"}:
            return _failure(
                ValueError("state must be idle, running, or paused"),
                session_id=session_id,
            )
        return self._dynamic_request(
            session_id,
            "debug.state",
            wait_for={state},
            timeout=timeout,
        )

    def dynamic_launch(
        self,
        session_id: str,
        *,
        arguments: str = "",
        working_directory: str | None = None,
        timeout: float = 30.0,
        pass_system_breakpoint: bool = False,
        stealth_profile: str | None = None,
    ) -> Result[JsonObject]:
        try:
            session = self.registry.get(session_id)
            params: JsonObject = {"path": str(session.require_pe())}
            stealth = self._prepare_launch_stealth(
                session_id, stealth_profile=stealth_profile
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)
        if arguments:
            params["arguments"] = arguments
        if working_directory is not None:
            params["working_directory"] = working_directory
        if stealth.pop("implicit_open", False):
            opened = self.services.runtime.open_dynamic(session_id)
            if not opened.ok:
                return opened
        launched = self._dynamic_request(
            session_id,
            "debug.launch",
            params,
            wait_for={"paused"},
            timeout=timeout,
        )
        if not launched.ok or not pass_system_breakpoint:
            if launched.ok and launched.data is not None:
                data = dict(launched.data)
                data["pass_system_breakpoint"] = False
                data.update(stealth)
                return _success(data, session_id=session_id, backend=BackendKind.X64DBG.value)
            return launched
        # First pause is typically the system/entry breakpoint; resume once so
        # unpack workflows can continue toward UI/OEP without manual stepping.
        resumed = self._dynamic_request(
            session_id,
            "debug.resume",
            wait_for={"paused", "running"},
            timeout=timeout,
        )
        if not resumed.ok or resumed.data is None:
            return resumed
        data = dict(resumed.data)
        data["pass_system_breakpoint"] = True
        data.update(stealth)
        data["note"] = (
            "Resumed once after initial pause (system/entry breakpoint); "
            "not a guarantee that packer anti-debug or TLS was skipped."
        )
        return _success(data, session_id=session_id, backend=BackendKind.X64DBG.value)

    def dynamic_attach(
        self,
        session_id: str,
        pid: int,
        *,
        timeout: float = 30.0,
        pause_after_attach: bool = False,
    ) -> Result[JsonObject]:
        """Attach to a live process.

        By default accepts either paused or running after attach (GUI-friendly).
        Set ``pause_after_attach=True`` only when the caller needs a stopped target.
        """
        if type(pid) is not int or pid <= 0:
            return _failure(ValueError("pid must be a positive integer"), session_id=session_id)
        if not is_pid_alive(pid):
            return _failure(
                XdbgRpcError(
                    "not_found",
                    "target pid is not alive",
                    details={"pid": pid},
                ),
                session_id=session_id,
            )
        wait_for = {"paused"} if pause_after_attach else {"paused", "running"}
        result = self._dynamic_request(
            session_id,
            "debug.attach",
            {"pid": pid},
            wait_for=wait_for,
            timeout=timeout,
        )
        if not result.ok or result.data is None:
            return result
        if pause_after_attach:
            state = result.data.get("state") if isinstance(result.data, dict) else None
            if isinstance(state, dict) and state.get("state") == "running":
                paused = self.dynamic_pause(session_id, timeout=min(15.0, timeout))
                if not paused.ok:
                    return paused
                result = _success(
                    {"submitted": result.data.get("submitted"), "state": paused.data},
                    session_id=session_id,
                    backend=BackendKind.X64DBG.value,
                )
        # Attach UX: surface child-window hints without granting UI rights.
        annotated: JsonObject = (
            dict(result.data) if isinstance(result.data, dict) else {"state": result.data}
        )
        try:
            from headless_re_mcp.core.process_tree import probe_child_window_candidates

            debuggee = pid
            state_obj = annotated.get("state")
            if isinstance(state_obj, dict):
                proc = state_obj.get("process_id") or state_obj.get("debuggee_pid")
                if isinstance(proc, int) and proc > 0:
                    debuggee = proc
            children = probe_child_window_candidates(debuggee, list_windows_fn=None)
            if children:
                annotated["child_windows_hint"] = "windows_on_child_pids"
                annotated["suggested_child_pids"] = [int(c["pid"]) for c in children]
                annotated["child_candidates"] = children
        except Exception:
            pass
        return _success(
            annotated,
            session_id=session_id,
            backend=BackendKind.X64DBG.value,
        )

    def dynamic_stop(
        self,
        session_id: str,
        *,
        timeout: float = 30.0,
    ) -> Result[JsonObject]:
        return self._dynamic_request(
            session_id,
            "debug.stop",
            wait_for={"idle"},
            timeout=timeout,
        )

    def dynamic_pause(
        self,
        session_id: str,
        *,
        timeout: float = 30.0,
    ) -> Result[JsonObject]:
        return self._dynamic_request(
            session_id,
            "debug.pause",
            wait_for={"paused"},
            timeout=timeout,
        )

    def dynamic_resume(
        self,
        session_id: str,
        *,
        wait_for_pause: bool = False,
        timeout: float = 30.0,
    ) -> Result[JsonObject]:
        return self._dynamic_request(
            session_id,
            "debug.resume",
            wait_for={"paused", "idle"} if wait_for_pause else None,
            timeout=timeout,
        )

    def dynamic_step_into(
        self,
        session_id: str,
        *,
        timeout: float = 30.0,
    ) -> Result[JsonObject]:
        return self._dynamic_request(
            session_id,
            "debug.step_into",
            wait_for={"paused", "idle"},
            timeout=timeout,
        )

    def dynamic_step_over(
        self,
        session_id: str,
        *,
        timeout: float = 30.0,
    ) -> Result[JsonObject]:
        return self._dynamic_request(
            session_id,
            "debug.step_over",
            wait_for={"paused", "idle"},
            timeout=timeout,
        )

    def dynamic_registers_read(self, session_id: str) -> Result[JsonObject]:
        return self._dynamic_request(session_id, "registers.read")

    def dynamic_register_write(
        self,
        session_id: str,
        name: str,
        value: int,
    ) -> Result[JsonObject]:
        return self._dynamic_request(
            session_id,
            "registers.write",
            {"name": name, "value": value},
        )

    def dynamic_memory_read(
        self,
        session_id: str,
        address: int,
        size: int,
    ) -> Result[JsonObject]:
        return self._dynamic_request(
            session_id,
            "memory.read",
            {"address": address, "size": size},
        )

    def dynamic_memory_write(
        self,
        session_id: str,
        address: int,
        data: str,
    ) -> Result[JsonObject]:
        return self._dynamic_request(
            session_id,
            "memory.write",
            {"address": address, "data": data},
        )

    def dynamic_modules(
        self,
        session_id: str,
        *,
        offset: int = 0,
        limit: int = 256,
    ) -> Result[JsonObject]:
        if type(offset) is not int or offset < 0:
            return _failure(
                ValueError("offset must be a non-negative integer"),
                session_id=session_id,
            )
        if type(limit) is not int or not 1 <= limit <= 1024:
            return _failure(
                ValueError("limit must be between 1 and 1024"),
                session_id=session_id,
            )
        result = self._dynamic_request(
            session_id,
            "modules.list",
            {"offset": offset, "limit": limit},
        )
        if result.ok:
            try:
                runtime = self._runtime(session_id, BackendKind.X64DBG)
                with runtime.lock:
                    runtime.snapshot_resync_required = False
            except Exception:  # noqa: BLE001 - clearing the flag is best-effort
                pass
        return result

    def sync_module_preferred_to_runtime(
        self,
        session_id: str,
        selector: ModuleSelector,
        address: int,
    ) -> Result[JsonObject]:
        return self._explicit_module_operation(
            session_id,
            selector,
            source="preferred",
            address=address,
        )

    def sync_module_runtime_to_preferred(
        self,
        session_id: str,
        selector: ModuleSelector,
        address: int,
    ) -> Result[JsonObject]:
        return self._explicit_module_operation(
            session_id,
            selector,
            source="runtime",
            address=address,
        )

    def dynamic_breakpoints(self, session_id: str) -> Result[JsonObject]:
        return self._dynamic_request(session_id, "breakpoints.list")

    def dynamic_breakpoint_set(
        self,
        session_id: str,
        address: int,
        *,
        address_space: str = "runtime",
    ) -> Result[JsonObject]:
        """Set a software breakpoint, rebasing static/RVA coordinates when asked."""
        try:
            target = self._runtime_breakpoint_address(session_id, address, address_space)
        except IdaWorkerError as exc:
            return _failure(exc, session_id=session_id, backend=BackendKind.IDA.value)
        except XdbgRpcError as exc:
            return _failure(exc, session_id=session_id, backend=BackendKind.X64DBG.value)
        except BaseException as exc:
            return _failure(exc, session_id=session_id)
        return self._dynamic_request(
            session_id,
            "breakpoints.set",
            {"address": target},
        )

    def _runtime_breakpoint_address(
        self,
        session_id: str,
        address: int,
        address_space: str,
    ) -> int:
        """Translate a caller coordinate into the live runtime VA."""
        normalized = (address_space or "runtime").strip().casefold()
        if normalized == "runtime":
            return address
        if normalized not in {"static", "rva"}:
            raise ValueError("address_space must be one of: runtime, static, rva")
        mapping = self._main_module_mapping(session_id)
        static_address = (
            address if normalized == "static" else mapping.static.from_rva(address)
        )
        return int(mapping.translate("static", static_address)["runtime"]["address"])

    def dynamic_breakpoint_remove(
        self,
        session_id: str,
        address: int,
    ) -> Result[JsonObject]:
        return self._dynamic_request(
            session_id,
            "breakpoints.remove",
            {"address": address},
        )

    def sync_static_to_runtime(
        self,
        session_id: str,
        address: int,
    ) -> Result[JsonObject]:
        return self._sync_address(session_id, "static", address)

    def sync_runtime_to_static(
        self,
        session_id: str,
        address: int,
    ) -> Result[JsonObject]:
        return self._sync_address(session_id, "runtime", address)

    def resolve_runtime_address(
        self,
        session_id: str,
        address: int,
        *,
        source: str = "static",
    ) -> Result[JsonObject]:
        """Resolve a static VA, module RVA, or runtime VA to the live runtime VA.

        The payload always carries a top-level ``runtime_address`` so a caller can
        act on one field instead of repeating rebase math per coordinate system.
        """
        try:
            if isinstance(address, bool) or type(address) is not int or address < 0:
                raise ValueError("address must be a non-negative integer")
            normalized = (source or "static").strip().casefold()
            if normalized not in {"static", "rva", "runtime"}:
                raise ValueError("source must be one of: static, rva, runtime")
            mapping = self._main_module_mapping(session_id)
            if normalized == "rva":
                data = mapping.translate("static", mapping.static.from_rva(address))
            elif normalized == "runtime":
                data = mapping.translate("runtime", address)
            else:
                data = mapping.translate("static", address)
            payload: JsonObject = {
                **data,
                "requested": {"address": address, "source": normalized},
                "runtime_address": data["runtime"]["address"],
                "static_address": data["static"]["address"],
            }
            return _success(
                payload,
                session_id=session_id,
                source_backend=BackendKind.IDA.value,
                target_backend=BackendKind.X64DBG.value,
            )
        except IdaWorkerError as exc:
            if exc.code in _FATAL_WORKER_ERRORS:
                self._fail_runtime(session_id, BackendKind.IDA)
            return _failure(exc, session_id=session_id, backend=BackendKind.IDA.value)
        except XdbgRpcError as exc:
            if exc.code in _FATAL_WORKER_ERRORS:
                self._fail_runtime(session_id, BackendKind.X64DBG, failure=exc)
            return _failure(exc, session_id=session_id, backend=BackendKind.X64DBG.value)
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def analyze_function_dynamic(
        self,
        session_id: str,
        address: int,
        *,
        address_space: str = "static",
        timeout: float = 30.0,
        decompile: bool = True,
    ) -> Result[JsonObject]:
        """Decompile one function, arm it at runtime, resume, and report the stop.

        Static decompilation is best-effort context and never blocks the dynamic
        half. Arming failures fail closed, and the reply reports the observed
        instruction pointer so a caller can tell "stopped on my breakpoint" apart
        from "stopped somewhere else".
        """
        try:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
                raise ValueError("timeout must be a number")
            if not 0 < float(timeout) <= MAX_WORKFLOW_TIMEOUT:
                raise ValueError(f"timeout must be > 0 and <= {MAX_WORKFLOW_TIMEOUT}")

            resolved = self.resolve_runtime_address(
                session_id,
                address,
                source=address_space,
            )
            if not resolved.ok or resolved.data is None:
                return resolved
            coordinates = resolved.data
            runtime_address = int(coordinates["runtime_address"])
            static_address = int(coordinates["static_address"])

            static_section: JsonObject = {"decompiled": bool(decompile)}
            if decompile:
                decompiled = self.static_decompile(session_id, address=static_address)
                if decompiled.ok and decompiled.data is not None:
                    static_section["decompilation"] = decompiled.data
                else:
                    static_section["decompiled"] = False
                    static_section["error"] = (
                        decompiled.error.model_dump(mode="json")
                        if decompiled.error is not None
                        else "decompilation unavailable"
                    )

            armed = self.dynamic_breakpoint_set(session_id, runtime_address)
            if not armed.ok:
                return armed

            resumed = self.dynamic_resume(
                session_id,
                wait_for_pause=True,
                timeout=float(timeout),
            )
            execution: JsonObject = {"resumed": bool(resumed.ok)}
            if resumed.ok and resumed.data is not None:
                execution["state"] = resumed.data.get("state")
            elif resumed.error is not None:
                execution["error"] = resumed.error.model_dump(mode="json")

            registers: JsonObject | None = None
            if resumed.ok:
                register_result = self.dynamic_registers_read(session_id)
                if register_result.ok and register_result.data is not None:
                    registers = register_result.data

            pointer = _instruction_pointer(registers)
            execution["instruction_pointer"] = pointer
            execution["stopped_at_breakpoint"] = (
                None if pointer is None else pointer == runtime_address
            )

            payload = {
                "function": {
                    "static_address": static_address,
                    "runtime_address": runtime_address,
                    "rva": coordinates.get("rva"),
                    "rebase_delta": coordinates.get("rebase_delta"),
                    "module": coordinates.get("module"),
                },
                "static": static_section,
                "breakpoint": {"address": runtime_address, "armed": True},
                "execution": execution,
                "registers": registers,
            }
            if not resumed.ok:
                error = resumed.error or RpcError(
                    code="debugger_command_failed",
                    message="dynamic resume failed",
                    details={"session_id": session_id},
                )
                return Result[JsonObject](
                    ok=False,
                    data=payload,
                    error=error,
                    meta={
                        "session_id": session_id,
                        "backend": BackendKind.X64DBG.value,
                    },
                )
            return _success(
                payload,
                session_id=session_id,
                backend=BackendKind.X64DBG.value,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def _explicit_module_operation(
        self,
        session_id: str,
        selector: ModuleSelector,
        *,
        source: Literal["preferred", "runtime"] | None,
        address: int | None = None,
    ) -> Result[JsonObject]:
        try:
            runtime, module_result, runtime_metadata = self._runtime_module_snapshot(session_id)
            mapping = build_rebased_module_mapping(
                module_result,
                runtime_metadata,
                selector,
            )
            if source is None:
                data = mapping.to_dict()
            else:
                if address is None:
                    raise ValueError("address is required for module translation")
                data = mapping.translate(source, address)
            with runtime.lock:
                self._require_current_runtime(session_id, BackendKind.X64DBG, runtime)
            return _success(
                data,
                session_id=session_id,
                backend=BackendKind.X64DBG.value,
                snapshot="current",
            )
        except XdbgRpcError as exc:
            if exc.code in _FATAL_WORKER_ERRORS:
                self._fail_runtime(session_id, BackendKind.X64DBG, failure=exc)
            return _failure(exc, session_id=session_id, backend=BackendKind.X64DBG.value)
        except BaseException as exc:
            return _failure(exc, session_id=session_id, backend=BackendKind.X64DBG.value)

    def _main_module_mapping(self, session_id: str) -> ModuleMapping:
        """Build the IDA<->x64dbg mapping for the session main module."""
        session = self.registry.get(session_id)
        static_runtime = self._runtime(session_id, BackendKind.IDA)
        dynamic_runtime = self._runtime(session_id, BackendKind.X64DBG)
        with static_runtime.lock, dynamic_runtime.lock:
            self._require_current_runtime(session_id, BackendKind.IDA, static_runtime)
            self._require_current_runtime(session_id, BackendKind.X64DBG, dynamic_runtime)
            if "modules.list" not in dynamic_runtime.worker.capabilities:
                raise XdbgRpcError(
                    "capability_unavailable",
                    "backend does not provide modules.list",
                    details={"capability": "modules.list"},
                )
            runtime_modules = dynamic_runtime.worker.request(
                "modules.list",
                timeout=30.0,
            )
            return build_main_module_mapping(
                session,
                static_runtime.worker.metadata,
                runtime_modules,
                dynamic_runtime.worker.metadata,
            )

    def _sync_address(
        self,
        session_id: str,
        source: Literal["static", "runtime"],
        address: int,
    ) -> Result[JsonObject]:
        try:
            data = self._main_module_mapping(session_id).translate(source, address)
            return _success(
                data,
                session_id=session_id,
                source_backend=(
                    BackendKind.IDA.value if source == "static" else BackendKind.X64DBG.value
                ),
                target_backend=(
                    BackendKind.X64DBG.value if source == "static" else BackendKind.IDA.value
                ),
            )
        except IdaWorkerError as exc:
            if exc.code in _FATAL_WORKER_ERRORS:
                self._fail_runtime(session_id, BackendKind.IDA)
            return _failure(exc, session_id=session_id, backend=BackendKind.IDA.value)
        except XdbgRpcError as exc:
            if exc.code in _FATAL_WORKER_ERRORS:
                self._fail_runtime(session_id, BackendKind.X64DBG, failure=exc)
            return _failure(exc, session_id=session_id, backend=BackendKind.X64DBG.value)
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def _workflow_request(
        self,
        session_id: str,
        action: Callable[[_BackendRuntime], JsonObject],
    ) -> Result[JsonObject]:
        try:
            runtime = self._runtime(session_id, BackendKind.X64DBG)
            with runtime.lock:
                self._require_current_runtime(session_id, BackendKind.X64DBG, runtime)
                data = action(runtime)
            return _success(
                data,
                session_id=session_id,
                backend=BackendKind.X64DBG.value,
            )
        except XdbgRpcError as exc:
            if exc.code in _FATAL_WORKER_ERRORS:
                self._fail_runtime(session_id, BackendKind.X64DBG, failure=exc)
            return _failure(exc, session_id=session_id, backend=BackendKind.X64DBG.value)
        except BaseException as exc:
            return _failure(exc, session_id=session_id, backend=BackendKind.X64DBG.value)

    def _require_event_cursor(self, runtime: _BackendRuntime) -> DebugEventCursor:
        cursor = runtime.event_cursor
        if cursor is None:
            raise XdbgRpcError(
                "rpc_protocol_error",
                "dynamic runtime has no event cursor",
            )
        return cursor

    def _require_workflow(self, session_id: str) -> WorkflowRuntime:
        workflow = self._workflow_owner.get(session_id)
        if workflow is None:
            raise XdbgRpcError(
                "rpc_protocol_error",
                "dynamic runtime has no workflow state",
            )
        return workflow

    def _workflow_navigation_is_waiting(self, session_id: str) -> bool:
        workflow = self._workflow_owner.get(session_id)
        if workflow is None:
            return False
        navigation = workflow.state.navigation
        return navigation is not None and navigation.status == NavigationStatus.WAITING

    def _require_mutable_workflow(self, session_id: str) -> WorkflowRuntime:
        workflow = self._require_workflow(session_id)
        if workflow.status == WorkflowRunStatus.FAILED:
            raise WorkflowInvariantError(
                "workflow is failed; call workflow.reset before modifying it"
            )
        return workflow

    def _execute_workflow_transition_locked(
        self,
        session_id: str,
        runtime: _BackendRuntime,
        workflow: WorkflowRuntime,
        transition: WorkflowTransition,
        *,
        timeout: float,
        status: WorkflowRunStatus | None = None,
    ) -> WorkflowRuntime:
        try:
            execution = execute_workflow_transition(
                transition,
                _ServiceWorkflowPort(self, session_id, runtime),
                timeout=timeout,
            )
        except WorkflowExecutionError as exc:
            self._record_workflow_failure_locked(session_id, workflow, exc)
            raise exc.cause from exc
        resolved_status = status or _workflow_status_for_state(execution.state)
        updated = advance_workflow_runtime(
            workflow,
            execution.state,
            status=resolved_status,
            operations=1 + execution.operation_count,
        )
        self._workflow_owner.put(session_id, updated)
        return updated

    def _record_workflow_failure_locked(
        self,
        session_id: str,
        workflow: WorkflowRuntime,
        error: WorkflowExecutionError,
    ) -> WorkflowRuntime:
        code, details, retryable = _workflow_failure(error.cause)
        failed = fail_workflow_runtime(
            workflow,
            code=code,
            message=str(error.cause),
            details=details,
            retryable=retryable,
            state=error.execution.state,
            operations=1 + error.execution.operation_count,
        )
        self._workflow_owner.put(session_id, failed)
        return failed

    def _consume_workflow_batch_locked(
        self,
        session_id: str,
        runtime: _BackendRuntime,
        batch: DebugEventBatch,
        *,
        timeout: float,
    ) -> None:
        workflow = self._require_workflow(session_id)
        if workflow.status == WorkflowRunStatus.FAILED:
            return
        if workflow.state.lifecycle.cursor != batch.cursor:
            raise XdbgRpcError(
                _CONSUMER_CURSOR_ERROR,
                "workflow and dynamic event cursors diverged",
                details={
                    "workflow_cursor": workflow.state.lifecycle.cursor,
                    "event_cursor": batch.cursor,
                },
            )
        try:
            transition = consume_workflow_events(workflow.state, batch)
        except BaseException as exc:
            code, details, retryable = _workflow_failure(exc)
            self._workflow_owner.put(
                session_id,
                fail_workflow_runtime(
                    workflow,
                    code=code,
                    message=str(exc),
                    details=details,
                    retryable=retryable,
                ),
            )
            raise
        self._execute_workflow_transition_locked(
            session_id,
            runtime,
            workflow,
            transition,
            timeout=timeout,
        )

    def _workflow_navigate(
        self,
        session_id: str,
        pattern: EventPattern,
        *,
        timeout: float,
        event_budget: int,
    ) -> Result[JsonObject]:
        validated = _workflow_timeout(timeout)
        if isinstance(validated, ValueError):
            return _failure(validated, session_id=session_id)
        if type(event_budget) is not int or not 1 <= event_budget <= _MAX_WORKFLOW_EVENT_BUDGET:
            return _failure(
                ValueError(f"event_budget must be between 1 and {_MAX_WORKFLOW_EVENT_BUDGET}"),
                session_id=session_id,
            )

        def action(runtime: _BackendRuntime) -> JsonObject:
            workflow = self._require_mutable_workflow(session_id)
            return self._navigate_locked(
                session_id,
                runtime,
                workflow,
                pattern,
                timeout=validated,
                event_budget=event_budget,
            )

        return self._workflow_request(session_id, action)

    def _navigate_locked(
        self,
        session_id: str,
        runtime: _BackendRuntime,
        workflow: WorkflowRuntime,
        pattern: EventPattern,
        *,
        timeout: float,
        event_budget: int,
    ) -> JsonObject:
        if "events.read" not in runtime.worker.capabilities:
            raise XdbgRpcError(
                "capability_unavailable",
                "backend does not provide events.read",
                details={"capability": "events.read"},
            )
        runtime.navigation_cancel.clear()
        started = start_workflow_navigation(
            workflow.state,
            pattern,
            event_budget=event_budget,
        )
        workflow = self._execute_workflow_transition_locked(
            session_id,
            runtime,
            workflow,
            started,
            timeout=timeout,
            status=WorkflowRunStatus.ACTIVE,
        )
        deadline = monotonic() + timeout
        dynamic = cast(DynamicWorker, runtime.worker)
        cursor = self._require_event_cursor(runtime)

        while True:
            if runtime.navigation_cancel.is_set():
                cancelled = cancel_workflow_navigation(workflow.state)
                workflow = self._execute_workflow_transition_locked(
                    session_id,
                    runtime,
                    workflow,
                    cancelled,
                    timeout=min(5.0, max(0.1, timeout)),
                    status=WorkflowRunStatus.CANCELLED,
                )
                with suppress(Exception):
                    self._workflow_ensure_paused_locked(
                        session_id, runtime, timeout=min(5.0, max(0.1, timeout))
                    )
                return {"workflow": workflow.to_dict()}
            navigation = workflow.state.navigation
            if navigation is None or navigation.status != NavigationStatus.WAITING:
                return {"workflow": workflow.to_dict()}
            remaining = deadline - monotonic()
            if remaining <= 0:
                timed_out = timeout_workflow_navigation(workflow.state)
                workflow = self._execute_workflow_transition_locked(
                    session_id,
                    runtime,
                    workflow,
                    timed_out,
                    timeout=min(5.0, max(0.1, timeout)),
                    status=WorkflowRunStatus.IDLE,
                )
                return {"workflow": workflow.to_dict()}

            available_budget = navigation.event_budget - navigation.observed_events
            limit = min(MAX_DEBUG_EVENT_BATCH, max(1, available_budget))
            # Drop the session lock while waiting so workflow.cancel can run.
            runtime.lock.release()
            try:
                batch = dynamic.read_events(
                    cursor.value,
                    limit=limit,
                    timeout=min(5.0, max(0.1, remaining)),
                )
                if not batch.events and not batch.has_more:
                    sleep(min(0.05, max(0.0, deadline - monotonic())))
            finally:
                runtime.lock.acquire()
            workflow = self._require_workflow(session_id)
            # Cancel (or a terminal status) may have landed while the lock
            # was down. Consuming into a finished navigation raises.
            if runtime.navigation_cancel.is_set() or (
                workflow.state.navigation is None
                or workflow.state.navigation.status != NavigationStatus.WAITING
            ):
                continue
            try:
                cursor.advance(batch)
            except DebugEventProtocolError as exc:
                raise XdbgRpcError(
                    _CONSUMER_CURSOR_ERROR,
                    f"x64dbg event cursor is inconsistent: {exc}",
                ) from exc
            self._consume_workflow_batch_locked(
                session_id,
                runtime,
                batch,
                timeout=min(remaining, 30.0),
            )
            workflow = self._require_workflow(session_id)

    def _workflow_state_locked(
        self,
        session_id: str,
        runtime: _BackendRuntime,
        *,
        timeout: float,
    ) -> JsonObject:
        self._require_current_runtime(session_id, BackendKind.X64DBG, runtime)
        self._require_workflow_capability(runtime, "debug.state")
        state = runtime.worker.request(
            "debug.state",
            timeout=min(timeout, 30.0),
        )
        self._observe_debuggee_state(session_id, state)
        return state

    def _workflow_resume_locked(
        self,
        session_id: str,
        runtime: _BackendRuntime,
        *,
        timeout: float,
    ) -> None:
        state = self._workflow_state_locked(
            session_id,
            runtime,
            timeout=timeout,
        )
        if state.get("state") == "running":
            return
        if state.get("state") != "paused":
            raise XdbgRpcError(
                "not_debugging",
                "workflow navigation requires an active debuggee",
            )
        self._require_workflow_capability(runtime, "debug.resume")
        submitted = runtime.worker.request(
            "debug.resume",
            timeout=min(timeout, 30.0),
        )
        self._observe_debuggee_state(session_id, submitted)

    def _workflow_ensure_paused_locked(
        self,
        session_id: str,
        runtime: _BackendRuntime,
        *,
        timeout: float,
    ) -> None:
        state = self._workflow_state_locked(
            session_id,
            runtime,
            timeout=timeout,
        )
        if state.get("state") in {"idle", "paused"}:
            return
        self._require_workflow_capability(runtime, "debug.pause")
        submitted = runtime.worker.request(
            "debug.pause",
            timeout=min(timeout, 30.0),
        )
        dynamic = cast(DynamicWorker, runtime.worker)
        paused = dynamic.wait_for_state(
            {"paused"},
            timeout=timeout,
        )
        self._observe_debuggee_state(session_id, paused)
        if submitted.get("debugging") is not True:
            raise XdbgRpcError(
                "not_debugging",
                "debuggee stopped while workflow was pausing it",
            )

    def _workflow_apply_breakpoint_locked(
        self,
        session_id: str,
        runtime: _BackendRuntime,
        operation: BreakpointOperation,
        *,
        timeout: float,
    ) -> None:
        state = self._workflow_state_locked(
            session_id,
            runtime,
            timeout=timeout,
        )
        if state.get("state") == "idle":
            if operation.kind == BreakpointOperationKind.REMOVE:
                return
            raise XdbgRpcError(
                "not_debugging",
                "cannot set a workflow breakpoint without an active debuggee",
            )
        if state.get("state") == "running":
            self._workflow_ensure_paused_locked(
                session_id,
                runtime,
                timeout=timeout,
            )
        method = (
            "breakpoints.remove"
            if operation.kind == BreakpointOperationKind.REMOVE
            else "breakpoints.set"
        )
        self._require_workflow_capability(runtime, method)
        try:
            runtime.worker.request(
                method,
                {"address": operation.address},
                timeout=min(timeout, 30.0),
            )
        except XdbgRpcError as exc:
            if (
                operation.kind != BreakpointOperationKind.REMOVE
                or exc.code != "debugger_command_failed"
            ):
                raise
            self._require_workflow_capability(runtime, "breakpoints.list")
            listed = runtime.worker.request(
                "breakpoints.list",
                timeout=min(timeout, 30.0),
            )
            breakpoints = listed.get("breakpoints")
            if not isinstance(breakpoints, list):
                raise XdbgRpcError(
                    "rpc_protocol_error",
                    "x64dbg returned an invalid breakpoint list",
                ) from exc
            for breakpoint in breakpoints:
                if not isinstance(breakpoint, dict):
                    raise XdbgRpcError(
                        "rpc_protocol_error",
                        "x64dbg returned an invalid breakpoint entry",
                    ) from exc
                address = breakpoint.get("address")
                if type(address) is not int:
                    raise XdbgRpcError(
                        "rpc_protocol_error",
                        "x64dbg returned a breakpoint without a valid address",
                    ) from exc
                if address == operation.address:
                    raise

    def _workflow_resolve_module_locked(
        self,
        session_id: str,
        runtime: _BackendRuntime,
        selector: ModuleSelector,
        *,
        timeout: float,
    ) -> RebasedModuleMapping:
        self._require_current_runtime(session_id, BackendKind.X64DBG, runtime)
        self._require_workflow_capability(runtime, "modules.list")
        modules = runtime.worker.request(
            "modules.list",
            timeout=min(timeout, 30.0),
        )
        return build_rebased_module_mapping(
            modules,
            runtime.worker.metadata,
            selector,
        )

    def _workflow_refresh_modules_locked(
        self,
        session_id: str,
        runtime: _BackendRuntime,
        selectors: Mapping[str, ModuleSelector],
        *,
        timeout: float,
    ) -> dict[str, RebasedModuleMapping | None]:
        self._require_current_runtime(session_id, BackendKind.X64DBG, runtime)
        self._require_workflow_capability(runtime, "modules.list")
        modules = runtime.worker.request(
            "modules.list",
            timeout=min(timeout, 30.0),
        )
        metadata = runtime.worker.metadata
        resolutions: dict[str, RebasedModuleMapping | None] = {}
        for key, selector in selectors.items():
            try:
                resolutions[key] = build_rebased_module_mapping(
                    modules,
                    metadata,
                    selector,
                )
            except AddressSyncError as exc:
                if exc.code != "module_not_found":
                    raise
                resolutions[key] = None
        return resolutions

    def _require_workflow_capability(
        self,
        runtime: _BackendRuntime,
        capability: str,
    ) -> None:
        if capability not in runtime.worker.capabilities:
            raise XdbgRpcError(
                "capability_unavailable",
                f"backend does not provide {capability}",
                details={"capability": capability},
            )

    @staticmethod
    def _absorb_redundant_run_control(
        dynamic: DynamicWorker,
        method: str,
        wait_for: set[str] | None,
        failure: XdbgRpcError,
        timeout: float,
    ) -> JsonObject:
        """Treat a pause the target already satisfied as success.

        The debugger checks whether the target is running and only then issues the
        command, so a breakpoint hit in that window makes it reject a pause that
        has effectively already happened. Reporting that as a failure would make a
        correct outcome look like a broken session.

        Only pause qualifies. A step or a resume is rejected while the target is
        paused, which is also its state before the command, so the state can never
        show the command ran; absorbing those would report a step that never
        happened as success whenever the event ring dropped the transition.
        """
        if failure.code != "debugger_command_failed" or method != "debug.pause":
            raise failure
        if not wait_for or "paused" not in wait_for:
            raise failure
        try:
            current = dynamic.request("debug.state", {}, timeout=min(timeout, 5.0))
        except BaseException:
            # The probe failing says nothing about the command; surface the real
            # reason the caller asked about rather than the reason we could not
            # check it.
            raise failure from None
        if str(current.get("state")) != "paused":
            raise failure
        return current

    def _dynamic_request(
        self,
        session_id: str,
        method: str,
        params: JsonObject | None = None,
        *,
        wait_for: set[str] | None = None,
        timeout: float = 30.0,
    ) -> Result[JsonObject]:
        try:
            runtime = self._runtime(session_id, BackendKind.X64DBG)
            with runtime.lock:
                self._require_current_runtime(session_id, BackendKind.X64DBG, runtime)
                if method not in runtime.worker.capabilities:
                    raise XdbgRpcError(
                        "capability_unavailable",
                        f"backend does not provide {method}",
                        details={"capability": method},
                    )
                transition_event_kinds = _RUN_CONTROL_TRANSITION_EVENTS.get(
                    method,
                    frozenset(),
                )
                after_event_sequence: int | None = None
                dynamic = cast(DynamicWorker, runtime.worker)
                if wait_for is not None and transition_event_kinds:
                    if "events.read" not in runtime.worker.capabilities:
                        raise XdbgRpcError(
                            "capability_unavailable",
                            "backend cannot verify run-control transitions without events.read",
                            details={"capability": "events.read", "method": method},
                        )
                    marker = dynamic.read_events(
                        0,
                        limit=1,
                        timeout=min(timeout, 5.0),
                    )
                    after_event_sequence = marker.latest_sequence
                try:
                    submitted = runtime.worker.request(
                        method,
                        params,
                        timeout=min(timeout, 30.0),
                    )
                except XdbgRpcError as exc:
                    submitted = self._absorb_redundant_run_control(
                        dynamic, method, wait_for, exc, timeout
                    )
                state = submitted
                if wait_for is not None:
                    state = dynamic.wait_for_state(
                        wait_for,
                        timeout=timeout,
                        after_event_sequence=after_event_sequence,
                        transition_event_kinds=transition_event_kinds,
                    )
                if method.startswith("debug."):
                    self._observe_debuggee_state(session_id, state)
            data = state if wait_for is None else {"submitted": submitted, "state": state}
            return _success(
                data,
                session_id=session_id,
                backend=BackendKind.X64DBG.value,
            )
        except XdbgRpcError as exc:
            if exc.code in _FATAL_WORKER_ERRORS:
                self._fail_runtime(session_id, BackendKind.X64DBG, failure=exc)
            return _failure(exc, session_id=session_id, backend=BackendKind.X64DBG.value)
        except BaseException as exc:
            return _failure(exc, session_id=session_id, backend=BackendKind.X64DBG.value)

    def _runtime(self, session_id: str, kind: BackendKind) -> _BackendRuntime:
        session = self.registry.get(session_id)
        if session.state in {
            SessionState.OPENING,
            SessionState.CLOSING,
            SessionState.CLOSED,
            SessionState.FAILED,
        }:
            raise InvalidStateTransition(
                f"{kind.value} operation cannot run in {session.state.value} state"
            )
        runtime = self._runtime_owner.get(session_id, kind)
        if runtime is not None:
            return runtime
        if session.target is not TargetKind.PE:
            session.require_pe()
        if kind == BackendKind.IDA:
            raise IdaWorkerError("backend_unavailable", "IDA worker is not open")
        raise XdbgRpcError("backend_unavailable", "x64dbg worker is not open")

    def _fail_runtime(
        self,
        session_id: str,
        kind: BackendKind,
        *,
        failure: BaseException | None = None,
    ) -> None:
        runtime = self._runtime_owner.fail(session_id, kind)
        # Without this the backend keeps being reported as unhealthy for the life
        # of the process, with a checked_at that never advances.
        self._health.forget(session_id)
        if runtime is not None and kind == BackendKind.X64DBG:
            self._stop_event_drain(runtime)
            workflow = self._workflow_owner.get(session_id)
            if workflow is not None:
                if workflow.status != WorkflowRunStatus.FAILED:
                    code, details, retryable = _workflow_failure(
                        failure or RuntimeError("x64dbg runtime failed")
                    )
                    workflow = fail_workflow_runtime(
                        workflow,
                        code=code,
                        message=str(failure or "x64dbg runtime failed"),
                        details=details,
                        retryable=retryable,
                    )
                self._workflow_owner.put_terminal(session_id, workflow)
        if runtime is not None:
            runtime.worker.terminate()
            if kind == BackendKind.X64DBG:
                self._finalize_trace_after_worker_loss(
                    session_id,
                    reason="worker_failed",
                )
        with suppress(KeyError, InvalidStateTransition):
            self.registry.detach_backend(session_id, kind)
            self.registry.transition(session_id, SessionState.FAILED)


_X64_ARGUMENT_REGISTERS = ("rcx", "rdx", "r8", "r9")


def _workflow_timeout(value: float) -> float | ValueError:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not isfinite(value)
        or not 0 < value <= MAX_WORKFLOW_TIMEOUT
    ):
        return ValueError(
            f"timeout must be greater than 0 and at most {MAX_WORKFLOW_TIMEOUT:g} seconds"
        )
    return float(value)


def _detection_timeout(value: float) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not isfinite(value)
        or not 0 < value <= 300.0
    ):
        raise ValueError("timeout must be greater than 0 and at most 300 seconds")
    return float(value)


def _workflow_status_for_state(state: WorkflowState) -> WorkflowRunStatus:
    navigation = state.navigation
    if navigation is not None and navigation.status == NavigationStatus.WAITING:
        return WorkflowRunStatus.ACTIVE
    return WorkflowRunStatus.IDLE


def _workflow_failure(
    exc: BaseException,
) -> tuple[str, JsonObject, bool]:
    if isinstance(exc, AddressSyncError):
        return exc.code, dict(exc.details), False
    if isinstance(exc, (IdaWorkerError, XdbgRpcError)):
        return exc.code, dict(exc.details), exc.retryable
    if isinstance(exc, TimeoutError):
        return "workflow_timeout", {}, True
    if isinstance(exc, (InvalidStateTransition, ValueError)):
        return "invalid_request", {}, False
    return "workflow_execution_failed", {"exception": type(exc).__name__}, False



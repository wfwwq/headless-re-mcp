"""Optional-backend tool surface: the UI-drive engine and the façade mixin.

Each tool domain lives in its own ``service_ext_*`` module -- ``service_ext_r2``,
``service_ext_ghidra``, ``service_ext_windbg``, ``service_ext_frida``,
``service_ext_artifacts``, ``service_ext_sessions`` and ``service_ext_batch`` --
and this module composes them into ``ExtAnalysisMixin`` for ``AnalysisService``.
The bookkeeping helpers every service mixin calls live in
``service_ext_support`` and stay importable here, because this is where the
existing mixins import them from.

What stays in this module, and why:

* the UI-drive engine (``UiDriveMixin`` and ``_ui_drive``): its tests patch
  ``is_pid_alive``, ``list_windows_for_pids``, ``run_drive_step`` and
  ``_ui_drive`` in this module, and one test reads ``ui_drive_to_breakpoint``
  out of this source file;
* capabilities, knowledge and report: their tests patch ``list_capabilities``,
  ``describe_capability``, ``render_markdown_report`` and ``datetime`` here,
  and a name imported into another module would not see the patch;
* the backend classes, as patch anchors: the domain mixins build their clients
  through factories that resolve the class against this module, so
  ``service_ext.R2Client`` and friends still decide which client runs.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from math import isfinite
from time import monotonic
from typing import Any
from uuid import uuid4

# Patch anchors: the domain mixins build these through factories that resolve
# them here, so a test that substitutes one still picks the client.
from headless_re_mcp.backends.frida.client import FridaClient
from headless_re_mcp.backends.ghidra.client import GhidraClient
from headless_re_mcp.backends.r2.client import R2Client
from headless_re_mcp.backends.windbg.client import WindbgClient
from headless_re_mcp.backends.x64dbg.client import XdbgRpcError
from headless_re_mcp.config import Settings
from headless_re_mcp.core.application_services import ApplicationServices
from headless_re_mcp.core.capabilities_catalog import describe_capability, list_capabilities
from headless_re_mcp.core.models import Result, RpcError, SessionState
from headless_re_mcp.core.results import _failure, _success
from headless_re_mcp.core.service_ext_artifacts import ArtifactAnalysisMixin
from headless_re_mcp.core.service_ext_batch import BatchAnalysisMixin
from headless_re_mcp.core.service_ext_frida import FridaAnalysisMixin
from headless_re_mcp.core.service_ext_ghidra import GhidraAnalysisMixin
from headless_re_mcp.core.service_ext_r2 import R2AnalysisMixin
from headless_re_mcp.core.service_ext_sessions import SessionInventoryMixin
from headless_re_mcp.core.service_ext_support import (
    _ensure_repository,
    _note_failed,
    _record_artifact,
    _record_backend,
    _register_capture,
    _require_debuggee_pid,
    _timeline_append,
    note_session_closed,
    note_session_created,
)
from headless_re_mcp.core.service_ext_windbg import WindbgAnalysisMixin, _windbg_client
from headless_re_mcp.core.session import InvalidStateTransition, SessionRegistry
from headless_re_mcp.core.store.sqlite_store import KNOWLEDGE_VALUE_MAX_CHARS
from headless_re_mcp.core.ui_drive import drive_deadline, normalize_drive_steps, run_drive_step
from headless_re_mcp.core.windows import (
    UiPidBoundaryError,
    is_pid_alive,
    list_windows_for_pids,
    resolve_allowed_ui_pids,
)
from headless_re_mcp.platform_support import is_windows_host
from headless_re_mcp.reporting import render_markdown_report
from headless_re_mcp.workflows.navigation import EventPattern

__all__ = [
    "ExtAnalysisMixin",
    "FridaClient",
    "GhidraClient",
    "JsonObject",
    "R2Client",
    "UiDriveMixin",
    "WindbgClient",
    "_DEBUG_EVENT_BUDGET_PER_BATCH",
    "_breakpoint_binding_address",
    "_ensure_repository",
    "_note_failed",
    "_record_artifact",
    "_record_backend",
    "_register_capture",
    "_require_debuggee_pid",
    "_timeline_append",
    "_ui_drive",
    "_windbg_client",
    "is_windows_host",
    "note_session_closed",
    "note_session_created",
]

JsonObject = dict[str, Any]
_TERMINAL_EVENT_KINDS = frozenset({"process.exited", "debug.stopped"})
_DEBUG_EVENT_BUDGET_PER_BATCH = 64
_REPORT_INLINE_MAX_BYTES = 64 * 1024


def _breakpoint_binding_address(workflow_data: Mapping[str, Any], intent_id: str) -> int:
    if not isinstance(intent_id, str) or not intent_id.strip():
        raise ValueError("breakpoint intent_id must not be blank")
    workflow = workflow_data.get("workflow")
    if not isinstance(workflow, Mapping):
        raise XdbgRpcError("invalid_state", "workflow status is missing workflow data")
    state = workflow.get("state")
    if not isinstance(state, Mapping):
        raise XdbgRpcError("invalid_state", "workflow status is missing workflow state")
    breakpoints = state.get("breakpoints")
    if not isinstance(breakpoints, Mapping):
        raise XdbgRpcError("invalid_state", "workflow status is missing breakpoint state")
    bindings = breakpoints.get("bindings")
    if not isinstance(bindings, list):
        raise XdbgRpcError("invalid_state", "workflow status has invalid breakpoint bindings")

    matching = [
        binding
        for binding in bindings
        if isinstance(binding, Mapping) and binding.get("intent_id") == intent_id
    ]
    if len(matching) != 1:
        raise XdbgRpcError(
            "invalid_state",
            "breakpoint intent does not have exactly one active binding",
            details={"intent_id": intent_id, "binding_count": len(matching)},
        )
    address = matching[0].get("address")
    if type(address) is not int or address <= 0:
        raise XdbgRpcError(
            "invalid_state",
            "breakpoint intent binding has an invalid address",
            details={"intent_id": intent_id, "address": address},
        )
    return address


class UiDriveMixin:
    """PID-bounded UI drive operations shared by the compatibility façade."""

    settings: Settings
    registry: SessionRegistry
    workflow_status: Callable[[str], Result[JsonObject]]
    create_session: Callable[[str], Result[JsonObject]]
    open_static: Callable[[str], Result[JsonObject]]

    def ui_drive_to_event(
        self,
        session_id: str,
        kind: str,
        *,
        fields: Mapping[str, Any] | None = None,
        steps: Sequence[Mapping[str, Any]] | None = None,
        timeout: float = 30.0,
        event_budget: int = 1024,
        allow_child_pids: list[int] | None = None,
        include_same_image_children: bool = False,
        accept_ui_goal: bool = True,
    ) -> Result[JsonObject]:
        return _ui_drive(
            self,
            session_id,
            kind=kind,
            fields=fields,
            steps=steps,
            timeout=timeout,
            event_budget=event_budget,
            allow_child_pids=allow_child_pids,
            include_same_image_children=include_same_image_children,
            accept_ui_goal=accept_ui_goal,
            breakpoint_intent_id=None,
        )

    def ui_drive_to_breakpoint(
        self,
        session_id: str,
        intent_id: str,
        *,
        steps: Sequence[Mapping[str, Any]] | None = None,
        timeout: float = 30.0,
        event_budget: int = 1024,
        allow_child_pids: list[int] | None = None,
        include_same_image_children: bool = False,
        accept_ui_goal: bool = True,
    ) -> Result[JsonObject]:
        workflow = self.workflow_status(session_id)
        if not workflow.ok:
            return workflow
        try:
            binding_address = _breakpoint_binding_address(
                workflow.data or {},
                intent_id,
            )
        except BaseException as exc:
            return _failure(
                exc,
                session_id=session_id,
                capability="ui.drive_to_breakpoint",
            )
        return _ui_drive(
            self,
            session_id,
            kind="breakpoint.hit",
            fields={"intent_id": intent_id, "address": binding_address},
            steps=steps,
            timeout=timeout,
            event_budget=event_budget,
            allow_child_pids=allow_child_pids,
            include_same_image_children=include_same_image_children,
            accept_ui_goal=accept_ui_goal,
            breakpoint_intent_id=intent_id,
            breakpoint_address=binding_address,
        )


class ExtAnalysisMixin(
    R2AnalysisMixin,
    GhidraAnalysisMixin,
    WindbgAnalysisMixin,
    FridaAnalysisMixin,
    ArtifactAnalysisMixin,
    SessionInventoryMixin,
    BatchAnalysisMixin,
    UiDriveMixin,
):
    """Optional backend and artifact operations with statically declared methods.

    Every domain is defined in its own ``service_ext_*`` module and composed
    here in the order the methods had when this was a single class. The groups
    below stay in this module because their tests patch module globals declared
    here, which a name imported into another module would not see.
    """

    # Supplied by AnalysisService, which this mixes into.
    services: ApplicationServices

    def capabilities_search(
        self, backend: str | None = None, status: str | None = None
    ) -> Result[JsonObject]:
        items = list_capabilities(self.settings, backend=backend, status=status)
        return _success({"capabilities": items, "count": len(items)})

    def capabilities_describe(self, capability_id: str) -> Result[JsonObject]:
        item = describe_capability(capability_id, self.settings)
        if item is None:
            return Result(
                ok=False,
                error=RpcError(code="not_found", message="capability not found", details={"id": capability_id}),
            )
        return _success({"capability": item})

    def knowledge_record(
        self,
        session_id: str,
        kind: str,
        key: str,
        value: Mapping[str, Any] | None = None,
    ) -> Result[JsonObject]:
        """Record one durable analysis fact, replacing the same (kind, key) pair.

        Keeping findings keyed makes repeated analysis idempotent instead of
        appending duplicates every time an agent revisits a function.
        """
        try:
            normalized_kind = (kind or "").strip()
            normalized_key = (key or "").strip()
            if not normalized_kind or len(normalized_kind) > 64:
                raise ValueError("kind must be a non-empty string of at most 64 chars")
            if not normalized_key or len(normalized_key) > 256:
                raise ValueError("key must be a non-empty string of at most 256 chars")
            # Checked here rather than left to the store's cut. The value is
            # kept as JSON text, so a cut one stops being JSON and reads back as
            # a string fragment: the call answered ok, and the finding an agent
            # relies on for its next decision quietly became something else.
            encoded = len(json.dumps(dict(value or {}), ensure_ascii=False))
            if encoded > KNOWLEDGE_VALUE_MAX_CHARS:
                raise ValueError(
                    f"value serialises to {encoded} chars, over the "
                    f"{KNOWLEDGE_VALUE_MAX_CHARS} a finding may hold; record the bulk as an "
                    "artifact and keep the reference here"
                )
            session = self.registry.get(session_id)
            if session.state in {
                SessionState.CLOSING,
                SessionState.CLOSED,
                SessionState.FAILED,
            }:
                raise InvalidStateTransition(
                    f"knowledge.record cannot run in {session.state.value} state"
                )
            entry = self.services.artifacts.record_knowledge(
                session_id=session_id,
                kind=normalized_kind,
                key=normalized_key,
                value=dict(value) if value else {},
            )
            return _success(entry, session_id=session_id)
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def knowledge_query(
        self,
        session_id: str,
        *,
        kind: str | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> Result[JsonObject]:
        """Read accumulated analysis facts for a session, optionally by kind."""
        try:
            self.registry.get(session_id)
            return _success(
                self.services.artifacts.list_knowledge(
                    session_id,
                    kind=(kind or None),
                    offset=offset,
                    limit=limit,
                ),
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def report_generate(
        self,
        session_id: str,
        *,
        title: str | None = None,
        include_audit: bool = True,
        audit_limit: int = 30,
    ) -> Result[JsonObject]:
        """Render a Markdown analysis report and save it under the artifact root."""
        try:
            if (
                isinstance(audit_limit, bool)
                or type(audit_limit) is not int
                or not 1 <= audit_limit <= 200
            ):
                raise ValueError("audit_limit must be 1..200")
            session = self.registry.get(session_id)
            if session.state in {
                SessionState.CLOSING,
                SessionState.CLOSED,
                SessionState.FAILED,
            }:
                raise InvalidStateTransition(
                    f"report.generate cannot run in {session.state.value} state"
                )
            knowledge = self.services.artifacts.list_knowledge(session_id, limit=500)
            artifacts = self.services.artifacts.list_artifacts(session_id, limit=100)
            audit = (
                self.services.artifacts.list_audit(session_id, limit=audit_limit)
                if include_audit
                else None
            )
            markdown = render_markdown_report(
                session={
                    "id": session_id,
                    "binary": str(session.require_binary()),
                    "sha256": session.sha256 or "",
                    "target": session.target.value,
                    "architecture": (
                        session.architecture.value if session.architecture else ""
                    ),
                    "state": session.state.value,
                    "backends": sorted(backend.value for backend in session.backends),
                },
                knowledge=knowledge,
                artifacts=artifacts,
                audit=audit,
                title=title,
            )
            markdown_bytes = markdown.encode("utf-8", errors="replace")
            response_markdown = markdown
            response_truncated = len(markdown_bytes) > _REPORT_INLINE_MAX_BYTES
            if response_truncated:
                response_markdown = markdown_bytes[:_REPORT_INLINE_MAX_BYTES].decode(
                    "utf-8", errors="ignore"
                )
            directory = (
                self.settings.artifact_root.expanduser().resolve() / "reports" / session_id
            )
            directory.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
            path = directory / f"report-{stamp}-{uuid4().hex}.md"
            path.write_bytes(markdown_bytes)
            payload = _register_capture(
                self,
                session_id,
                path,
                kind="report_markdown",
                source="report.generate",
                payload={
                    "path": str(path),
                    "bytes": len(markdown_bytes),
                    "findings": int(knowledge.get("total") or 0),
                    "markdown": response_markdown,
                    "truncated": response_truncated,
                },
            )
            if response_truncated:
                payload["hint"] = "full_markdown_in_artifact"
            return _success(payload, session_id=session_id)
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def tool_metrics(self, *, limit: int = 20) -> Result[JsonObject]:
        """Return per-tool call counts, failure counts and latency percentiles.

        Sampled from a bounded in-memory ring, so it reflects the current process
        rather than all history; the same records are emitted as JSON log lines.
        """
        from headless_re_mcp.telemetry import TELEMETRY

        if isinstance(limit, bool) or type(limit) is not int or not 0 <= limit <= 200:
            return _failure(ValueError("limit must be 0..200"))
        payload = TELEMETRY.metrics()
        payload["recent"] = TELEMETRY.recent(limit)
        return _success(payload)


def _ui_drive(
    service: Any,
    session_id: str,
    *,
    kind: str,
    fields: Mapping[str, Any] | None,
    steps: Sequence[Mapping[str, Any]] | None,
    timeout: float,
    event_budget: int,
    allow_child_pids: list[int] | None,
    include_same_image_children: bool = False,
    accept_ui_goal: bool = True,
    breakpoint_intent_id: str | None = None,
    breakpoint_address: int | None = None,
) -> Result[JsonObject]:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not isfinite(timeout)
        or not 0 < float(timeout) <= 300.0
    ):
        return _failure(ValueError("timeout must be >0 and <=300"), session_id=session_id)
    if type(event_budget) is not int or not 1 <= event_budget <= 100_000:
        return _failure(ValueError("event_budget out of range"), session_id=session_id)
    try:
        pattern = EventPattern.create(kind, fields)
    except BaseException as exc:
        return _failure(exc, session_id=session_id)
    try:
        normalized = normalize_drive_steps(steps)
    except UiPidBoundaryError as exc:
        return _failure(XdbgRpcError(exc.code, exc.message, details=dict(exc.details)), session_id=session_id)

    deadline = drive_deadline(float(timeout))
    step_results: list[JsonObject] = []
    handles: dict[str, int] = {}
    events_seen = 0
    matched_event: JsonObject | None = None
    ui_goal = False
    saw_windows = False
    stop_reason: str | None = None
    # Burst architecture: resolve PID allow-list once; throttle window enum;
    # short event peeks between steps; long-poll only when waiting for debug events.
    cached_allowed: frozenset[int] | None = None
    cached_for_pid: int | None = None
    last_window_check = 0.0
    _STEP_EVENT_PEEK = 0.05
    _WINDOW_CHECK_INTERVAL = 0.5
    _EVENT_LONG_POLL = 2.0

    def _pause_best_effort() -> None:
        with_suppress = True
        try:
            service.dynamic_pause(session_id, timeout=10.0)
        except BaseException:
            if with_suppress:
                return

    def _match_events(events: list[object]) -> JsonObject | None:
        for event in events:
            if not isinstance(event, dict):
                continue
            event_kind = str(event.get("kind") or "")
            if breakpoint_intent_id and event_kind == "breakpoint.hit":
                data = event.get("data")
                if not isinstance(data, Mapping):
                    continue
                address = data.get("address")
                intent = data.get("intent_id")
                if (
                    type(breakpoint_address) is not int
                    or breakpoint_address <= 0
                    or type(address) is not int
                    or address != breakpoint_address
                    or (intent is not None and intent != breakpoint_intent_id)
                ):
                    continue
                annotated_data = dict(data)
                annotated_data["intent_id"] = breakpoint_intent_id
                annotated_data["binding_address"] = breakpoint_address
                return {**event, "data": annotated_data}
            if event_kind == pattern.kind:
                data = event.get("data") or {}
                ok = True
                for key, expected in pattern.fields:
                    if data.get(key) != expected:
                        ok = False
                        break
                if ok:
                    return event
        return None

    def _drain_events(*, wait_s: float) -> list[object]:
        nonlocal events_seen, stop_reason, matched_event
        remaining = max(0.0, deadline - monotonic())
        timeout_s = max(0.0, min(wait_s, remaining))
        batch = service.dynamic_events(session_id, limit=16, timeout=timeout_s)
        if not batch.ok:
            stop_reason = "event_loss"
            code = batch.error.code if batch.error else "backend_error"
            message = batch.error.message if batch.error else "dynamic.events failed"
            raise XdbgRpcError(
                "event_loss" if code in {"invalid_state", "backend_error"} else code,
                f"event stream failed during ui drive: {message}",
                details={"code": code},
            )
        events: list[object] = []
        if batch.data:
            raw = batch.data.get("events") or []
            if isinstance(raw, list):
                events = raw
            events_seen += len(events)
            for event in events:
                if not isinstance(event, dict):
                    continue
                event_kind = str(event.get("kind") or "")
                if event_kind in _TERMINAL_EVENT_KINDS:
                    stop_reason = "target_exited"
                    raise XdbgRpcError(
                        "target_exited",
                        "terminal debug event during ui drive",
                        details={"kind": event_kind, "event": event},
                    )
            hit = _match_events(events)
            if hit is not None:
                matched_event = hit
        return events

    try:
        while monotonic() < deadline and events_seen < event_budget:
            state = service.dynamic_state(session_id)
            if not state.ok or state.data is None:
                stop_reason = "lost_debuggee"
                raise XdbgRpcError("invalid_state", "lost debuggee during ui drive")
            debuggee_pid = state.data.get("debuggee_pid")
            debugger_pid = state.data.get("debugger_pid")
            if not isinstance(debuggee_pid, int) or debuggee_pid <= 0:
                stop_reason = "no_debuggee"
                raise XdbgRpcError("invalid_state", "no debuggee during ui drive")
            if not is_pid_alive(debuggee_pid):
                stop_reason = "target_exited"
                raise XdbgRpcError(
                    "target_exited",
                    "debuggee process exited during ui drive",
                    details={"debuggee_pid": debuggee_pid},
                )

            if state.data.get("state") == "paused":
                # Short resume barrier; tolerate immediate rebreak (PostMessage still ok).
                resume_timeout = min(2.0, max(0.2, deadline - monotonic()))
                resumed = service.dynamic_resume(session_id, timeout=resume_timeout)
                if not resumed.ok:
                    stop_reason = "resume_failed"
                    code = resumed.error.code if resumed.error else "backend_error"
                    message = resumed.error.message if resumed.error else "dynamic.resume failed"
                    raise XdbgRpcError(code, f"failed to resume before ui drive step: {message}")
                running = service.dynamic_wait(session_id, "running", timeout=resume_timeout)
                if not running.ok:
                    st = service.dynamic_state(session_id)
                    if not (st.ok and st.data and st.data.get("state") in {"paused", "running"}):
                        stop_reason = "resume_failed"
                        code = running.error.code if running.error else "backend_error"
                        message = (
                            running.error.message if running.error else "wait running failed"
                        )
                        raise XdbgRpcError(
                            code, f"debuggee not runnable before ui drive step: {message}"
                        )

            if cached_allowed is None or cached_for_pid != debuggee_pid:
                cached_allowed, _blocked = resolve_allowed_ui_pids(
                    debuggee_pid=debuggee_pid,
                    debugger_pid=debugger_pid if isinstance(debugger_pid, int) else None,
                    allow_child_pids=allow_child_pids or (),
                    include_same_image_children=include_same_image_children,
                )
                cached_for_pid = debuggee_pid
            allowed = cached_allowed

            if normalized:
                now = monotonic()
                need_window_check = (
                    now - last_window_check >= _WINDOW_CHECK_INTERVAL
                    or str(normalized[0].get("action")) in {"wait", "resolve"}
                    or not saw_windows
                )
                if need_window_check:
                    windows = list_windows_for_pids(sorted(allowed))
                    last_window_check = now
                    if windows:
                        saw_windows = True
                    elif saw_windows:
                        stop_reason = "window_gone"
                        raise XdbgRpcError(
                            "window_gone",
                            "debuggee top-level window disappeared during ui drive",
                            details={"debuggee_pid": debuggee_pid},
                        )
                step = normalized.pop(0)
                try:
                    step_result = run_drive_step(step, allowed_pids=allowed, handles=handles)
                except UiPidBoundaryError as exc:
                    raise XdbgRpcError(exc.code, exc.message, details=dict(exc.details)) from exc
                step_results.append(step_result)
                if step_result.get("action") == "wait" and step_result.get("matched"):
                    ui_goal = True
                    if accept_ui_goal:
                        break
                # Peek events only; do not burn 2s between UI steps.
                _drain_events(wait_s=_STEP_EVENT_PEEK)
                if matched_event is not None:
                    # A queued/stale ``debug.paused`` is common after launch and
                    # must not make a UI-goal drive succeed before its remaining
                    # steps have run.  Other event goals (notably a breakpoint)
                    # still stop immediately; callers that require an event-only
                    # drive use ``accept_ui_goal=False``.
                    incidental_pause = (
                        pattern.kind == "debug.paused"
                        and accept_ui_goal
                        and bool(normalized)
                    )
                    if not incidental_pause:
                        break
                if not normalized and accept_ui_goal and ui_goal:
                    break
                continue

            if accept_ui_goal and ui_goal:
                break

            # No pending UI steps: long-poll for the debug event goal.
            _drain_events(wait_s=_EVENT_LONG_POLL)
            if matched_event is not None:
                break

        _pause_best_effort()
        if matched_event is None and not (accept_ui_goal and ui_goal):
            raise XdbgRpcError(
                "timeout",
                "ui drive did not reach event or UI goal before timeout/budget",
                details={
                    "kind": kind,
                    "events_seen": events_seen,
                    "steps_executed": len(step_results),
                    "stop_reason": stop_reason or "timeout",
                },
            )
        payload = {
            "matched_event": matched_event,
            "ui_goal": ui_goal,
            "steps": step_results,
            "events_seen": events_seen,
            "stopped": "paused",
            "stop_reason": stop_reason or ("ui_goal" if ui_goal else "event"),
            "architecture": "ui_burst",
            "note": "UI drive stopped; debuggee pause attempted",
        }
        _timeline_append(
            service,
            session_id,
            "ui.drive",
            "ui drive finished",
            matched=bool(matched_event),
            ui_goal=ui_goal,
            steps=len(step_results),
        )
        _ensure_repository(service).append_audit(
            session_id=session_id,
            action="ui.drive",
            params_summary={"kind": kind, "steps": len(step_results)},
            ok=True,
            result_summary={"ui_goal": ui_goal, "matched": matched_event is not None},
        )
        return _success(payload, session_id=session_id, capability="ui.drive_to_event")
    except XdbgRpcError as exc:
        _pause_best_effort()
        _ensure_repository(service).append_audit(
            session_id=session_id,
            action="ui.drive",
            params_summary={"kind": kind, "steps": len(step_results), "stop_reason": stop_reason},
            ok=False,
            result_summary={"code": exc.code, "message": str(exc)},
        )
        return _failure(exc, session_id=session_id)
    except BaseException as exc:
        _pause_best_effort()
        return _failure(exc, session_id=session_id)

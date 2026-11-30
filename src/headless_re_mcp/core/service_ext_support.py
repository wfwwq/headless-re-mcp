"""Shared helpers for the optional-backend service mixins.

Each helper does the bookkeeping a tool performs after its work: registering the
file a capture wrote, appending a timeline entry, recording which backend served
a session, and noting a session's lifecycle in the store. None of them may
become the outcome -- a store that went away afterwards is reported in the
result's ``meta`` instead of raising -- so a backend mixin can call them without
a guard of its own. The debuggee guard is here too: frida and windbg both read
the same debuggee pid, and neither should depend on the other for it.
"""

from __future__ import annotations

from contextlib import suppress
from pathlib import Path
from typing import Any, cast

from headless_re_mcp.backends.x64dbg.client import XdbgRpcError
from headless_re_mcp.core.models import Result
from headless_re_mcp.core.repository import AnalysisRepository, SqliteAnalysisRepository
from headless_re_mcp.core.session import file_sha256

JsonObject = dict[str, Any]


def _ensure_repository(service: Any) -> AnalysisRepository:
    repository = getattr(service, "repository", None)
    if repository is None:
        repository = SqliteAnalysisRepository(service.settings.artifact_root)
        service.repository = repository
    return repository


def _record_artifact(service: Any, **fields: Any) -> JsonObject:
    """Register through the service so the retention checkpoint runs too."""
    recorder = getattr(service, "record_artifact", None)
    if callable(recorder):
        return cast(JsonObject, recorder(**fields))
    return _ensure_repository(service).register_artifact(**fields)


def _register_capture(
    service: Any,
    session_id: str,
    path: Path,
    *,
    kind: str,
    source: str,
    payload: JsonObject,
) -> JsonObject:
    """Register a file a capture wrote, and return its id alongside the payload.

    A bare path is a dead end in both directions: nothing on the tool surface
    opens one, so an agent cannot read back the screenshot or HAR it just asked
    for, and retention only collects what the repository knows about, so an
    unattended capture grows the artifact root with files nothing can reclaim.

    Registering must not fail the capture -- the file exists either way -- so a
    failure travels in the payload rather than as an exception.
    """
    if not path.is_file():
        return payload
    try:
        artifact = _record_artifact(
            service,
            session_id=session_id,
            kind=kind,
            path=path,
            sha256=file_sha256(path),
            source=source,
            size=path.stat().st_size,
        )
    except BaseException as exc:  # noqa: BLE001 - reported, never raised
        return {**payload, "artifact_error": str(exc)}
    return {**payload, "artifact_id": artifact["id"]}


def _timeline_append(
    service: Any,
    session_id: str,
    event: str,
    message: str,
    **details: object,
) -> None:
    _ensure_repository(service).append_timeline(
        session_id,
        event,
        message,
        **details,
    )


def _record_backend(service: Any, session_id: str, kind: str, **fields: object) -> None:
    _ensure_repository(service).record_backend(session_id, kind, **fields)


def _note_failed(action: str, exc: BaseException, result: Result[JsonObject]) -> None:
    """Say the bookkeeping failed, without making that the outcome.

    These run after the work they describe. An artifact root that disappeared
    under the service -- a disk cleanup, a scanner quarantine, a volume that
    came back unmounted -- makes the store unopenable, and the exception used to
    leave close_session, so a session that really had closed answered with a
    traceback instead of an envelope and stayed CLOSING for good.

    Swallowing it outright would be the opposite mistake: the session really did
    open or close, but nothing recorded it, and an unattended caller would keep
    working against an audit trail that quietly stopped. So it lands in ``meta``,
    where it neither changes the result nor goes unseen.
    """
    from headless_re_mcp.error_boundary import record_exception

    with suppress(BaseException):
        record_exception(exc, context=f"bookkeeping:{action}")
    with suppress(BaseException):
        result.meta["persisted"] = False
        result.meta["persist_error"] = f"{type(exc).__name__}: {exc}"[:200]


def note_session_created(service: Any, binary: str, result: Result[JsonObject]) -> None:
    try:
        _ensure_repository(service).note_session_created(binary, result)
    except BaseException as exc:  # noqa: BLE001 - reported in meta, never raised
        _note_failed("session.created", exc, result)


def note_session_closed(service: Any, session_id: str, result: Result[JsonObject]) -> None:
    try:
        session = service.registry.get(session_id)
    except (KeyError, RuntimeError):
        session = None
    try:
        _ensure_repository(service).note_session_closed(session_id, session, result)
    except BaseException as exc:  # noqa: BLE001 - reported in meta, never raised
        _note_failed("session.closed", exc, result)


def _require_debuggee_pid(service: Any, session_id: str) -> int:
    state = service.dynamic_state(session_id)
    if not state.ok or state.data is None:
        raise XdbgRpcError("invalid_state", "cannot read dynamic state for optional backend")
    pid = state.data.get("debuggee_pid")
    if not isinstance(pid, int) or pid <= 0:
        raise XdbgRpcError("invalid_state", "no active debuggee for optional backend")
    return pid

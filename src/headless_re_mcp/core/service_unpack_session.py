"""Custody of the staged unpack session: where it is stored and how it advances.

Every stage writes its state back through ``_store_unpack_session`` and refuses
to start unless ``_guard_unpack_active`` says the session may continue, so those
two rules decide whether an unattended run can be resumed or is already dead.
Keeping them apart from the tool surface gives the persistence and
phase-advance rules one home; behaviour is unchanged by the move.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from headless_re_mcp.core.models import Result, RpcError
from headless_re_mcp.unpack.phase_bridge import (
    note_dump_success,
    note_imports_rebuilt,
    note_verified,
)
from headless_re_mcp.unpack.session import (
    UnpackPhase,
    UnpackSessionError,
    UnpackSessionState,
    check_timeout,
    ensure_unpack_active,
    persist_state_snapshot,
    write_timeline_jsonl,
)

if TYPE_CHECKING:
    from headless_re_mcp.config import Settings
    from headless_re_mcp.core.repository import AnalysisRepository
    from headless_re_mcp.core.runtime_state import UnpackStateOwner

JsonObject = dict[str, Any]


class UnpackSessionMixin:
    """Store, guard and advance the staged unpack session."""

    settings: Settings
    repository: AnalysisRepository
    _unpack_owner: UnpackStateOwner[UnpackSessionState]

    def _unpack_session_dir(self, session_id: str) -> Path:
        if not session_id or Path(session_id).name != session_id:
            raise ValueError("invalid session id for unpack artifact path")
        return (
            self.settings.artifact_root.expanduser().resolve() / "unpack" / session_id / "session"
        )

    def _store_unpack_session(self, state: UnpackSessionState) -> None:
        self._unpack_owner.put(state.session_id, state)

        def write(directory: Path) -> None:
            write_timeline_jsonl(state, directory / "timeline.jsonl")
            persist_state_snapshot(state, directory / "state.json")

        self.repository.persist_unpack_state(
            state.session_id,
            write=write,
        )

    def _guard_unpack_active(
        self,
        session_id: str,
        *,
        stage: str,
    ) -> Result[JsonObject] | None:
        """Block new unpack work when session is timed out / cancelled / terminal.

        Returns an error ``Result`` to propagate, or ``None`` when work may proceed
        (including when no unpack session exists yet).
        """
        state = self._unpack_owner.get(session_id)
        if state is None:
            return None
        checked, code = ensure_unpack_active(state, stage=stage)
        if checked is not state:
            self._store_unpack_session(checked)
            state = checked
        elif code is not None and state.phase in {
            UnpackPhase.FAILED,
            UnpackPhase.CANCELLED,
            UnpackPhase.REANALYZED,
        }:
            # Already terminal; refresh store is a no-op but keeps API uniform.
            self._store_unpack_session(state)
        if code is None:
            return None
        message = (
            state.failure.message
            if state.failure is not None and code == "unpack_timeout"
            else f"unpack session cannot continue ({state.phase.value}) at {stage}"
        )
        details: JsonObject = {"phase": state.phase.value, "stage": stage}
        if state.failure is not None:
            details["failure"] = state.failure.to_dict()
        return Result[JsonObject](
            ok=False,
            error=RpcError(code=code, message=message, details=details),
            meta={"unpack": state.to_dict()},
        )

    def _advance_unpack_after_dump(
        self,
        session_id: str,
        *,
        path: str,
        sha256: str,
    ) -> None:
        """Advance session to dumped when a dump artifact is produced."""
        state = self._unpack_owner.get(session_id)
        if state is None:
            return
        try:
            state = check_timeout(state)
            if state.phase == UnpackPhase.FAILED:
                self._store_unpack_session(state)
                return
            state = note_dump_success(
                state,
                output_path=path,
                sha256=sha256,
                module_base=state.module_base,
            )
            self._store_unpack_session(state)
        except UnpackSessionError:
            return

    def _advance_unpack_after_imports_rebuilt(
        self,
        session_id: str,
        *,
        path: str,
        sha256: str,
        kind: str,
    ) -> None:
        """Advance session to imports_rebuilt after IAT/PE rebuild."""
        state = self._unpack_owner.get(session_id)
        if state is None:
            return
        try:
            state = check_timeout(state)
            if state.phase == UnpackPhase.FAILED:
                self._store_unpack_session(state)
                return
            state = note_imports_rebuilt(
                state,
                output_path=path,
                sha256=sha256,
                kind=kind,
            )
            self._store_unpack_session(state)
        except UnpackSessionError:
            return

    def _advance_unpack_after_verify(
        self,
        session_id: str,
        *,
        path: str,
        sha256: str,
        open_ida: bool,
        ida_ok: bool,
    ) -> None:
        """Advance session to verified / reanalyzed after unpack.verify."""
        state = self._unpack_owner.get(session_id)
        if state is None:
            return
        try:
            state = check_timeout(state)
            if state.phase == UnpackPhase.FAILED:
                self._store_unpack_session(state)
                return
            state = note_verified(
                state,
                path=path,
                sha256=sha256,
                reanalyzed=bool(open_ida and ida_ok),
            )
            self._store_unpack_session(state)
        except UnpackSessionError:
            return

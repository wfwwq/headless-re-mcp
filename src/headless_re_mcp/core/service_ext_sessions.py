"""Session inventory reads shared by the registry and the stored session rows.

``sessions.unclean`` lists what a crash left behind; the peek behind
``sessions.last_known`` answers for a session this process no longer holds by
falling back to the stored row, so an id that was closed or never restored still
resolves.
"""

from __future__ import annotations

from typing import Any

from headless_re_mcp.core.models import Result
from headless_re_mcp.core.results import _failure, _success
from headless_re_mcp.core.service_ext_support import _ensure_repository
from headless_re_mcp.core.session import SessionNotFound, SessionRegistry

JsonObject = dict[str, Any]


class SessionInventoryMixin:
    """Read-only views of live and stored session records."""

    registry: SessionRegistry

    def sessions_unclean(self, offset: int = 0, limit: int = 100) -> Result[JsonObject]:
        try:
            items, total = _ensure_repository(self).list_unclean_sessions(
                offset=offset, limit=limit
            )
        except BaseException as exc:
            return _failure(exc)
        start = max(0, int(offset))
        return _success(
            {
                "sessions": items,
                "count": len(items),
                "total": total,
                "offset": start,
                "has_more": start + len(items) < total,
            }
        )

    def peek_session_record(self, session_id: str) -> Result[JsonObject]:
        """Live session if this process still has it, otherwise the stored row.

        After a console restart unclean rows are hydrated back into the
        registry (same id, dormant). last-known still answers for ids that
        were closed or never restored.
        """
        try:
            try:
                session = self.registry.get(session_id)
            except SessionNotFound:
                session = None
            if session is not None:
                binary = str(session.locator or session.binary or "")
                state = (
                    session.state.value
                    if hasattr(session.state, "value")
                    else str(session.state)
                )
                return _success(
                    {
                        "live": True,
                        "id": session.id,
                        "binary": binary,
                        "state": state,
                    }
                )
            row = _ensure_repository(self).peek_session(session_id)
            if not row:
                raise SessionNotFound.for_id(session_id)
            return _success(
                {
                    "live": False,
                    "id": str(row.get("id") or session_id),
                    "binary": str(row.get("binary") or ""),
                    "state": row.get("state"),
                    "updated_at": row.get("updated_at"),
                }
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

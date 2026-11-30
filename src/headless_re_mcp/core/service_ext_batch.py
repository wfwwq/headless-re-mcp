"""batch.analyze: one session per binary with bounded parallelism.

Each entry succeeds or fails on its own so a single bad sample cannot abort the
batch, and parallelism is capped because every static backend is a real analyser
process rather than a coroutine.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from headless_re_mcp.core.models import Result
from headless_re_mcp.core.results import _failure, _success

JsonObject = dict[str, Any]


class BatchAnalysisMixin:
    """Bounded fan-out over create_session/open_static."""

    create_session: Callable[[str], Result[JsonObject]]
    open_static: Callable[[str], Result[JsonObject]]

    def batch_analyze(
        self,
        binaries: Sequence[str],
        *,
        max_workers: int = 2,
        open_static: bool = True,
    ) -> Result[JsonObject]:
        """Create one session per binary with bounded parallelism.

        Each entry succeeds or fails on its own so a single bad sample cannot
        abort the batch. Parallelism is capped because every static backend is a
        real analyser process, not a coroutine.
        """
        try:
            paths = [str(item).strip() for item in binaries if str(item).strip()]
            if not paths:
                raise ValueError("binaries must contain at least one path")
            if len(paths) > 32:
                raise ValueError("binaries must contain at most 32 paths")
            if (
                isinstance(max_workers, bool)
                or type(max_workers) is not int
                or not 1 <= max_workers <= 8
            ):
                raise ValueError("max_workers must be 1..8")

            def analyse(path: str) -> JsonObject:
                entry: JsonObject = {"binary": path, "ok": False, "session_id": None}
                created = self.create_session(path)
                if not created.ok or created.data is None:
                    if created.error is not None:
                        entry["error"] = created.error.model_dump(mode="json")
                    return entry
                session = created.data.get("session")
                if not isinstance(session, dict):
                    entry["error"] = {"code": "rpc_protocol_error", "message": "no session"}
                    return entry
                session_id = str(session["id"])
                entry["session_id"] = session_id
                entry["ok"] = True
                if open_static:
                    opened = self.open_static(session_id)
                    entry["static_open"] = bool(opened.ok)
                    if not opened.ok:
                        entry["ok"] = False
                        if opened.error is not None:
                            entry["error"] = opened.error.model_dump(mode="json")
                return entry

            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                entries = list(pool.map(analyse, paths))

            succeeded = sum(1 for entry in entries if entry["ok"])
            return _success(
                {
                    "entries": entries,
                    "count": len(entries),
                    "succeeded": succeeded,
                    "failed": len(entries) - succeeded,
                    "max_workers": max_workers,
                }
            )
        except BaseException as exc:
            return _failure(exc)

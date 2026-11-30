"""External engines ``unpack.verify`` consults: the DIE rescan and IDA reopen.

DIE is a CLI (``diec``): the invocation, its timeout and the parse of its
findings into the verify payload live here, so the tool surface only decides
whether to run it. The IDA reopen is the same boundary one layer up -- a second
backend session opened and compared against a baseline -- and its failures are
notes on the payload rather than errors, because verify still stands without it.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from headless_re_mcp.detection import ScanMode
from headless_re_mcp.detection.die import DieScanError

if TYPE_CHECKING:
    from headless_re_mcp.core.models import Result
    from headless_re_mcp.core.service import DieScanner

JsonObject = dict[str, Any]


class UnpackVerifyAdaptersMixin:
    """DIE findings and the IDA reopen, as payload fragments for unpack.verify."""

    _die_scanner: DieScanner

    if TYPE_CHECKING:

        def create_session(self, binary: str) -> Result[JsonObject]: ...

        def open_static(self, session_id: str) -> Result[JsonObject]: ...

        def static_functions(
            self,
            session_id: str,
            *,
            offset: int = 0,
            limit: int = 100,
        ) -> Result[JsonObject]: ...

    def _die_rescan(
        self,
        diec: Path,
        target: Path,
        *,
        timeout: float,
    ) -> tuple[JsonObject, list[str]]:
        """Rescan a rebuilt PE with DIE; a failure is a note, not an exception."""
        try:
            die_result = self._die_scanner(
                diec,
                target,
                mode=ScanMode.NORMAL,
                timeout=timeout,
            )
        except DieScanError as exc:
            return {"status": "failed", "error": str(exc)}, [f"DIE rescan failed: {exc}"]
        return (
            {
                "status": "completed",
                "version": die_result.source.version,
                "finding_count": len(die_result.findings),
                "findings": [
                    {
                        "category": finding.category.value
                        if hasattr(finding.category, "value")
                        else str(finding.category),
                        "name": finding.name,
                        "summary": finding.summary,
                    }
                    for finding in die_result.findings[:32]
                ],
            },
            [],
        )

    def _ida_reopen_and_compare(
        self,
        target: Path,
        *,
        baseline_session_id: str | None,
    ) -> tuple[JsonObject | None, list[str]]:
        """Reopen a rebuilt PE in IDA and compare its functions with a baseline."""
        child = self.create_session(str(target))
        if not child.ok or child.data is None:
            return (
                {
                    "static_open_ok": False,
                    "error": child.error.model_dump() if child.error else None,
                },
                ["IDA reopen failed"],
            )
        child_id = str(child.data["session"]["id"])
        opened = self.open_static(child_id)
        compare: JsonObject = {
            "session_id": child_id,
            "static_open_ok": opened.ok,
        }
        unfixed: list[str] = []
        if baseline_session_id:
            try:
                base_funcs = self.static_functions(baseline_session_id)
                new_funcs = self.static_functions(child_id) if opened.ok else None
                compare["baseline_functions"] = base_funcs.data if base_funcs.ok else None
                compare["rebuilt_functions"] = (
                    new_funcs.data if new_funcs and new_funcs.ok else None
                )
            except Exception as exc:  # noqa: BLE001 - compare is best-effort
                compare["compare_error"] = str(exc)
                unfixed.append("IDA function compare incomplete")
        return compare, unfixed

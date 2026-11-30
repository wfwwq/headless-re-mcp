"""Doctor, backend liveness and the readiness probe.

These answer "can this process accept work, and are the backends behind it
still alive?" without opening anything or provoking a reconnect. Behaviour is
unchanged by the move.

The declarations below name the members this mixin borrows from the rest of
``AnalysisService``; mypy checks them against the real definitions."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from headless_re_mcp.core.models import Result, SessionState
from headless_re_mcp.core.results import _failure, _success
from headless_re_mcp.doctor import run_doctor
from headless_re_mcp.telemetry import telemetry_log_path

if TYPE_CHECKING:
    from headless_re_mcp.config import Settings
    from headless_re_mcp.core.health import BackendHealthMonitor
    from headless_re_mcp.core.repository import AnalysisRepository
    from headless_re_mcp.core.retention import ArtifactRetention, UsageCache
    from headless_re_mcp.core.session import SessionRegistry

JsonObject = dict[str, Any]


class HealthMixin:
    """doctor, session health and the readiness probe."""

    settings: Settings
    registry: SessionRegistry
    repository: AnalysisRepository
    _health: BackendHealthMonitor
    _artifact_usage: UsageCache
    _retention: ArtifactRetention

    def doctor(self) -> Result[JsonObject]:
        return _success(run_doctor(self.settings).to_dict())

    def session_health(self, session_id: str | None = None) -> Result[JsonObject]:
        """Report backend liveness and any connections the monitor rebuilt.

        Checking synchronously means the answer reflects the moment it was asked
        rather than the last background sweep, which matters when a caller is
        deciding whether to recover.
        """
        try:
            if session_id is not None:
                self.registry.get(session_id)
            self._health.check_once(repair=False)
            backends = self._health.report(session_id)
            return _success(
                {
                    "backends": backends,
                    "count": len(backends),
                    # None rather than True when nothing is open: "all zero
                    # backends are fine" reads as a clean bill of health.
                    "healthy": (
                        all(item["healthy"] for item in backends) if backends else None
                    ),
                },
                session_id=session_id,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def backend_health_snapshot(self) -> list[JsonObject]:
        """Return the last sweep's view without provoking a new one.

        Passive on purpose: a readiness probe runs on a short interval and must
        never trigger the monitor's reconnect path, which can block on a worker.
        """
        return self._health.report()

    def readiness(self) -> Result[JsonObject]:
        """Report whether this process can accept new work, and which build it is."""
        from headless_re_mcp.core.service import readiness_report

        try:
            live = [
                session
                for session in self.registry.list()
                if session.state not in {SessionState.CLOSED, SessionState.FAILED}
            ]
            return _success(
                readiness_report(
                    repository=self.repository,
                    artifact_root=self.settings.artifact_root,
                    open_sessions=len(live),
                    backends=self.backend_health_snapshot(),
                    telemetry_log=telemetry_log_path(),
                    # Cached: a probe runs on a short interval and must not walk
                    # the whole artifact tree every time.
                    disk=self._artifact_usage.get(self.settings.artifact_root).as_json(),
                    disk_budget_bytes=self._retention.max_total_bytes,
                )
            )
        except BaseException as exc:
            return _failure(exc)

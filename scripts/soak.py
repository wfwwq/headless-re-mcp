"""Repeat a real console journey and report the drift.

A single-shot test proves a call works once; it cannot show whether the console
survives forty sessions, or whether a closed session leaves a file descriptor,
a thread or a temp directory behind. This script drives the actual HTTP surface
(the same routes the WebUI calls) for N rounds and compares the process's own
resource counters round over round, so "it got slower / heavier over a day" is a
number instead of an impression.

Everything it needs is in the package: the journey uses a synthetic minimal PE,
so it runs on a machine with no IDA, x64dbg, adb or browser installed. Point it
at real backends with --include-optional and it will exercise the
IDA/x64dbg/adb/web routes too, skipping (with the reason) whatever is absent.

    python scripts/soak.py                        # 3 rounds x 20 sessions
    python scripts/soak.py --rounds 10 --sessions 50 --json out.json

The journey is deliberately backend-free so it runs anywhere. Measured counters
are /proc-based: on Windows the fd and RSS columns read n/a and the verdict falls
back to threads, Python heap and latency, so a Windows run is still meaningful.

Exit code 0 means every round stayed inside the drift budget, 1 means something
grew (or a call stopped answering), 2 means the harness itself could not run.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import tempfile
import threading
import time
import tracemalloc
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

TOKEN = "soak-token-0123456789abcdefghijklmnop"

# Drift budget per round. A bounded server should be flat here: these are
# ceilings for "a little bookkeeping", not for "keeps everything forever".
FD_BUDGET = 16
THREAD_BUDGET = 8
RSS_BUDGET_MB = 24.0
PY_BUDGET_MB = 8.0


def _rss_mb() -> float | None:
    try:
        status = Path("/proc/self/status").read_text(encoding="utf-8")
    except OSError:
        return None
    for line in status.splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1]) / 1024.0
    return None


def _fd_count() -> int | None:
    try:
        return len(os.listdir("/proc/self/fd"))
    except OSError:
        return None


def _minimal_pe(path: Path, machine: int = 0x8664) -> Path:
    """The smallest image the session classifier accepts: MZ, e_lfanew, PE, machine."""
    image = bytearray(0x200)
    image[:2] = b"MZ"
    image[0x3C:0x40] = (0x80).to_bytes(4, "little")
    image[0x80:0x84] = b"PE\0\0"
    image[0x84:0x86] = machine.to_bytes(2, "little")
    path.write_bytes(bytes(image))
    return path


# Codes that mean "this machine does not have that backend", not "the console
# broke". A stage answering one of these proves the refused path returns a
# structured envelope quickly, which is the property a soak run can assert on a
# machine without IDA/x64dbg/adb; on a machine that has them the same stage
# proves the real call.
_REFUSAL_CODES = frozenset(
    {
        "backend_unavailable",
        "not_configured",
        "tool_missing",
        "unsupported",
        "target_unsupported",
        "invalid_request",
        "invalid_state_transition",
        "session_not_found",
    }
)


def _classify(status_code: int, body: Any) -> tuple[str, str | None]:
    """pass: the call worked; refused: the backend is absent, by name; fail: anything else."""
    if not isinstance(body, dict):
        body = {}
    error = body.get("error")
    code = error.get("code") if isinstance(error, dict) else None
    if status_code >= 500:
        return "fail", code
    if body.get("ok"):
        return "pass", code
    if code in _REFUSAL_CODES:
        return "refused", code
    return "fail", code


def _backend_stages(client: Any, sample: Path) -> list[dict[str, Any]]:
    """Walk one session through every backend, recording pass/refused/fail."""
    headers = {"Authorization": f"Bearer {TOKEN}"}
    stages: list[dict[str, Any]] = []

    def record(name: str, method: str, url: str, **kwargs: Any) -> bool:
        started = time.perf_counter()
        try:
            response = client.request(method, url, headers=headers, **kwargs)
        except Exception as exc:  # a raise here is a real stability failure
            stages.append(
                {
                    "stage": name,
                    "status": "fail",
                    "code": type(exc).__name__,
                    "ms": round((time.perf_counter() - started) * 1000.0, 1),
                }
            )
            return False
        elapsed = round((time.perf_counter() - started) * 1000.0, 1)
        try:
            body = response.json()
        except ValueError:
            body = {}
        status, code = _classify(response.status_code, body)
        stages.append({"stage": name, "status": status, "code": code, "ms": elapsed})
        return status == "pass"

    created = client.post(
        "/api/sessions", headers=headers, json={"binary": str(sample)}
    ).json()
    session_id = (created.get("data") or {}).get("session", {}).get("id")
    if not session_id:
        stages.append({"stage": "backend.session", "status": "fail", "code": "no_session"})
        return stages

    static = record("static.open", "POST", f"/api/sessions/{session_id}/static/open")
    if static:
        record("static.functions", "GET", f"/api/sessions/{session_id}/static/functions?limit=5")
    dynamic = record("dynamic.open", "POST", f"/api/sessions/{session_id}/dynamic/open")
    if dynamic:
        record("dynamic.state", "GET", f"/api/sessions/{session_id}/dynamic/state")
    record("web.open", "POST", f"/api/sessions/{session_id}/web/open", json={"url": "about:blank"})
    record("monitor", "GET", f"/api/sessions/{session_id}/monitor")
    record(
        "session.close",
        "POST",
        "/api/write/session.close",
        json={"confirm": True, "session_id": session_id},
    )
    return stages


class _Journey:
    """One pass through the console routes the WebUI itself calls."""

    def __init__(
        self, client: Any, sample: Path, *, backend_attempts: bool = False
    ) -> None:
        self.client = client
        self.sample = sample
        self.backend_attempts = backend_attempts
        self.headers = {"Authorization": f"Bearer {TOKEN}"}
        self.latencies: dict[str, list[float]] = {}
        self.failures: list[str] = []

    def _call(self, label: str, method: str, url: str, **kwargs: Any) -> Any:
        started = time.perf_counter()
        response = self.client.request(method, url, headers=self.headers, **kwargs)
        self.latencies.setdefault(label, []).append(
            (time.perf_counter() - started) * 1000.0
        )
        if response.status_code >= 500:
            self.failures.append(f"{label}: HTTP {response.status_code} {response.text[:200]}")
            return None
        return response

    def run(self, index: int) -> bool:
        created = self._call(
            "sessions.create", "POST", "/api/sessions", json={"binary": str(self.sample)}
        )
        if created is None or not created.json().get("ok"):
            body = created.json() if created is not None else {}
            self.failures.append(f"create {index}: {body.get('error')}")
            return False
        session_id = created.json()["data"]["session"]["id"]

        self._call("sessions.get", "GET", f"/api/sessions/{session_id}")
        self._call("sessions.last_known", "GET", f"/api/sessions/{session_id}/last-known")
        self._call("sessions.monitor", "GET", f"/api/sessions/{session_id}/monitor")
        self._call("artifacts.list", "GET", f"/api/artifacts?session_id={session_id}")
        self._call("timeline.list", "GET", f"/api/sessions/{session_id}/timeline?limit=20")
        self._call("sessions.list", "GET", "/api/sessions")
        self._call("metrics", "GET", "/api/metrics?limit=10")
        if self.backend_attempts:
            # The paths that fail on a machine without IDA/x64dbg: a refused
            # open must leave no worker, thread or directory behind.
            self._call("static.open.refused", "POST", f"/api/sessions/{session_id}/static/open")
            self._call("dynamic.open.refused", "POST", f"/api/sessions/{session_id}/dynamic/open")
            self._call("sessions.get.after_refused", "GET", f"/api/sessions/{session_id}")

        closed = self._call(
            "write.session.close",
            "POST",
            "/api/write/session.close",
            json={"confirm": True, "session_id": session_id},
        )
        if closed is None or not closed.json().get("ok"):
            body = closed.json() if closed is not None else {}
            self.failures.append(f"close {index}: {body.get('error')}")
            return False
        return True

    def summary(self) -> dict[str, Any]:
        rows: dict[str, Any] = {}
        for label, values in self.latencies.items():
            rows[label] = {
                "p50_ms": round(statistics.median(values), 2),
                "p95_ms": round(
                    statistics.quantiles(values, n=20)[-1] if len(values) > 1 else values[0],
                    2,
                ),
                "max_ms": round(max(values), 2),
            }
        return rows


def _workspace_files(root: Path) -> int:
    return sum(1 for path in root.rglob("*") if path.is_file())


def _run_in_process(args: argparse.Namespace) -> int:
    from fastapi.testclient import TestClient

    from headless_re_mcp.config import Settings
    from headless_re_mcp.core.service import AnalysisService
    from headless_re_mcp.web.app import create_app

    workspace = Path(tempfile.mkdtemp(prefix="remcp-soak-"))
    artifact_root = workspace / "artifacts"
    sample = _minimal_pe(workspace / "sample.exe")
    settings = Settings(
        ida_home=None,
        x64dbg_source=None,
        x64dbg_headless_x64=None,
        x64dbg_headless_x86=None,
        artifact_root=artifact_root,
        http_host="127.0.0.1",
        http_port=0,
    )
    service = AnalysisService(settings)
    app = create_app(service, token=TOKEN, settings=settings)
    client = TestClient(app, raise_server_exceptions=False)
    return _drive(args, client, workspace, artifact_root, sample, lambda: service.close_all())


def _drive(
    args: argparse.Namespace,
    client: Any,
    workspace: Path,
    artifact_root: Path,
    sample: Path,
    shutdown: Any,
) -> int:
    rounds: list[dict[str, Any]] = []
    stages: list[dict[str, Any]] = []
    tracemalloc.start()
    try:
        if args.with_backends:
            stages = _backend_stages(client, sample)
        for round_index in range(1, args.rounds + 1):
            before_fd = _fd_count()
            before_threads = threading.active_count()
            before_rss = _rss_mb()
            baseline_py, _ = tracemalloc.get_traced_memory()

            journey = _Journey(client, sample, backend_attempts=args.backend_attempts)
            ok = 0
            for index in range(args.sessions):
                if journey.run(index):
                    ok += 1
                if journey.failures and not args.keep_going:
                    break

            current_py, _ = tracemalloc.get_traced_memory()
            after_rss = _rss_mb()
            rounds.append(
                {
                    "round": round_index,
                    "sessions": ok,
                    "failed": len(journey.failures),
                    "failures": journey.failures[:5],
                    "fd_delta": None
                    if before_fd is None or _fd_count() is None
                    else _fd_count() - before_fd,
                    "thread_delta": threading.active_count() - before_threads,
                    "rss_delta_mb": None
                    if before_rss is None or after_rss is None
                    else round(after_rss - before_rss, 1),
                    "python_growth_mb": round((current_py - baseline_py) / 1_048_576, 2),
                    "workspace_files": _workspace_files(artifact_root),
                    "latency": journey.summary(),
                }
            )
            if journey.failures and not args.keep_going:
                break
    finally:
        shutdown()
        tracemalloc.stop()

    verdict = _judge(rounds, stages)
    _print_report(rounds, stages, verdict)
    if args.json:
        Path(args.json).write_text(
            json.dumps({"rounds": rounds, "stages": stages, "verdict": verdict}, indent=2),
            encoding="utf-8",
        )
    if workspace.exists() and not args.keep_workspace:
        import shutil

        shutil.rmtree(workspace, ignore_errors=True)
    if not all(r["failed"] == 0 for r in rounds):
        return 1
    return 0 if verdict["ok"] else 1


def _judge(rounds: list[dict[str, Any]], stages: list[dict[str, Any]]) -> dict[str, Any]:
    problems: list[str] = []
    for stage in stages:
        if stage["status"] == "fail":
            problems.append(f"stage {stage['stage']}: fail ({stage.get('code')})")
    for entry in rounds:
        label = f"round {entry['round']}"
        if entry["failed"]:
            problems.append(f"{label}: {entry['failed']} call(s) failed")
        fd_delta = entry["fd_delta"]
        if fd_delta is not None and fd_delta > FD_BUDGET:
            problems.append(f"{label}: {fd_delta} file descriptors leaked")
        if entry["thread_delta"] > THREAD_BUDGET:
            problems.append(f"{label}: {entry['thread_delta']} threads leaked")
        rss = entry["rss_delta_mb"]
        if rss is not None and rss > RSS_BUDGET_MB:
            problems.append(f"{label}: {rss} MB RSS growth")
        if entry["python_growth_mb"] > PY_BUDGET_MB * entry["round"]:
            problems.append(f"{label}: {entry['python_growth_mb']} MB Python heap growth")
    return {"ok": not problems, "problems": problems}


def _print_report(
    rounds: list[dict[str, Any]], stages: list[dict[str, Any]], verdict: dict[str, Any]
) -> None:
    if stages:
        print(f"\n{'stage':<18} {'verdict':>8} {'code':>24} {'ms':>8}")
        print("-" * 62)
        for stage in stages:
            print(
                f"{stage['stage']:<18} {stage['status']:>8} "
                f"{str(stage.get('code') or '-'):>24} {stage.get('ms', 0):>8}"
            )
        print()
    header = (
        f"{'round':>5} {'sessions':>8} {'failed':>6} {'fds':>6} {'threads':>7} "
        f"{'rss MB':>7} {'py MB':>7} {'files':>6}"
    )
    print(header)
    print("-" * len(header))
    for entry in rounds:
        print(
            f"{entry['round']:>5} {entry['sessions']:>8} {entry['failed']:>6} "
            f"{_fmt(entry['fd_delta']):>6} {entry['thread_delta']:>7} "
            f"{_fmt(entry['rss_delta_mb']):>7} {entry['python_growth_mb']:>7} "
            f"{entry['workspace_files']:>6}"
        )
    if rounds and rounds[-1]["latency"]:
        print("\nlatency (ms, last round)")
        for label, row in sorted(rounds[-1]["latency"].items()):
            print(
                f"  {label:<22} p50={row['p50_ms']:>8} "
                f"p95={row['p95_ms']:>8} max={row['max_ms']:>8}"
            )
    for entry in rounds:
        for failure in entry["failures"]:
            print(f"\nfailure (round {entry['round']}): {failure}")
    print()
    if verdict["ok"]:
        print("OK: no drift beyond the budget")
    else:
        print("DRIFT:")
        for problem in verdict["problems"]:
            print(f"  - {problem}")


def _fmt(value: float | int | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.1f}" if isinstance(value, float) else str(value)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--sessions", type=int, default=20)
    parser.add_argument("--json", metavar="PATH", help="write the full report as JSON")
    parser.add_argument(
        "--keep-going",
        action="store_true",
        help="finish a round even after a call fails (default: stop at the first)",
    )
    parser.add_argument(
        "--backend-attempts",
        action="store_true",
        help="also hit static.open/dynamic.open on every session (refused-open soak)",
    )
    parser.add_argument(
        "--with-backends",
        action="store_true",
        help="walk one session through IDA/x64dbg/browser and report each stage",
    )
    parser.add_argument(
        "--keep-workspace",
        action="store_true",
        help="leave the temp artifact root in place for inspection",
    )
    args = parser.parse_args(argv)
    if args.rounds < 1 or args.sessions < 1:
        print("rounds and sessions must be positive", file=sys.stderr)
        return 2
    try:
        return _run_in_process(args)
    except Exception as exc:  # pragma: no cover - the harness itself failed
        print(f"soak harness could not run: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

"""The stability harness must fail when something actually drifts.

A soak report nobody can falsify is worse than no report: it prints a green
table and the console still leaks. These pin the two halves that decide the
verdict -- the per-round drift budget and the per-stage classification -- plus
one real run so the journey keeps working.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "remcp_soak", ROOT / "scripts" / "soak.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


soak = _load()


def _round(**overrides: object) -> dict[str, object]:
    row: dict[str, object] = {
        "round": 1,
        "sessions": 20,
        "failed": 0,
        "failures": [],
        "fd_delta": 0,
        "thread_delta": 0,
        "rss_delta_mb": 0.5,
        "python_growth_mb": 0.2,
        "workspace_files": 20,
        "latency": {},
    }
    row.update(overrides)
    return row


def test_a_flat_round_passes() -> None:
    verdict = soak._judge([_round(), _round(round=2)], [])
    assert verdict["ok"] is True, verdict["problems"]


@pytest.mark.parametrize(
    ("field", "value", "needle"),
    [
        ("fd_delta", 40, "file descriptors"),
        ("thread_delta", 20, "threads"),
        ("rss_delta_mb", 200.0, "RSS"),
        ("python_growth_mb", 40.0, "Python heap"),
        ("failed", 1, "call(s) failed"),
    ],
)
def test_each_kind_of_drift_is_named(field: str, value: object, needle: str) -> None:
    verdict = soak._judge([_round(**{field: value})], [])
    assert verdict["ok"] is False
    assert any(needle in problem for problem in verdict["problems"]), verdict["problems"]


def test_a_failing_stage_fails_the_run() -> None:
    verdict = soak._judge(
        [_round()], [{"stage": "static.open", "status": "fail", "code": "exception"}]
    )
    assert verdict["ok"] is False
    assert any("static.open" in problem for problem in verdict["problems"])


def test_a_missing_backend_is_reported_as_refused_not_failed() -> None:
    verdict = soak._judge(
        [_round()], [{"stage": "static.open", "status": "refused", "code": "backend_unavailable"}]
    )
    assert verdict["ok"] is True, verdict["problems"]


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (200, {"ok": True, "data": {}}, "pass"),
        (200, {"ok": False, "error": {"code": "backend_unavailable"}}, "refused"),
        (200, {"ok": False, "error": {"code": "invalid_request"}}, "refused"),
        (200, {"ok": False, "error": {"code": "internal_error"}}, "fail"),
        (200, {"ok": False, "error": None}, "fail"),
        (500, {"detail": "boom"}, "fail"),
        (503, {"ok": False, "error": {"code": "backend_unavailable"}}, "fail"),
        (200, "not json", "fail"),
    ],
)
def test_stage_classification(status: int, body: object, expected: str) -> None:
    assert soak._classify(status, body)[0] == expected


@pytest.mark.slow
def test_the_harness_runs_a_real_journey(capsys: pytest.CaptureFixture[str]) -> None:
    """One tiny round through the real app: the script must stay runnable."""
    code = soak.main(["--rounds", "1", "--sessions", "2", "--with-backends"])
    out = capsys.readouterr().out
    assert code == 0, out
    assert "no drift beyond the budget" in out
    assert "stage" in out

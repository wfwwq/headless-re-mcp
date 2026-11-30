"""The native setup wizard runs on the checkout, not on a wheel install.

``ensure_repo_on_path`` used to walk up from ``__file__`` and, when that was
not a repo, fall back to ``repo_root()`` — which on a wheel install points at
``site-packages``. The wizard then ran ``pip install -e`` in a directory that
is not a project, producing an opaque pip error. Pin both halves: the source
case still resolves the checkout, and the wheel case refuses by name.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from headless_re_mcp.native_app import bootstrap


@pytest.fixture(autouse=True)
def _restore_cwd() -> None:
    before = os.getcwd()
    yield
    os.chdir(before)


def test_ensure_repo_on_path_resolves_the_checkout() -> None:
    root = bootstrap.ensure_repo_on_path()

    assert (root / "pyproject.toml").is_file()
    assert (root / "src" / "headless_re_mcp").is_dir()
    assert Path.cwd() == root


def test_ensure_repo_on_path_refuses_an_installed_wheel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("headless_re_mcp.config.source_root", lambda: None)

    with pytest.raises(RuntimeError, match="source checkout"):
        bootstrap.ensure_repo_on_path()

"""Structural guarantee: the entry points stay free of optional backends.

The base install is ``mcp`` + ``pydantic`` + ``platformdirs``. IDA, Ghidra,
x64dbg, Playwright, mitmproxy, Frida, PySide6, androguard/pefile and the
Android stack all ship as extras, and ``import headless_re_mcp.cli`` is the
first thing the console script and ``python -m headless_re_mcp`` do. An eager
import of any of them there turns every command -- ``doctor`` included, whose
whole job is to explain what is missing -- into an ImportError on a machine
that does not have the extra installed.

The probe runs in a child interpreter so the rest of the suite cannot seed
``sys.modules`` for it, and installs a meta-path finder that records the
import *attempt* rather than only what landed in ``sys.modules``: on a base
install nothing can land there, so a presence-only check would pass whether
or not the code was actually clean.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import textwrap

import pytest

OPTIONAL_BACKEND_ROOTS = (
    "PySide6",
    "adbutils",
    "androguard",
    "frida",
    "idapro",
    "mitmproxy",
    "pefile",
    "playwright",
    "winsdk",
)

_PROBE = textwrap.dedent(
    """
    import importlib
    import importlib.abc
    import importlib.machinery
    import json
    import sys
    import types

    watched = set(json.loads(sys.argv[1]))
    attempts = []

    class _Recorder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
        def find_spec(self, fullname, path=None, target=None):
            if fullname.split(".")[0] in watched:
                attempts.append(fullname)
                return importlib.machinery.ModuleSpec(fullname, self, is_package=True)
            return None

        def create_module(self, spec):
            module = types.ModuleType(spec.name)
            module.__path__ = []
            return module

        def exec_module(self, module):
            pass

    sys.meta_path.insert(0, _Recorder())
    try:
        importlib.import_module(sys.argv[2])
    except BaseException as exc:
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
    else:
        loaded = sorted({name.split(".")[0] for name in sys.modules} & watched)
        print(json.dumps({"attempted": attempts, "loaded": loaded}))
    """
)


def _probe_import(module: str) -> dict[str, object]:
    completed = subprocess.run(
        [sys.executable, "-c", _PROBE, json.dumps(sorted(OPTIONAL_BACKEND_ROOTS)), module],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    parsed: dict[str, object] = json.loads(completed.stdout)
    return parsed


@pytest.mark.parametrize("module", ["headless_re_mcp", "headless_re_mcp.cli"])
def test_entry_point_never_reaches_an_optional_backend(module: str) -> None:
    probe = _probe_import(module)
    assert "error" not in probe, probe
    assert probe["attempted"] == []
    assert probe["loaded"] == []


def test_web_app_imports_and_stays_off_the_optional_backends() -> None:
    """The web console is the base surface of the ``web`` extra, nothing more."""
    if importlib.util.find_spec("fastapi") is None:
        pytest.skip("web extra not installed")
    probe = _probe_import("headless_re_mcp.web.app")
    assert "error" not in probe, probe
    assert probe["attempted"] == []
    assert probe["loaded"] == []


def test_package_version_still_resolves_lazily() -> None:
    import headless_re_mcp

    assert isinstance(headless_re_mcp.__version__, str)
    assert headless_re_mcp.__version__

    missing = "definitely_not_real"
    with pytest.raises(AttributeError, match=f"no attribute {missing!r}"):
        getattr(headless_re_mcp, missing)

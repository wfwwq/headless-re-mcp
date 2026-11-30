"""Unified headless reverse-engineering MCP."""

from __future__ import annotations

from functools import cache
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    __version__: str

__all__ = ["__version__"]


@cache
def _resolve_version() -> str:
    """Read the installed version, once, and only when somebody asks for it.

    Read from installed metadata rather than a literal: the literal here and
    the one in pyproject.toml drifted apart once already, and a health
    endpoint that reports the wrong version is worse than one that reports
    nothing.

    Deferred to first use because importing ``importlib.metadata`` costs
    ~30ms and ~114 modules, which every CLI start, every test process, and
    every short-lived tool invocation would otherwise pay for a string most
    of them never read.
    """
    from importlib.metadata import PackageNotFoundError
    from importlib.metadata import version as _installed_version

    try:
        return _installed_version("headless-re-mcp")
    except PackageNotFoundError:  # pragma: no cover - source tree without an install
        return "0+unknown"


def __getattr__(name: str) -> str:
    if name == "__version__":
        return _resolve_version()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

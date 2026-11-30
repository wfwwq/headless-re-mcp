"""Artifact-root layout and the per-session work directories under it.

Everything the service writes lives under ``settings.artifact_root``. This
module owns the path conventions: which subtrees belong to a session for
ownership checks, which session-keyed work trees close may delete, and the raw
scanner dumps detection persists. Behaviour is unchanged by the move.

The declarations below name the members this mixin borrows from the rest of
``AnalysisService``; mypy checks them against the real definitions."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

if TYPE_CHECKING:
    from headless_re_mcp.config import Settings
    from headless_re_mcp.core.repository import AnalysisRepository
    from headless_re_mcp.core.retention import ArtifactRetention
    from headless_re_mcp.detection.die import DieScanResult
    from headless_re_mcp.detection.exeinfope import ExeinfopeScanResult

JsonObject = dict[str, Any]


class ArtifactsMixin:
    """Session work directories and artifact registration."""

    settings: Settings
    repository: AnalysisRepository
    _retention: ArtifactRetention

    def _session_work_dir(self, kind: str, session_id: str) -> Path | None:
        if not session_id or Path(session_id).name != session_id:
            return None
        root = self.settings.artifact_root.expanduser().resolve()
        path = (root / kind / session_id).resolve()
        try:
            path.relative_to(root / kind)
        except ValueError:
            return None
        return path

    def _forget_session_work_dirs(self, session_id: str) -> None:
        """Drop session-keyed work trees that are not registered artifacts.

        jadx / apktool write under ``<root>/<kind>/<session_id>``. Those dirs
        must not be evicted by pruning the shared parent -- that deletes a
        still-open sibling session's output. Close is the moment they become
        reclaimable. Ghidra export JSON *is* registered, so only the headless
        project remnants go away here.
        """
        for kind in ("jadx", "apktool"):
            path = self._session_work_dir(kind, session_id)
            if path is not None and path.is_dir():
                with suppress(OSError):
                    shutil.rmtree(path)
        ghidra = self._session_work_dir("ghidra", session_id)
        if ghidra is not None and ghidra.is_dir():
            for child in ghidra.iterdir():
                if child.name.startswith("export_") and child.suffix == ".json":
                    continue
                if child.is_dir():
                    with suppress(OSError):
                        shutil.rmtree(child)
                else:
                    with suppress(OSError):
                        child.unlink()

    def _forget_session_debug_events(self, session_id: str) -> None:
        """Remove the per-session debug-event sqlite after its connection is closed."""
        path = self._session_work_dir("debug-events", session_id)
        if path is not None and path.is_dir():
            with suppress(OSError):
                shutil.rmtree(path)

    def record_artifact(self, **fields: Any) -> JsonObject:
        """Register an artifact and take a retention checkpoint.

        Session close was the only checkpoint, so a session held open for days --
        the normal shape of an unattended run -- never enforced the byte budget
        while it was the very thing filling the disk. Registration is the other
        moment the tree grows; the collector's own throttle keeps a burst of
        dumps from walking the artifact table once per file.
        """
        artifact = self.repository.register_artifact(**fields)
        size = artifact.get("size")
        self._retention.maybe_collect(
            self.repository, added_bytes=int(size) if isinstance(size, int) else 0
        )
        return artifact


def _is_safe_session_segment(session_id: str) -> bool:
    """True only when ``session_id`` is one ordinary path component.

    ``Path(session_id).name != session_id`` alone is not enough: ``..`` passes
    it because ``Path("..").name == ".."``. Left unchecked in
    ``_session_artifact_roots`` that turned every owned root ``<cat>/<id>`` into
    ``<cat>/..`` -- i.e. the artifact root itself -- so a caller passing
    ``session_id=".."`` was judged to own every other session's artifacts.
    Reject the dot segments (and empties/separators) explicitly.
    """
    if not session_id or session_id in {".", ".."}:
        return False
    return Path(session_id).name == session_id


def _session_artifact_roots(artifact_root: Path, session_id: str) -> tuple[Path, ...]:
    """Return owned artifact subtrees for one session (fail-closed ownership)."""
    if not _is_safe_session_segment(session_id):
        return ()
    root = artifact_root.expanduser().resolve()
    return (
        root / "dotnet" / session_id,
        root / "unpack" / session_id,
        root / "dump" / session_id,
        root / "detection" / session_id,
        root / "web" / session_id,
        root / "proxy" / session_id,
        root / "apktool" / session_id,
        root / "jadx" / session_id,
        root / "ghidra" / session_id,
        root / "trace" / session_id,
        root / "ui" / session_id,
        root / "reports" / session_id,
        root / "static" / session_id,
    )


def _session_owns_artifact_path(
    artifact_root: Path,
    session_id: str,
    target: Path,
) -> bool:
    """True when ``target`` resolves under a session-owned artifact directory."""
    resolved = target.expanduser().resolve()
    for owned_root in _session_artifact_roots(artifact_root, session_id):
        try:
            owned = owned_root.resolve()
        except OSError:
            continue
        if resolved == owned or owned in resolved.parents:
            return True
    return False


def _write_die_artifact(
    artifact_root: Path,
    session_id: str,
    result: DieScanResult,
) -> str:
    """Persist bounded raw DIE JSON with an atomic rename under the artifact root."""
    if not _is_safe_session_segment(session_id):
        raise OSError("invalid session id for artifact path")
    directory = artifact_root.expanduser().resolve() / "detection" / session_id
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / f"die-{uuid4().hex}.json"
    payload = {
        "schema_version": 1,
        "tool": "diec",
        "path": str(result.path),
        "size": result.size,
        "mode": result.mode.value,
        "scanned_at": result.scanned_at.isoformat(),
        "returncode": result.returncode,
        "stderr": result.stderr,
        "raw_json": result.raw_json,
    }
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > 8 * 1024 * 1024:
        raise OSError("DIE artifact exceeds the 8 MiB persistence limit")
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            prefix=".die-",
            suffix=".tmp",
            dir=directory,
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    finally:
        if temporary is not None and temporary.exists():
            with suppress(OSError):
                temporary.unlink()
    return str(destination)


def _exeinfope_log_path(artifact_root: Path, session_id: str) -> Path:
    if not _is_safe_session_segment(session_id):
        raise OSError("invalid session id for artifact path")
    directory = artifact_root.expanduser().resolve() / "detection" / session_id
    directory.mkdir(parents=True, exist_ok=True)
    return directory / f"exeinfope-{uuid4().hex}.log"


def _write_exeinfope_artifact(
    artifact_root: Path,
    session_id: str,
    result: ExeinfopeScanResult,
) -> str:
    """Persist bounded raw Exeinfo PE log metadata under the artifact root."""
    if not _is_safe_session_segment(session_id):
        raise OSError("invalid session id for artifact path")
    directory = artifact_root.expanduser().resolve() / "detection" / session_id
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / f"exeinfope-{uuid4().hex}.json"
    payload = {
        "schema_version": 1,
        "tool": "exeinfope",
        "path": str(result.path),
        "size": result.size,
        "mode": result.mode.value,
        "scanned_at": result.scanned_at.isoformat(),
        "returncode": result.returncode,
        "stderr": result.stderr,
        "log_path": str(result.log_path),
        "raw_log": result.raw_log,
        "analyzer_windows": list(result.analyzer_windows),
        "claims_universal_unpack": False,
    }
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > 8 * 1024 * 1024:
        raise OSError("Exeinfo PE artifact exceeds the 8 MiB persistence limit")
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            prefix=".exeinfope-",
            suffix=".tmp",
            dir=directory,
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    finally:
        if temporary is not None and temporary.exists():
            with suppress(OSError):
                temporary.unlink()
    return str(destination)

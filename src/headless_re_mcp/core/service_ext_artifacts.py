"""Artifact, timeline and audit reads over the analysis store.

The store is not infallible, and these read paths used to assume it was: a
metadata database that has been corrupted, quarantined or unmounted made them
raise straight through the tool boundary, which is the one thing every tool is
supposed never to do -- and it happens exactly when a caller is trying to find
out what went wrong. Each method therefore answers a store failure as an
envelope.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from headless_re_mcp.config import Settings
from headless_re_mcp.core.application_services import ApplicationServices
from headless_re_mcp.core.models import Result, RpcError
from headless_re_mcp.core.results import _failure, _success
from headless_re_mcp.core.service_ext_support import _ensure_repository

JsonObject = dict[str, Any]


class ArtifactAnalysisMixin:
    """Bounded reads of registered artifacts, the timeline and the audit log."""

    services: ApplicationServices
    settings: Settings

    def artifacts_list(
        self, session_id: str | None = None, offset: int = 0, limit: int = 50
    ) -> Result[JsonObject]:
        try:
            return _success(
                self.services.artifacts.list_artifacts(
                    session_id,
                    offset=offset,
                    limit=limit,
                )
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def artifacts_describe(self, artifact_id: str) -> Result[JsonObject]:
        try:
            item = self.services.artifacts.describe_artifact(artifact_id)
        except BaseException as exc:
            return _failure(exc)
        if item is None:
            return Result(ok=False, error=RpcError(code="not_found", message="artifact not found"))
        return _success({"artifact": item})

    def artifacts_read(
        self, artifact_id: str, offset: int = 0, limit: int = 4096
    ) -> Result[JsonObject]:
        try:
            return self._artifacts_read(artifact_id, offset=offset, limit=limit)
        except BaseException as exc:
            return _failure(exc)

    def _artifacts_read(
        self, artifact_id: str, *, offset: int, limit: int
    ) -> Result[JsonObject]:
        item = _ensure_repository(self).describe_artifact(artifact_id)
        if item is None:
            return Result(ok=False, error=RpcError(code="not_found", message="artifact not found"))
        path = Path(str(item["path"])).resolve()
        root = self.settings.artifact_root.expanduser().resolve()
        if root not in path.parents and path.parent != root:
            return Result(
                ok=False,
                error=RpcError(
                    code="permission_denied",
                    message="artifact path escapes artifact_root",
                ),
            )
        if not path.is_file():
            return Result(
                ok=False,
                error=RpcError(code="not_found", message="artifact file missing"),
            )
        limit = max(1, min(int(limit), 256 * 1024))
        offset = max(0, int(offset))
        # Seek rather than read-then-slice. Artifacts here are process dumps and
        # traces: measured on a 200 MB one, twenty paginated 256 KiB reads spiked
        # to 243 MB of RSS against a 42 MB baseline and touched 4 GB to serve
        # 5 MB, because every page re-read the whole file. A 2 GB dump would
        # simply not fit.
        with path.open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            stream.seek(offset)
            data = stream.read(limit)
        return _success(
            {
                "artifact_id": artifact_id,
                "offset": offset,
                "limit": limit,
                "size": size,
                "encoding": "hex",
                "data": data.hex(),
            }
        )

    def artifacts_gc(self, max_total_bytes: int = 512 * 1024 * 1024) -> Result[JsonObject]:
        try:
            return _success(
                self.services.artifacts.gc_artifacts(max_total_bytes=max_total_bytes)
            )
        except BaseException as exc:
            return _failure(exc)

    def timeline_list(
        self, session_id: str, offset: int = 0, limit: int = 100
    ) -> Result[JsonObject]:
        try:
            return _success(
                self.services.artifacts.list_timeline(
                    session_id,
                    offset=offset,
                    limit=limit,
                )
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

    def audit_list(
        self, session_id: str | None = None, offset: int = 0, limit: int = 50
    ) -> Result[JsonObject]:
        try:
            return _success(
                self.services.artifacts.list_audit(
                    session_id,
                    offset=offset,
                    limit=limit,
                )
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id)

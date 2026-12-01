"""Artifact, audit, and capture-file routes."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from fastapi import FastAPI

from headless_re_mcp.config import Settings
from headless_re_mcp.core.service import AnalysisService
from headless_re_mcp.web.routes.guards import require_token, result_payload


def register_artifact_routes(
    app: FastAPI,
    service: AnalysisService,
    *,
    token: str,
) -> None:
    from fastapi import Header, HTTPException, Query
    from fastapi.responses import FileResponse, JSONResponse

    def _settings() -> Settings:
        return app.state.settings  # type: ignore[no-any-return]

    @app.get("/api/artifacts")
    def artifacts(
        session_id: str | None = None,
        offset: int = 0,
        limit: int = 50,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(
            result_payload(
                service.artifacts_list(session_id=session_id, offset=offset, limit=limit)
            )
        )

    @app.get("/api/artifacts/{artifact_id}/file")
    def artifact_file(
        artifact_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> FileResponse:
        require_token(app, token, authorization, token_q)
        described = service.artifacts_describe(artifact_id)
        if not described.ok or described.data is None:
            raise HTTPException(status_code=404, detail="artifact_not_found")
        artifact = described.data.get("artifact")
        path_value = artifact.get("path") if isinstance(artifact, dict) else None
        if not isinstance(path_value, str):
            raise HTTPException(status_code=404, detail="artifact_path_missing")
        path = Path(path_value)
        root = _settings().artifact_root.resolve()
        try:
            resolved = path.resolve()
            resolved.relative_to(root)
        except (OSError, ValueError) as exc:
            raise HTTPException(status_code=403, detail="artifact_outside_root") from exc
        if not resolved.is_file():
            raise HTTPException(status_code=404, detail="artifact_missing")
        # An artifact is whatever the target produced, so its extension is not
        # evidence of its type: serve every download as an opaque attachment and
        # forbid content sniffing, otherwise a crafted .html/.svg artifact runs
        # script on the console origin and reads window.__TOKEN__ with it.
        return FileResponse(
            resolved,
            media_type="application/octet-stream",
            filename=resolved.name,
            headers={"X-Content-Type-Options": "nosniff"},
        )

    @app.get("/api/audit")
    def audit(
        session_id: str | None = None,
        offset: int = 0,
        limit: int = 100,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(
            result_payload(
                service.audit_list(session_id=session_id, offset=offset, limit=limit)
            )
        )

"""Workflow monitor, timeline, knowledge, report, and unpack routes."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from fastapi import FastAPI

from headless_re_mcp.core.service import AnalysisService
from headless_re_mcp.web.monitor import build_monitor_snapshot
from headless_re_mcp.web.routes.guards import require_token, result_payload

try:
    from starlette.requests import Request
except ImportError:  # pragma: no cover - optional web extra
    Request = Any  # type: ignore[misc,assignment]

JsonObject = dict[str, Any]


def register_workflow_routes(
    app: FastAPI,
    service: AnalysisService,
    *,
    token: str,
) -> None:
    from fastapi import Header, HTTPException, Query
    from fastapi.responses import FileResponse, JSONResponse, StreamingResponse

    @app.get("/api/sessions/{session_id}/workflow")
    def workflow(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.workflow_status(session_id)))

    @app.get("/api/sessions/{session_id}/monitor")
    def monitor(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
        timeline_limit: int = Query(default=48, ge=1, le=200),
        events_limit: int = Query(default=24, ge=1, le=100),
    ) -> JSONResponse:
        """One-shot aggregated workflow monitor snapshot."""
        require_token(app, token, authorization, token_q)
        payload = build_monitor_snapshot(
            service,
            session_id,
            timeline_limit=timeline_limit,
            events_limit=events_limit,
        )
        return JSONResponse({"ok": bool(payload.get("ok")), "data": payload})

    @app.get("/api/sessions/{session_id}/monitor/stream")
    async def monitor_stream(
        request: Request,
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
        interval_ms: int = Query(default=750, ge=250, le=5000),
        timeline_limit: int = Query(default=48, ge=1, le=200),
        events_limit: int = Query(default=24, ge=1, le=100),
        max_frames: int = Query(default=800, ge=1, le=2000),
    ) -> StreamingResponse:
        """SSE live monitor feed (loopback + token)."""
        require_token(app, token, authorization, token_q)

        async def event_gen() -> AsyncIterator[bytes]:
            # Bound stream lifetime so clients reconnect cleanly.
            # Snapshot build is sync/blocking — run off the event loop.
            for index in range(max_frames):
                if await request.is_disconnected():
                    break
                payload = await asyncio.to_thread(
                    build_monitor_snapshot,
                    service,
                    session_id,
                    timeline_limit=timeline_limit,
                    events_limit=events_limit,
                )
                frame = json.dumps(
                    {"ok": bool(payload.get("ok")), "data": payload},
                    ensure_ascii=False,
                    default=str,
                )
                yield f"event: monitor\ndata: {frame}\n\n".encode()
                if index + 1 >= max_frames:
                    break
                await asyncio.sleep(float(interval_ms) / 1000.0)
            yield b"event: end\ndata: {\"ok\": true}\n\n"

        return StreamingResponse(
            event_gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/api/sessions/{session_id}/virtual-desktop")
    def virtual_desktop(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        """Passive hidden-desktop window inventory; never switches desktops."""
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.virtual_desktop_snapshot(session_id)))

    @app.get("/api/sessions/{session_id}/virtual-desktop/frame")
    def virtual_desktop_frame(
        session_id: str,
        hwnd: int | None = Query(default=None, gt=0),
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> Any:
        """Capture one target-owned window on demand without changing input desktop."""
        require_token(app, token, authorization, token_q)
        captured = service.virtual_desktop_capture(session_id, hwnd=hwnd)
        if not captured.ok or captured.data is None:
            error = captured.error.model_dump(mode="json") if captured.error else None
            return JSONResponse(
                {"ok": False, "error": error},
                status_code=409,
            )
        path_value = captured.data.get("path") or captured.data.get("artifact")
        if not isinstance(path_value, str):
            raise HTTPException(status_code=500, detail="capture_path_missing")
        path = Path(path_value).resolve()
        artifact_root = service.settings.artifact_root.expanduser().resolve()
        if not path.is_file() or not path.is_relative_to(artifact_root):
            raise HTTPException(status_code=404, detail="capture_not_found")
        degraded = bool(captured.data.get("degraded"))
        frame_headers = {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Capture-Degraded": "1" if degraded else "0",
            "X-Capture-Backend": str(captured.data.get("backend") or ""),
        }
        degraded_reason = captured.data.get("degraded_reason")
        if isinstance(degraded_reason, str) and degraded_reason:
            frame_headers["X-Capture-Degraded-Reason"] = degraded_reason
        return FileResponse(
            path,
            media_type="image/bmp",
            filename=f"desktop-{session_id}-{captured.data.get('hwnd')}.bmp",
            headers=frame_headers,
        )

    @app.get("/api/sessions/{session_id}/knowledge")
    def session_knowledge(
        session_id: str,
        kind: str | None = Query(default=None),
        limit: int = Query(default=200, ge=1, le=500),
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        """Accumulated analysis findings for one session, optionally one kind."""
        require_token(app, token, authorization, token_q)
        return JSONResponse(
            result_payload(
                service.knowledge_query(session_id, kind=kind, limit=limit)
            )
        )

    @app.post("/api/sessions/{session_id}/report")
    def session_report(
        session_id: str,
        body: JsonObject | None = None,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        """Render a Markdown analysis report and persist it as an artifact."""
        require_token(app, token, authorization, token_q)
        title = (body or {}).get("title")
        return JSONResponse(
            result_payload(
                service.report_generate(
                    session_id,
                    title=str(title) if isinstance(title, str) and title.strip() else None,
                )
            )
        )

    @app.get("/api/sessions/{session_id}/timeline")
    def timeline(
        session_id: str,
        offset: int = 0,
        limit: int = 100,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(
            result_payload(service.timeline_list(session_id, offset=offset, limit=limit))
        )

    @app.get("/api/sessions/{session_id}/unpack")
    def unpack_status(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.unpack_status(session_id)))

    @app.get("/api/sessions/{session_id}/unpack/artifacts")
    def unpack_artifacts(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.unpack_artifacts(session_id)))

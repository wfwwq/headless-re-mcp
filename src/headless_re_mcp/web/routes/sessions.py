"""Session lifecycle, inspection, and capture routes."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from fastapi import FastAPI

from headless_re_mcp.core.service import AnalysisService
from headless_re_mcp.platform_support import is_windows_host
from headless_re_mcp.web.routes.guards import require_token, result_payload

JsonObject = dict[str, Any]


def register_session_routes(
    app: FastAPI,
    service: AnalysisService,
    *,
    token: str,
) -> None:
    from fastapi import Header, HTTPException, Query
    from fastapi.responses import FileResponse, JSONResponse

    @app.get("/api/sessions")
    def sessions(
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.list_sessions()))

    @app.get("/api/sessions/unclean")
    def sessions_unclean(
        offset: int = 0,
        limit: int = 20,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        """Sample paths left behind when this process died, newest first."""
        require_token(app, token, authorization, token_q)
        cap = max(1, min(int(limit), 100))
        start = max(0, int(offset))
        return JSONResponse(result_payload(service.sessions_unclean(offset=start, limit=cap)))

    @app.post("/api/sessions")
    def sessions_create(
        body: JsonObject,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        binary = body.get("binary")
        if not isinstance(binary, str) or not binary.strip():
            raise HTTPException(status_code=400, detail="binary_required")
        target = body.get("target")
        kind = target.strip() if isinstance(target, str) and target.strip() else None
        result = service.create_session(binary.strip(), kind)
        return JSONResponse(result_payload(result))

    @app.post("/api/ui/pick-file")
    def pick_file(
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        """Native open-file dialog on this machine (loopback console only)."""
        require_token(app, token, authorization, token_q)
        from headless_re_mcp.core.windows import pick_open_file_status

        if not is_windows_host():
            return JSONResponse(
                {
                    "ok": True,
                    "data": {
                        "path": None,
                        "cancelled": False,
                        "available": False,
                        "busy": False,
                    },
                }
            )
        picked = pick_open_file_status()
        path = picked.get("path") if isinstance(picked, dict) else None
        return JSONResponse(
            {
                "ok": True,
                "data": {
                    "path": path if isinstance(path, str) and path.strip() else None,
                    "cancelled": bool(picked.get("cancelled")) if isinstance(picked, dict) else False,
                    "available": bool(picked.get("available", True)) if isinstance(picked, dict) else True,
                    "busy": bool(picked.get("busy")) if isinstance(picked, dict) else False,
                    "error": picked.get("error") if isinstance(picked, dict) else None,
                },
            }
        )

    @app.post("/api/sessions/{session_id}/static/open")
    def session_open_static(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.open_static(session_id)))

    @app.post("/api/sessions/{session_id}/dynamic/open")
    def session_open_dynamic(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.open_dynamic(session_id)))

    @app.post("/api/sessions/{session_id}/dynamic/resume")
    def session_dynamic_resume(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.dynamic_resume(session_id)))

    @app.post("/api/sessions/{session_id}/dynamic/pause")
    def session_dynamic_pause(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.dynamic_pause(session_id)))

    @app.post("/api/sessions/{session_id}/close")
    def session_close(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.close_session(session_id)))

    def _body_text(body: JsonObject | None, key: str) -> str:
        if not isinstance(body, dict):
            return ""
        value = body.get(key)
        return value.strip() if isinstance(value, str) else ""

    @app.post("/api/sessions/{session_id}/web/open")
    def session_web_open(
        session_id: str,
        body: JsonObject | None = None,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        headless = True if not isinstance(body, dict) or "headless" not in body else bool(body.get("headless"))
        return JSONResponse(
            result_payload(service.web_open(session_id, url=_body_text(body, "url"), headless=headless))
        )

    @app.post("/api/sessions/{session_id}/web/navigate")
    def session_web_navigate(
        session_id: str,
        body: JsonObject | None = None,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        url = _body_text(body, "url")
        if not url:
            raise HTTPException(status_code=400, detail="url_required")
        return JSONResponse(result_payload(service.web_navigate(session_id, url)))

    @app.post("/api/sessions/{session_id}/web/close")
    def session_web_close(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.web_close(session_id)))

    @app.get("/api/sessions/{session_id}/web/status")
    def session_web_status(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.web_status(session_id)))

    @app.get("/api/sessions/{session_id}/web/network")
    def session_web_network(
        session_id: str,
        offset: int = 0,
        limit: int = 40,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(
            result_payload(service.web_network_list(session_id, offset=offset, limit=limit))
        )

    @app.get("/api/sessions/{session_id}/web/console")
    def session_web_console(
        session_id: str,
        limit: int = 40,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.web_console(session_id, limit=limit)))

    @app.get("/api/sessions/{session_id}/web/scripts")
    def session_web_scripts(
        session_id: str,
        offset: int = 0,
        limit: int = 40,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(
            result_payload(service.web_scripts(session_id, offset=offset, limit=limit))
        )

    @app.get("/api/sessions/{session_id}/web/preview")
    def session_web_preview(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> Any:
        """Capture the current page to a stable PNG for the inspector."""
        require_token(app, token, authorization, token_q)
        captured = service.web_preview(session_id)
        if not captured.ok or captured.data is None:
            error = captured.error.model_dump(mode="json") if captured.error else None
            return JSONResponse({"ok": False, "error": error}, status_code=409)
        path_value = captured.data.get("path")
        if not isinstance(path_value, str):
            raise HTTPException(status_code=500, detail="preview_path_missing")
        path = Path(path_value).resolve()
        artifact_root = service.settings.artifact_root.expanduser().resolve()
        if not path.is_file() or not path.is_relative_to(artifact_root):
            raise HTTPException(status_code=404, detail="preview_not_found")
        return FileResponse(
            path,
            media_type="image/png",
            filename=f"web-{session_id}.png",
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    @app.post("/api/sessions/{session_id}/apk/open")
    def session_apk_open(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.apk_open(session_id)))

    @app.get("/api/sessions/{session_id}")
    def session_get(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.get_session(session_id)))

    @app.get("/api/sessions/{session_id}/last-known")
    def session_last_known(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        """Live session, or the stored binary path after a console restart."""
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.peek_session_record(session_id)))

    @app.get("/api/sessions/{session_id}/static/functions")
    def static_functions(
        session_id: str,
        offset: int = 0,
        limit: int = 50,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(
            result_payload(service.static_functions(session_id, offset=offset, limit=limit))
        )

    @app.get("/api/sessions/{session_id}/static/strings")
    def static_strings(
        session_id: str,
        offset: int = 0,
        limit: int = 50,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(
            result_payload(service.static_strings(session_id, offset=offset, limit=limit))
        )

    @app.get("/api/sessions/{session_id}/static/decompile")
    def static_decompile(
        session_id: str,
        address: int,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(
            result_payload(service.static_decompile(session_id, address=address))
        )

    @app.get("/api/sessions/{session_id}/dynamic/state")
    def dynamic_state(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.dynamic_state(session_id)))

    @app.get("/api/sessions/{session_id}/dynamic/registers")
    def dynamic_registers(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.dynamic_registers_read(session_id)))

    @app.get("/api/sessions/{session_id}/modules")
    def modules(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.dynamic_modules(session_id)))

    @app.get("/api/sessions/{session_id}/breakpoints")
    def breakpoints(
        session_id: str,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.dynamic_breakpoints(session_id)))

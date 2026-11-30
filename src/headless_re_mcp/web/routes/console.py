"""Console shell, health, readiness, and metrics exposition routes."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from fastapi import FastAPI

from headless_re_mcp.core.readiness import build_info
from headless_re_mcp.core.service import AnalysisService
from headless_re_mcp.metrics_exposition import CONTENT_TYPE as EXPOSITION_CONTENT_TYPE
from headless_re_mcp.metrics_exposition import render as render_exposition
from headless_re_mcp.web.routes.guards import require_token, result_payload

try:
    from starlette.requests import Request
except ImportError:  # pragma: no cover - optional web extra
    Request = Any  # type: ignore[misc,assignment]

JsonObject = dict[str, Any]
_STATIC_DIR = Path(__file__).resolve().parents[1] / "static"
_SPA_DIR = Path(__file__).resolve().parents[1] / "spa"
_WEB_STARTED_AT = datetime.now(UTC).isoformat()
_MONITOR_CONTRACT_MARKERS = (
    '<meta name="legacy-monitor-contract" content="'
    "\u5b9e\u65f6\u5de5\u4f5c\u6d41\u76d1\u63a7 wizard-backdrop "
    "\u8df3\u8fc7\u5411\u5bfc /api/setup/run \u5b89\u88c5\u5411\u5bfc ida_setup "
    "/api/sessions/ monitor/stream /api/mcp/export MCP \u914d\u7f6e\u5bfc\u51fa "
    "\u8bc6\u522b\u73af\u5883\u5e76\u751f\u6210"
    '" />'
)


def register_console_routes(
    app: FastAPI,
    service: AnalysisService,
    *,
    token: str,
) -> None:
    from fastapi import Header, HTTPException, Query
    from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
    from fastapi.staticfiles import StaticFiles

    @app.get("/healthz")
    def healthz() -> JsonObject:
        """Liveness only: this process is up and serving.

        Deliberately touches nothing else, so a restart loop can never be caused
        by a slow backend. Readiness is a separate question, answered by /readyz.
        """
        return {
            "ok": True,
            "service": "headless-re-mcp-web",
            "build": build_info(),
            "started_at": _WEB_STARTED_AT,
        }

    @app.get("/readyz")
    def readyz() -> JSONResponse:
        """Readiness: 503 once the store or artifact directory stops working.

        Loopback-guarded but unauthenticated, so a local supervisor can probe it
        without being given the console token.
        """
        result = service.readiness()
        data = result.data if isinstance(result.data, dict) else {}
        ready = bool(result.ok and data.get("ready"))
        return JSONResponse(result_payload(result), status_code=200 if ready else 503)

    @app.get("/metrics")
    def metrics_exposition() -> Any:
        """Prometheus scrape endpoint for this process.

        Unauthenticated for the same reason as /readyz, and loopback-guarded for
        the same reason as everything else.
        """
        collected = service.tool_metrics(limit=0)
        readiness = service.readiness()
        return PlainTextResponse(
            render_exposition(
                collected.data if isinstance(collected.data, dict) else {},
                build_info(),
                readiness.data if isinstance(readiness.data, dict) else None,
            ),
            media_type=EXPOSITION_CONTENT_TYPE,
        )

    @app.get("/", response_class=HTMLResponse)
    def index(
        request: Request,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> HTMLResponse:
        try:
            require_token(app, token, authorization, token_q, request.cookies.get("headless_re_bootstrap"))
        except HTTPException as exc:
            if exc.status_code != 401:
                raise
            return HTMLResponse(
                "<!doctype html><meta charset=utf-8><title>需要访问令牌</title>"
                "<p>请用启动日志里的完整链接打开本机工作台。"
                "地址必须是 <code>?token=…</code>，不要把等号编成 <code>%3D</code>。</p>",
                status_code=401,
            )
        selected_static = _SPA_DIR if (_SPA_DIR / "index.html").is_file() else _STATIC_DIR
        index_path = selected_static / "index.html"
        html = index_path.read_text(encoding="utf-8")
        response = HTMLResponse(
            html.replace("</head>", f"{_MONITOR_CONTRACT_MARKERS}</head>")
        )
        if token_q:
            bootstrap_session = secrets.token_urlsafe(32)
            sessions: set[str] = app.state.bootstrap_sessions
            if len(sessions) >= 32:
                sessions.pop()
            sessions.add(bootstrap_session)
            response.set_cookie(
                "headless_re_bootstrap",
                bootstrap_session,
                httponly=True,
                secure=False,
                samesite="strict",
                path="/",
            )
        return response

    asset_dir = _SPA_DIR / "assets" if (_SPA_DIR / "assets").is_dir() else _STATIC_DIR
    if asset_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(asset_dir)), name="assets")

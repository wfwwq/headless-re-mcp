"""Per-tool metrics and the generic write dispatch route."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from fastapi import FastAPI

from headless_re_mcp.core.service import AnalysisService
from headless_re_mcp.web.commands import WebCommandAdapter
from headless_re_mcp.web.routes.guards import require_token, result_payload

JsonObject = dict[str, Any]


def register_tool_routes(
    app: FastAPI,
    service: AnalysisService,
    *,
    token: str,
) -> None:
    from fastapi import Header, HTTPException, Query
    from fastapi.responses import JSONResponse

    commands = WebCommandAdapter(service)

    @app.get("/api/metrics")
    def tool_metrics(
        limit: int = Query(default=20, ge=0, le=200),
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        """Per-tool call counts, failures and latency percentiles for this process."""
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.tool_metrics(limit=limit)))

    @app.post("/api/write/{action}")
    def write_action(
        action: str,
        body: JsonObject,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        if action not in commands.write_methods:
            raise HTTPException(status_code=400, detail="unknown_or_disallowed_write")
        if body.get("confirm") is not True:
            raise HTTPException(status_code=400, detail="confirm_required")
        try:
            result = commands.invoke_write(action, body)
        except KeyError as exc:
            raise HTTPException(
                status_code=400,
                detail="unknown_or_disallowed_write",
            ) from exc
        except PermissionError:
            # A read-only deployment refusing a write is policy, not a defect.
            # Uncaught, this fell through to the generic exception boundary and
            # came back as a 500 internal_error with a logged incident; return
            # the same write_disabled envelope the MCP transport uses instead.
            return JSONResponse(commands.write_refusal(action), status_code=403)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return JSONResponse(result_payload(result))

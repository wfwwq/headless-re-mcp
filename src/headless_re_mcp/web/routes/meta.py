"""Console metadata, workspace direction, MCP export, and setup wizard routes."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from fastapi import FastAPI

from headless_re_mcp.config import Settings
from headless_re_mcp.core.service import AnalysisService
from headless_re_mcp.web.deps import build_deps_snapshot
from headless_re_mcp.web.routes.guards import require_token, result_payload
from headless_re_mcp.web.setup import configure_ida, run_setup_step, setup_status

JsonObject = dict[str, Any]


def register_meta_routes(
    app: FastAPI,
    service: AnalysisService,
    *,
    token: str,
) -> None:
    from fastapi import Header, HTTPException, Query
    from fastapi.responses import JSONResponse

    def _settings() -> Settings:
        return app.state.settings  # type: ignore[no-any-return]

    @app.get("/api/meta")
    def meta(
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JsonObject:
        require_token(app, token, authorization, token_q)
        current = _settings()
        return {
            "ok": True,
            "host": current.http_host,
            "port": current.http_port,
            "artifact_root": str(current.artifact_root),
            "loopback_only": True,
            "write_confirm_required": True,
            "external_root": str(build_deps_snapshot(current).get("external_root")),
            "ida_home": str(current.ida_home) if current.ida_home else None,
            "claims_universal_unpack": False,
        }

    @app.get("/api/deps")
    def deps(
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        """External dependency inventory (packable dbg vs never-bundle IDA)."""
        require_token(app, token, authorization, token_q)
        return JSONResponse(build_deps_snapshot(_settings()))

    @app.get("/api/workspace/mode")
    def workspace_mode_get(
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        """Return the active startup work direction (full/pe/android/web)."""
        require_token(app, token, authorization, token_q)
        return JSONResponse(result_payload(service.workspace_mode_get()))

    @app.post("/api/workspace/mode")
    def workspace_mode_set(
        body: JsonObject,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        """Set the startup work direction; persists and mutates the live settings."""
        require_token(app, token, authorization, token_q)
        profile = body.get("profile")
        if not isinstance(profile, str) or not profile.strip():
            raise HTTPException(status_code=400, detail="profile_required")
        result = service.workspace_mode_set(profile.strip())
        # workspace_mode_set mutates the shared Settings in place; keep the web
        # app's view pointed at the same object so /api/meta reflects it too.
        app.state.settings = service.settings
        return JSONResponse(result_payload(result))

    @app.get("/api/mcp/export")
    def mcp_export_get(
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
        client: str = Query(default="all"),
    ) -> JSONResponse:
        """Discover local backends and return MCP JSON matching this machine."""
        require_token(app, token, authorization, token_q)
        from headless_re_mcp.config_generate import (
            export_mcp_environment,
            merge_live_settings,
        )

        merged = merge_live_settings(_settings())
        export = export_mcp_environment(merged, persist=False, refresh_discovery=False)
        app.state.settings = merged
        service.settings = merged
        allowed = {"all", "cursor", "vscode", "claude", "claude_desktop", "stdio"}
        kind = (client or "all").strip().lower()
        if kind not in allowed:
            raise HTTPException(status_code=400, detail="unknown_client")
        if kind == "claude":
            kind = "claude_desktop"
        payload: JsonObject = {
            "ok": export.get("ok"),
            "python": export.get("python"),
            "config_path": export.get("config_path"),
            "repo_root": export.get("repo_root"),
            "package_importable": export.get("package_importable"),
            "env_inventory": export.get("env_inventory"),
            "embedded_env_keys": export.get("embedded_env_keys"),
            "doctor": export.get("doctor"),
            "doctor_ready": export.get("doctor_ready"),
            "notes": export.get("notes"),
            "never_bundle_ida": True,
            "claims_universal_unpack": False,
        }
        if kind == "all":
            payload["stdio"] = export.get("stdio")
            payload["examples"] = export.get("examples")
        elif kind == "stdio":
            payload["stdio"] = export.get("stdio")
            payload["config"] = export.get("stdio")
        else:
            examples = export.get("examples") or {}
            snippet = examples.get(kind) if isinstance(examples, dict) else None
            payload["client"] = kind
            payload["config"] = snippet
            payload["examples"] = {kind: snippet} if snippet is not None else {}
        return JSONResponse(payload)

    @app.post("/api/mcp/export")
    def mcp_export_post(
        body: JsonObject,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        """Re-discover environment and optionally persist MCP JSON under config dir."""
        require_token(app, token, authorization, token_q)
        if body.get("confirm") is not True:
            raise HTTPException(status_code=400, detail="confirm_required")
        from headless_re_mcp.config_generate import (
            export_mcp_environment,
            merge_live_settings,
        )

        persist = body.get("persist", True) is not False
        merged = merge_live_settings(_settings())
        export = export_mcp_environment(merged, persist=persist, refresh_discovery=False)
        app.state.settings = merged
        service.settings = merged
        return JSONResponse({**export, "persisted": persist})

    @app.get("/api/setup/status")
    def setup_status_api(
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        require_token(app, token, authorization, token_q)
        return JSONResponse(setup_status(_settings()))

    @app.post("/api/setup/ida")
    def setup_ida_api(
        body: JsonObject,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        """Wizard: save IDA path to config.json and optionally activate idalib."""
        require_token(app, token, authorization, token_q)
        if body.get("confirm") is not True:
            raise HTTPException(status_code=400, detail="confirm_required")
        ida_home = body.get("ida_home")
        if not isinstance(ida_home, str) or not ida_home.strip():
            raise HTTPException(status_code=400, detail="ida_home_required")
        activate = body.get("activate", True) is not False
        result = configure_ida(ida_home=ida_home.strip(), activate=activate)
        if result.get("ok") and result.get("saved"):
            from dataclasses import replace

            new_settings = replace(_settings(), ida_home=Path(str(result["ida_home"])))
            app.state.settings = new_settings
            service.settings = new_settings
        return JSONResponse(result)

    @app.post("/api/setup/run")
    def setup_run_api(
        body: JsonObject,
        authorization: str | None = Header(default=None),
        token_q: str | None = Query(default=None, alias="token"),
    ) -> JSONResponse:
        """Run one install-wizard step (environment / sync / doctor / mcp / …)."""
        require_token(app, token, authorization, token_q)
        if body.get("confirm") is not True:
            raise HTTPException(status_code=400, detail="confirm_required")
        step = body.get("step")
        if not isinstance(step, str) or not step.strip():
            raise HTTPException(status_code=400, detail="step_required")
        ida_home = body.get("ida_home")
        ida_arg = ida_home.strip() if isinstance(ida_home, str) and ida_home.strip() else None
        activate = body.get("activate", True) is not False
        result = run_setup_step(
            _settings(),
            step.strip(),
            ida_home=ida_arg,
            activate=activate,
        )
        # Hot-reload settings after steps that rewrite config.json.
        if (
            step.strip() in {"configure_ida", "persist_defaults", "sync_x64dbg"}
            and result.get("ok")
        ):
            reloaded = Settings.load()
            if result.get("ida_home"):
                from dataclasses import replace

                reloaded = replace(reloaded, ida_home=Path(str(result["ida_home"])))
            app.state.settings = reloaded
            service.settings = reloaded
            result = {**result, "settings_reloaded": True}
        return JSONResponse(result)

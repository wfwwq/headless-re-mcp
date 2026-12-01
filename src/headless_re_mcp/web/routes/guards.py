"""Loopback, token, and query-repair guards shared by every web route module."""

from __future__ import annotations

import ipaddress
import secrets
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from fastapi import HTTPException

if TYPE_CHECKING:
    from fastapi import FastAPI

from headless_re_mcp.core.models import Result

try:
    from starlette.requests import Request
except ImportError:  # pragma: no cover - optional web extra
    Request = Any  # type: ignore[misc,assignment]

JsonObject = dict[str, Any]


def result_payload(result: Result[Any]) -> JsonObject:
    return result.model_dump(mode="json")


def repair_encoded_token_query(query_string: bytes) -> bytes:
    """Turn ``token%3DSECRET`` back into ``token=SECRET``.

    Chat and some JSON viewers encode the ``=`` so the address bar shows
    ``?token%3D…``. Starlette then treats the whole ``token=SECRET`` as the
    parameter *name*, ``Query(alias='token')`` is empty, and ``/`` answers
    ``{"detail":"unauthorized"}``.
    """
    if not query_string or b"token%3d" not in query_string.lower():
        return query_string
    raw = query_string.decode("ascii", errors="replace")
    lower = raw.lower()
    marker = "token%3d"
    idx = lower.find(marker)
    if idx < 0:
        return query_string
    prefix = raw[:idx]
    rest = raw[idx + len(marker) :]
    amp = rest.find("&")
    secret, tail = (rest[:amp], rest[amp:]) if amp >= 0 else (rest, "")
    return f"{prefix}token={secret}{tail}".encode("ascii", errors="replace")


def token_matches(provided: str | None, token: str) -> bool:
    """Constant-time token compare that survives hostile encodings.

    ``secrets.compare_digest`` raises TypeError on non-ASCII ``str``, so a
    Latin-1 Authorization header turned a 401 into a 500 (and an incident log
    line) before reaching any auth decision. Comparing UTF-8 bytes keeps the
    timing property and makes every malformed token a plain rejection.
    """
    if not provided:
        return False
    try:
        return secrets.compare_digest(provided.encode("utf-8"), token.encode("utf-8"))
    except (UnicodeError, TypeError):
        return False


def require_loopback(request: Request) -> None:
    host = request.client.host if request.client else ""
    # Starlette TestClient reports host "testclient"; a real socket always
    # reports an IP literal, so "localhost" has no legitimate producer and must
    # not widen loopback to "anything claiming that name".
    if host == "testclient":
        return
    try:
        addr = ipaddress.ip_address(host)
    except ValueError as exc:
        raise HTTPException(status_code=403, detail="loopback_only") from exc
    if not addr.is_loopback:
        raise HTTPException(status_code=403, detail="loopback_only")


def bootstrap_cookie_ok(app: FastAPI, token_cookie: str | None) -> bool:
    if not token_cookie:
        return False
    sessions = app.state.bootstrap_sessions
    return any(token_matches(token_cookie, session_token) for session_token in tuple(sessions))


def require_token(
    app: FastAPI,
    token: str,
    authorization: str | None,
    token_query: str | None,
    token_cookie: str | None = None,
) -> None:
    provided: str | None = None
    if authorization and authorization.lower().startswith("bearer "):
        provided = authorization[7:].strip()
    elif token_query:
        provided = token_query.strip()
    elif bootstrap_cookie_ok(app, token_cookie):
        return
    if not token_matches(provided, token):
        raise HTTPException(status_code=401, detail="unauthorized")


def register_guard_middleware(app: FastAPI, *, token: str) -> None:
    from fastapi.responses import JSONResponse
    from starlette.datastructures import MutableHeaders

    @app.middleware("http")
    async def repair_token_query(request: Request, call_next: Callable[..., Any]) -> Any:
        repaired = repair_encoded_token_query(request.scope.get("query_string", b""))
        if repaired != request.scope.get("query_string", b""):
            request.scope["query_string"] = repaired
        return await call_next(request)

    @app.middleware("http")
    async def loopback_guard(request: Request, call_next: Callable[..., Any]) -> Any:
        if request.url.path == "/healthz":
            return await call_next(request)
        try:
            require_loopback(request)
        except HTTPException as exc:
            # An HTTPException raised in middleware never reaches FastAPI's
            # handler (that wraps only the router), so without this conversion
            # an off-loopback client got a 500 internal_error and every probe
            # wrote an incident to the log, instead of the promised plain 403.
            return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
        return await call_next(request)

    @app.middleware("http")
    async def promote_bootstrap_cookie(request: Request, call_next: Callable[..., Any]) -> Any:
        """Let the HttpOnly session cookie authenticate APIs after /?token= is stripped.

        The SPA removes the token from the visible URL so it is not copied or
        logged. Refresh then loads HTML via this cookie but used to 401 every
        /api call because those routes only accepted Bearer. Promote a valid
        bootstrap cookie to an internal Authorization header so the existing
        per-route checks keep working without sending the master token back to JS.
        """
        if request.url.path in {"/healthz", "/readyz", "/metrics"}:
            return await call_next(request)
        if bootstrap_cookie_ok(app, request.cookies.get("headless_re_bootstrap")) and not request.headers.get(
            "authorization"
        ):
            headers = MutableHeaders(scope=request.scope)
            headers["authorization"] = f"Bearer {token}"
        return await call_next(request)

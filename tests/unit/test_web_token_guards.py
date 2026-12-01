"""Auth helpers must reject hostile input instead of raising on it.

Both cases here were live 500s: ``secrets.compare_digest`` raises TypeError on a
non-ASCII ``str``, so a Latin-1 ``Authorization`` header or a percent-decoded
``?token=`` turned every 401 into an incident-logged 500 -- and the only way to
produce them was to send a token you do not own. The loopback guard had the
mirror problem: it accepted the *string* ``localhost`` as loopback, which no
real socket reports but a crafted ``request.client`` (a proxy shim, middleware,
or a future server backend) can.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi import HTTPException

from headless_re_mcp.web.routes.guards import (
    require_loopback,
    require_token,
    token_matches,
)

TOKEN = "test-token-value-0123456789abcdef"


def _request(host: str | None) -> Any:
    class _Client:
        pass

    request = type("_Request", (), {})()
    if host is None:
        request.client = None
    else:
        client = _Client()
        client.host = host
        request.client = client
    return request


class _App:
    """Only ``state.bootstrap_sessions`` is read on the cookie path."""

    def __init__(self, sessions: tuple[str, ...] = ()) -> None:
        class _State:
            pass

        self.state = _State()
        self.state.bootstrap_sessions = sessions


def test_token_matches_accepts_the_configured_token() -> None:
    assert token_matches(TOKEN, TOKEN) is True


@pytest.mark.parametrize("provided", [None, "", "caf\u00e9", TOKEN + "\u00e9", "\u0130"])
def test_token_matches_rejects_without_raising(provided: str | None) -> None:
    assert token_matches(provided, TOKEN) is False


def test_token_matches_handles_a_non_ascii_configured_token() -> None:
    """Round-tripping the configured token must still match, non-ASCII or not."""
    assert token_matches("t\u00f8ken-\u4e2d\u6587", "t\u00f8ken-\u4e2d\u6587") is True


def test_require_token_refuses_a_non_ascii_bearer_with_401() -> None:
    with pytest.raises(HTTPException) as raised:
        require_token(_App(), TOKEN, "Bearer caf\u00e9", None)
    assert raised.value.status_code == 401


def test_require_token_refuses_a_non_ascii_query_token_with_401() -> None:
    with pytest.raises(HTTPException) as raised:
        require_token(_App(), TOKEN, None, "caf\u00e9")
    assert raised.value.status_code == 401


def test_require_token_accepts_a_live_bootstrap_session() -> None:
    require_token(_App(sessions=("session-token",)), TOKEN, None, None, "session-token")


def test_require_token_ignores_a_non_ascii_cookie() -> None:
    with pytest.raises(HTTPException) as raised:
        require_token(_App(sessions=("session-token",)), TOKEN, None, None, "s\u00e9ssion")
    assert raised.value.status_code == 401


@pytest.mark.parametrize("host", ["127.0.0.1", "127.1.2.3", "::1", "testclient"])
def test_require_loopback_accepts_loopback_literals(host: str) -> None:
    require_loopback(_request(host))


@pytest.mark.parametrize("host", ["localhost", "LOCALHOST", "10.0.0.5", "::ffff:10.0.0.5", ""])
def test_require_loopback_refuses_anything_but_a_loopback_literal(host: str) -> None:
    with pytest.raises(HTTPException) as raised:
        require_loopback(_request(host))
    assert raised.value.status_code == 403


def test_require_loopback_refuses_a_missing_client() -> None:
    with pytest.raises(HTTPException) as raised:
        require_loopback(_request(None))
    assert raised.value.status_code == 403

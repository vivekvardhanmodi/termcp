"""Tests for Google OAuth 2.1 authentication and allowlisted email verification."""

import logging
from pathlib import Path
import time
from unittest.mock import AsyncMock, patch

from cryptography.fernet import Fernet
from fastmcp.server.auth.oauth_proxy.models import ClientCode, JTIMapping, UpstreamTokenSet
import httpx2
import pytest

from mcp_term.auth import (
    DEFAULT_CACHE_TTL_SECONDS,
    DEFAULT_FASTMCP_ACCESS_TOKEN_EXPIRY_SECONDS,
    DEFAULT_TOKEN_EXPIRY_THRESHOLD_SECONDS,
    AllowlistedGoogleProvider,
    AllowlistedGoogleTokenVerifier,
    RedactingLoggingFilter,
    setup_log_hygiene,
)


def create_mock_google_client(email: str, verified: bool | str, aud: str = "test-aud"):
    def handler(request: httpx2.Request) -> httpx2.Response:
        url = str(request.url)
        if "tokeninfo" in url:
            return httpx2.Response(
                200,
                json={
                    "aud": aud,
                    "sub": "user-google-id-123",
                    "scope": "openid https://www.googleapis.com/auth/userinfo.email",
                    "email": email,
                    "email_verified": verified,
                    "expires_in": "3600",
                },
            )
        elif "userinfo" in url:
            return httpx2.Response(
                200,
                json={
                    "id": "user-google-id-123",
                    "email": email,
                    "verified_email": verified in (True, "true"),
                },
            )
        return httpx2.Response(404)

    return httpx2.AsyncClient(transport=httpx2.MockTransport(handler))


@pytest.mark.asyncio
async def test_allowed_verified_email_passes():
    client = create_mock_google_client(email="alice@example.com", verified=True)
    verifier = AllowlistedGoogleTokenVerifier(
        allowed_email="alice@example.com",
        audience="test-aud",
        http_client=client,
    )
    token = await verifier.verify_token("valid_token_123")
    assert token is not None
    assert token.claims.get("email") == "alice@example.com"
    assert token.claims.get("email_verified") in (True, "true")


@pytest.mark.asyncio
async def test_unverified_email_fails():
    client = create_mock_google_client(email="alice@example.com", verified=False)
    verifier = AllowlistedGoogleTokenVerifier(
        allowed_email="alice@example.com",
        audience="test-aud",
        http_client=client,
    )
    token = await verifier.verify_token("unverified_token")
    assert token is None


@pytest.mark.asyncio
async def test_unauthorized_email_fails():
    client = create_mock_google_client(email="attacker@gmail.com", verified=True)
    verifier = AllowlistedGoogleTokenVerifier(
        allowed_email="alice@example.com",
        audience="test-aud",
        http_client=client,
    )
    token = await verifier.verify_token("attacker_token")
    assert token is None


def test_log_redacting_filter():
    f = RedactingLoggingFilter()
    import logging

    rec = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname="",
        lineno=0,
        msg="Calling API with Bearer ya29.a0AfH6SMB... and access_token=secret_12345",
        args=(),
        exc_info=None,
    )
    f.filter(rec)
    assert "ya29.a0AfH6SMB" not in rec.msg
    assert "secret_12345" not in rec.msg
    assert "Bearer [REDACTED]" in rec.msg
    assert "access_token=[REDACTED]" in rec.msg


@pytest.mark.asyncio
async def test_multiple_allowed_emails_comma_and_sequence():
    verifier = AllowlistedGoogleTokenVerifier(
        allowed_email="alice@example.com, Bob@Example.com",
        audience="test-aud",
        http_client=create_mock_google_client(email="bob@example.com", verified=True),
    )
    token = await verifier.verify_token("valid_bob")
    assert token is not None
    assert token.claims.get("email") == "bob@example.com"

    verifier_seq = AllowlistedGoogleTokenVerifier(
        allowed_email=["alice@example.com", "daisysmallg@gmail.com"],
        audience="test-aud",
        http_client=create_mock_google_client(
            email="daisysmallg@gmail.com", verified=True
        ),
    )
    token2 = await verifier_seq.verify_token("valid_daisy")
    assert token2 is not None
    assert token2.claims.get("email") == "daisysmallg@gmail.com"

    verifier_reject = AllowlistedGoogleTokenVerifier(
        allowed_email=["alice@example.com", "daisysmallg@gmail.com"],
        audience="test-aud",
        http_client=create_mock_google_client(email="other@gmail.com", verified=True),
    )
    assert await verifier_reject.verify_token("invalid_other") is None


def _make_provider(tmp_path: Path, **overrides) -> AllowlistedGoogleProvider:
    kwargs = {
        "client_id": "test-client-id",
        "client_secret": "test-secret",
        "allowed_email": "alice@example.com",
        "base_url": "https://example.com",
        "jwt_signing_key": "12345678901234567890123456789012",
        "storage_encryption_key": Fernet.generate_key(),
        "storage_path": tmp_path / "oauth",
    }
    kwargs.update(overrides)
    return AllowlistedGoogleProvider(**kwargs)


@pytest.mark.asyncio
async def test_provider_defaults_and_shared_http_client_lifecycle(tmp_path: Path):
    provider = _make_provider(tmp_path)
    try:
        assert provider._token_expiry_threshold_seconds == DEFAULT_TOKEN_EXPIRY_THRESHOLD_SECONDS == 300
        assert (
            provider._fastmcp_access_token_expiry_seconds
            == DEFAULT_FASTMCP_ACCESS_TOKEN_EXPIRY_SECONDS
            == 86400
        )
        assert isinstance(provider.http_client, httpx2.AsyncClient)
        assert provider._token_validator._http_client is provider.http_client
        assert provider._token_validator._cache._ttl == DEFAULT_CACHE_TTL_SECONDS == 300
        assert not provider.http_client.is_closed
    finally:
        await provider.aclose()

    assert provider.http_client.is_closed


@pytest.mark.asyncio
async def test_caller_http_client_not_closed_and_reused_across_calls(tmp_path: Path):
    calls = 0

    def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        url = str(request.url)
        if "tokeninfo" in url:
            return httpx2.Response(
                200,
                json={
                    "aud": "test-client-id",
                    "sub": "user-123",
                    "scope": "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile",
                    "email": "alice@example.com",
                    "email_verified": True,
                    "expires_in": "3600",
                },
            )
        return httpx2.Response(
            200,
            json={"id": "user-123", "email": "alice@example.com", "verified_email": True},
        )

    shared_client = httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
    provider = _make_provider(tmp_path, http_client=shared_client)
    try:
        verifier = provider._token_validator
        assert verifier.http_client is shared_client

        # First call hits tokeninfo + userinfo (2 calls), second hits cache (0 new calls)
        tok1 = await verifier.verify_token("shared_tok_1")
        tok2 = await verifier.verify_token("shared_tok_1")
        assert tok1 is not None and tok2 is not None
        assert calls == 2

        # Different token reuses the same client without constructing a new AsyncClient
        tok3 = await verifier.verify_token("shared_tok_2")
        assert tok3 is not None
        assert calls == 4
    finally:
        await provider.aclose()

    # Caller-provided client must remain open after provider.aclose()
    assert not shared_client.is_closed
    await shared_client.aclose()


@pytest.mark.asyncio
async def test_verifier_default_pooled_client_reused_and_closed():
    verifier = AllowlistedGoogleTokenVerifier(
        allowed_email="alice@example.com",
        audience="test-aud",
    )
    assert isinstance(verifier.http_client, httpx2.AsyncClient)
    assert verifier._cache._ttl == 300
    assert not verifier.http_client.is_closed
    await verifier.aclose()
    assert verifier.http_client.is_closed


@pytest.mark.asyncio
async def test_proactive_refresh_within_threshold(tmp_path: Path):
    def handler(request: httpx2.Request) -> httpx2.Response:
        url = str(request.url)
        auth = request.headers.get("authorization", "")
        if "tokeninfo" in url:
            sub = "user-123"
            return httpx2.Response(
                200,
                json={
                    "aud": "test-client-id",
                    "sub": sub,
                    "scope": "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile",
                    "email": "alice@example.com",
                    "email_verified": True,
                    "expires_in": "3600",
                },
            )
        if "userinfo" in url:
            return httpx2.Response(
                200,
                json={
                    "id": "user-123",
                    "email": "alice@example.com",
                    "verified_email": True,
                    "name": f"Alice ({auth[-6:]})",
                },
            )
        return httpx2.Response(404)

    shared_client = httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
    provider = _make_provider(
        tmp_path,
        http_client=shared_client,
        token_expiry_threshold_seconds=300,
    )
    provider.set_mcp_path("/mcp")
    try:
        upstream_id = "up-1"
        jti = "jti-proactive-1"
        # Upstream token is NOT expired yet (120s left), but IS within 300s threshold
        token_set = UpstreamTokenSet(
            upstream_token_id=upstream_id,
            access_token="old_upstream_access_tok",
            refresh_token="upstream_refresh_tok",
            refresh_token_expires_at=time.time() + 86400,
            expires_at=time.time() + 120,
            token_type="Bearer",
            scope="openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile",
            client_id="mcp-client-1",
            created_at=time.time() - 3480,
        )
        await provider._upstream_token_store.put(key=upstream_id, value=token_set, ttl=86400)
        await provider._jti_mapping_store.put(
            key=jti,
            value=JTIMapping(jti=jti, upstream_token_id=upstream_id, created_at=time.time()),
            ttl=86400,
        )
        fastmcp_jwt = provider.jwt_issuer.issue_access_token(
            client_id="mcp-client-1",
            scopes=["openid"],
            jti=jti,
            expires_in=86400,
        )

        refreshed_set = token_set.model_copy(
            update={
                "access_token": "new_refreshed_upstream_tok",
                "expires_at": time.time() + 3600,
            }
        )
        with patch.object(
            provider,
            "_try_transparent_refresh",
            new=AsyncMock(return_value=refreshed_set),
        ) as mock_refresh:
            access_token = await provider.load_access_token(fastmcp_jwt)

        assert mock_refresh.await_count == 1
        assert access_token is not None
        assert access_token.token == "new_refreshed_upstream_tok"
        assert access_token.claims["email"] == "alice@example.com"
    finally:
        await provider.aclose()
        await shared_client.aclose()


@pytest.mark.asyncio
async def test_fastmcp_access_token_expiry_seconds_decoupled_from_upstream(tmp_path: Path):
    from mcp.server.auth.provider import AuthorizationCode
    from mcp.shared.auth import OAuthClientInformationFull
    from pydantic import AnyUrl

    provider = _make_provider(
        tmp_path,
        fastmcp_access_token_expiry_seconds=86400,
    )
    provider.set_mcp_path("/mcp")
    try:
        client = OAuthClientInformationFull(
            client_id="mcp-client-1",
            redirect_uris=[AnyUrl("http://localhost:9999/cb")],
            token_endpoint_auth_method="none",
        )
        auth_code = AuthorizationCode(
            code="auth-code-1",
            scopes=["openid", "https://www.googleapis.com/auth/userinfo.email"],
            expires_at=time.time() + 300,
            client_id="mcp-client-1",
            code_challenge="challenge",
            redirect_uri=AnyUrl("http://localhost:9999/cb"),
            redirect_uri_provided_explicitly=True,
        )
        await provider._code_store.put(
            key="auth-code-1",
            value=ClientCode(
                code="auth-code-1",
                client_id="mcp-client-1",
                redirect_uri="http://localhost:9999/cb",
                code_challenge="challenge",
                code_challenge_method="S256",
                scopes=["openid", "https://www.googleapis.com/auth/userinfo.email"],
                expires_at=time.time() + 300,
                created_at=time.time(),
                idp_tokens={
                    "access_token": "google-access-1",
                    "refresh_token": "google-refresh-1",
                    "expires_in": 3600,
                    "token_type": "Bearer",
                    "scope": "openid https://www.googleapis.com/auth/userinfo.email",
                },
            ),
            ttl=300,
        )
        oauth_token = await provider.exchange_authorization_code(client, auth_code)
        assert oauth_token.expires_in == 86400
        payload = provider.jwt_issuer.verify_token(oauth_token.access_token)
        assert payload["exp"] - payload["iat"] == 86400
    finally:
        await provider.aclose()


@pytest.mark.asyncio
async def test_transient_request_error_retries_and_recovers_without_token_leak(caplog):
    setup_log_hygiene()
    secret_token = "ya29.super_secret_transient_token_value"
    attempts = 0

    def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal attempts
        attempts += 1
        url = str(request.url)
        if "tokeninfo" in url and attempts == 1:
            raise httpx2.ReadTimeout(
                f"timeout calling tokeninfo with Bearer {secret_token}",
                request=request,
            )
        if "tokeninfo" in url:
            return httpx2.Response(
                200,
                json={
                    "aud": "test-aud",
                    "sub": "user-123",
                    "scope": "openid",
                    "email": "alice@example.com",
                    "email_verified": True,
                    "expires_in": "3600",
                },
            )
        return httpx2.Response(
            200,
            json={"id": "user-123", "email": "alice@example.com", "verified_email": True},
        )

    client = httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
    verifier = AllowlistedGoogleTokenVerifier(
        allowed_email="alice@example.com",
        audience="test-aud",
        http_client=client,
    )
    try:
        with caplog.at_level(logging.WARNING, logger="mcp_term.auth"):
            result = await verifier.verify_token(secret_token)

        assert result is not None
        assert attempts == 3  # 1 failed tokeninfo + 1 retried tokeninfo + 1 userinfo
        warning_msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert any("Transient error calling Google tokeninfo" in m for m in warning_msgs)
        for record in caplog.records:
            assert secret_token not in record.getMessage()
            assert secret_token not in str(record.msg)
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_persistent_request_error_and_failures_log_warning_without_token_leak(caplog):
    setup_log_hygiene()
    secret_token = "ya29.secret_token_never_leak_98765"

    def always_error_handler(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError(
            f"connection reset for access_token={secret_token} Bearer {secret_token}",
            request=request,
        )

    err_client = httpx2.AsyncClient(transport=httpx2.MockTransport(always_error_handler))
    verifier_err = AllowlistedGoogleTokenVerifier(
        allowed_email="alice@example.com",
        audience="test-aud",
        http_client=err_client,
    )
    try:
        with caplog.at_level(logging.WARNING, logger="mcp_term.auth"):
            res = await verifier_err.verify_token(secret_token)
        assert res is None
        warning_msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert any("request failed after" in m for m in warning_msgs)
        for record in caplog.records:
            assert secret_token not in record.getMessage()
            assert secret_token not in str(record.msg)
    finally:
        await err_client.aclose()

    caplog.clear()

    def http_401_handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(401, json={"error": "invalid_token"})

    client_401 = httpx2.AsyncClient(transport=httpx2.MockTransport(http_401_handler))
    verifier_401 = AllowlistedGoogleTokenVerifier(
        allowed_email="alice@example.com",
        audience="test-aud",
        http_client=client_401,
    )
    try:
        with caplog.at_level(logging.WARNING, logger="mcp_term.auth"):
            res_401 = await verifier_401.verify_token(secret_token)
        assert res_401 is None
        assert any(
            r.levelno == logging.WARNING and "HTTP 401" in r.getMessage()
            for r in caplog.records
        )
        for record in caplog.records:
            assert secret_token not in record.getMessage()
    finally:
        await client_401.aclose()

    caplog.clear()

    def bad_aud_handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "aud": "wrong-aud",
                "sub": "user-123",
                "email": "alice@example.com",
                "email_verified": True,
            },
        )

    client_aud = httpx2.AsyncClient(transport=httpx2.MockTransport(bad_aud_handler))
    verifier_aud = AllowlistedGoogleTokenVerifier(
        allowed_email="alice@example.com",
        audience="expected-aud",
        http_client=client_aud,
    )
    try:
        with caplog.at_level(logging.WARNING, logger="mcp_term.auth"):
            res_aud = await verifier_aud.verify_token(secret_token)
        assert res_aud is None
        assert any(
            r.levelno == logging.WARNING and "'aud' mismatch" in r.getMessage()
            for r in caplog.records
        )
        for record in caplog.records:
            assert secret_token not in record.getMessage()
    finally:
        await client_aud.aclose()

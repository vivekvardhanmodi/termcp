"""Tests for Google OAuth 2.1 authentication and allowlisted email verification."""

import pytest
import httpx2

from mcp_term.auth import AllowlistedGoogleTokenVerifier, RedactingLoggingFilter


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

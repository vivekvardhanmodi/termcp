"""OAuth 2.1 + Google OIDC authentication provider with single-user email allowlist."""

from __future__ import annotations

import logging
import os
from pathlib import Path
import re
from typing import Any, Sequence

from cryptography.fernet import Fernet
from fastmcp.server.auth import AccessToken
from fastmcp.server.auth.oauth_proxy import OAuthProxy
from fastmcp.server.auth.providers.google import GoogleTokenVerifier
import httpx2
from key_value.aio.stores.filetree import FileTreeStore
from key_value.aio.wrappers.encryption import FernetEncryptionWrapper

from mcp_term.config import get_data_dir

logger = logging.getLogger("mcp_term.auth")

DEFAULT_ALLOWED_REDIRECT_URIS = [
    "https://*.googleusercontent.com/*",
    "https://*.google.com/*",
    "https://gemini.google.com/*",
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://chatgpt.com/connector/oauth/*",
    "http://localhost:*",
    "http://127.0.0.1:*",
]


class RedactingLoggingFilter(logging.Filter):
    """Redacts bearer tokens and access_token parameters from log messages."""

    BEARER_PATTERN = re.compile(r"(Bearer\s+)[A-Za-z0-9_\-\.]+", re.IGNORECASE)
    TOKEN_PARAM_PATTERN = re.compile(
        r"(access_token=)[A-Za-z0-9_\-\.]+", re.IGNORECASE
    )

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = self.BEARER_PATTERN.sub(r"\1[REDACTED]", record.msg)
            record.msg = self.TOKEN_PARAM_PATTERN.sub(r"\1[REDACTED]", record.msg)
        return True


def setup_log_hygiene() -> None:
    """Configures third-party HTTP client loggers to WARNING and attaches token redaction."""
    redacting_filter = RedactingLoggingFilter()
    for name in [
        "httpx",
        "httpcore",
        "httpx2",
        "httpcore2",
        "uvicorn",
        "uvicorn.access",
        "fastmcp",
    ]:
        log = logging.getLogger(name)
        log.setLevel(logging.WARNING)
        log.addFilter(redacting_filter)


def parse_allowed_emails(allowed_email: str | Sequence[str] | None) -> frozenset[str]:
    """Normalizes a single email, comma-separated string, or sequence into a lowercase set."""
    if not allowed_email:
        return frozenset()
    items = [allowed_email] if isinstance(allowed_email, str) else list(allowed_email)
    emails: set[str] = set()
    for item in items:
        for part in item.split(","):
            normalized = part.strip().lower()
            if normalized:
                emails.add(normalized)
    return frozenset(emails)


class AllowlistedGoogleTokenVerifier(GoogleTokenVerifier):
    """Subclass of GoogleTokenVerifier enforcing strict verified-email allowlist checks."""

    def __init__(
        self,
        allowed_email: str | Sequence[str],
        *,
        required_scopes: list[str] | None = None,
        timeout_seconds: int = 10,
        cache_ttl_seconds: int | None = 60,
        max_cache_size: int | None = 1000,
        http_client: httpx2.AsyncClient | None = None,
        audience: str | list[str] | None = None,
    ):
        super().__init__(
            required_scopes=required_scopes,
            timeout_seconds=timeout_seconds,
            cache_ttl_seconds=cache_ttl_seconds,
            max_cache_size=max_cache_size,
            http_client=http_client,
            audience=audience,
        )
        self.allowed_emails = parse_allowed_emails(allowed_email)
        self.allowed_email = (
            allowed_email.strip().lower()
            if isinstance(allowed_email, str)
            else ",".join(sorted(self.allowed_emails))
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        access_token = await super().verify_token(token)
        if access_token is None:
            return None

        claims = access_token.claims or {}
        email = claims.get("email")
        email_verified = claims.get("email_verified")

        # email_verified must be strictly truthy (True or "true")
        if email_verified not in (True, "true"):
            logger.warning("Rejected token with unverified email: %s", email)
            return None

        if not email or email.strip().lower() not in self.allowed_emails:
            logger.warning(
                "Rejected token with email '%s' (allowed: %s)",
                email,
                sorted(self.allowed_emails),
            )
            return None

        return access_token


def create_encrypted_client_storage(
    storage_path: Path | None = None,
    storage_encryption_key: str | bytes | None = None,
) -> FernetEncryptionWrapper:
    """Creates a persistent FileTreeStore encrypted at rest with Fernet."""
    store_dir = storage_path or (get_data_dir() / "oauth")
    store_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(store_dir, 0o700)
    except OSError:
        pass

    if storage_encryption_key:
        if isinstance(storage_encryption_key, str):
            fernet = Fernet(storage_encryption_key.encode("utf-8"))
        else:
            fernet = Fernet(storage_encryption_key)
    else:
        fernet = Fernet(Fernet.generate_key())

    file_store = FileTreeStore(data_directory=store_dir)
    return FernetEncryptionWrapper(file_store, fernet=fernet)


class AllowlistedGoogleProvider(OAuthProxy):
    """FastMCP OAuthProxy configured for Google OAuth 2.1 with verified email allowlisting."""

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str | None = None,
        allowed_email: str | Sequence[str],
        base_url: str,
        jwt_signing_key: str | bytes,
        storage_encryption_key: str | bytes | None = None,
        storage_path: Path | None = None,
        allowed_client_redirect_uris: list[str] | None = None,
        http_client: httpx2.AsyncClient | None = None,
    ):
        redirect_uris = allowed_client_redirect_uris or DEFAULT_ALLOWED_REDIRECT_URIS
        logger.info("Allowed client redirect URIs registered: %s", redirect_uris)

        token_verifier = AllowlistedGoogleTokenVerifier(
            allowed_email=allowed_email,
            required_scopes=[
                "openid",
                "https://www.googleapis.com/auth/userinfo.email",
                "https://www.googleapis.com/auth/userinfo.profile",
            ],
            timeout_seconds=10,
            cache_ttl_seconds=60,
            audience=client_id,
            http_client=http_client,
        )

        client_storage = create_encrypted_client_storage(
            storage_path=storage_path,
            storage_encryption_key=storage_encryption_key,
        )

        super().__init__(
            upstream_authorization_endpoint="https://accounts.google.com/o/oauth2/v2/auth",
            upstream_token_endpoint="https://oauth2.googleapis.com/token",
            upstream_revocation_endpoint="https://oauth2.googleapis.com/revoke",
            upstream_client_id=client_id,
            upstream_client_secret=client_secret,
            token_verifier=token_verifier,
            base_url=base_url,
            allowed_client_redirect_uris=redirect_uris,
            client_storage=client_storage,
            jwt_signing_key=jwt_signing_key,
            extra_authorize_params={
                "access_type": "offline",
                "prompt": "consent",
            },
            valid_scopes=[
                "openid",
                "https://www.googleapis.com/auth/userinfo.email",
                "https://www.googleapis.com/auth/userinfo.profile",
            ],
        )
        self.allowed_emails = parse_allowed_emails(allowed_email)
        self.allowed_email = (
            allowed_email.strip().lower()
            if isinstance(allowed_email, str)
            else ",".join(sorted(self.allowed_emails))
        )

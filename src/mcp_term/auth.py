"""OAuth 2.1 + Google OIDC authentication provider with single-user email allowlist."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from pathlib import Path
import re
import time
from typing import Any, Callable, Sequence

from cryptography.fernet import Fernet
from fastmcp.server.auth import AccessToken
from fastmcp.server.auth.oauth_proxy import OAuthProxy
from fastmcp.server.auth.providers.google import GoogleTokenVerifier
import httpx2
from key_value.aio.stores.filetree import FileTreeStore
from key_value.aio.wrappers.encryption import FernetEncryptionWrapper

from mcp_term.config import get_data_dir

logger = logging.getLogger("mcp_term.auth")

DEFAULT_HTTP_TIMEOUT_SECONDS = 10
DEFAULT_CACHE_TTL_SECONDS = 300
DEFAULT_TOKEN_EXPIRY_THRESHOLD_SECONDS = 300
DEFAULT_FASTMCP_ACCESS_TOKEN_EXPIRY_SECONDS = 86400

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
    """Redacts bearer tokens and token parameters from log messages."""

    BEARER_PATTERN = re.compile(r"(Bearer\s+)[A-Za-z0-9_\-\./+=]+", re.IGNORECASE)
    TOKEN_PARAM_PATTERN = re.compile(
        r"((?:access_token|refresh_token|id_token|client_secret)=)[A-Za-z0-9_\-\./+=]+",
        re.IGNORECASE,
    )

    @classmethod
    def redact(cls, text: str) -> str:
        text = cls.BEARER_PATTERN.sub(r"\1[REDACTED]", text)
        return cls.TOKEN_PARAM_PATTERN.sub(r"\1[REDACTED]", text)

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = self.redact(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(
                self.redact(arg) if isinstance(arg, str) else arg
                for arg in record.args
            )
        elif isinstance(record.args, dict):
            record.args = {
                k: self.redact(v) if isinstance(v, str) else v
                for k, v in record.args.items()
            }
        return True


def _sanitize_exception(exc: BaseException, token: str | None = None) -> str:
    """Format an exception message safely without leaking tokens."""
    detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
    if token:
        detail = detail.replace(token, "[REDACTED]")
    return RedactingLoggingFilter.redact(detail)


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
        if not any(isinstance(f, RedactingLoggingFilter) for f in log.filters):
            log.addFilter(redacting_filter)
    if not any(isinstance(f, RedactingLoggingFilter) for f in logger.filters):
        logger.addFilter(redacting_filter)


def create_pooled_http_client(
    timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
) -> httpx2.AsyncClient:
    """Create a shared pooled httpx2.AsyncClient for Google OAuth verification."""
    timeout = float(timeout_seconds)
    return httpx2.AsyncClient(
        timeout=httpx2.Timeout(timeout, connect=min(5.0, timeout)),
        limits=httpx2.Limits(
            max_connections=20,
            max_keepalive_connections=10,
            keepalive_expiry=30.0,
        ),
    )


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

    GOOGLE_TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"
    GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v2/userinfo"

    def __init__(
        self,
        allowed_email: str | Sequence[str],
        *,
        required_scopes: list[str] | None = None,
        timeout_seconds: int = DEFAULT_HTTP_TIMEOUT_SECONDS,
        cache_ttl_seconds: int | None = DEFAULT_CACHE_TTL_SECONDS,
        max_cache_size: int | None = 1000,
        http_client: httpx2.AsyncClient | None = None,
        audience: str | list[str] | None = None,
        allowed_emails_provider: Callable[[], frozenset[str]] | None = None,
    ):
        self._owns_http_client = http_client is None
        client = (
            http_client
            if http_client is not None
            else create_pooled_http_client(timeout_seconds=timeout_seconds)
        )
        super().__init__(
            required_scopes=required_scopes,
            timeout_seconds=timeout_seconds,
            cache_ttl_seconds=cache_ttl_seconds,
            max_cache_size=max_cache_size,
            http_client=client,
            audience=audience,
        )
        self._allowed_emails_provider = allowed_emails_provider
        self.allowed_emails = parse_allowed_emails(allowed_email)
        self.allowed_email = (
            allowed_email.strip().lower()
            if isinstance(allowed_email, str)
            else ",".join(sorted(self.allowed_emails))
        )

    def _current_allowed_emails(self) -> frozenset[str]:
        if self._allowed_emails_provider is not None:
            return self._allowed_emails_provider()
        return self.allowed_emails

    @property
    def http_client(self) -> httpx2.AsyncClient | None:
        return self._http_client

    async def aclose(self) -> None:
        """Close the pooled HTTP client if owned by this verifier."""
        if (
            self._owns_http_client
            and self._http_client is not None
            and not self._http_client.is_closed
        ):
            await self._http_client.aclose()

    async def _get_google_endpoint(
        self,
        client: httpx2.AsyncClient,
        url: str,
        *,
        token: str,
        endpoint_name: str,
        max_retries: int = 1,
    ) -> httpx2.Response | None:
        headers = {
            "Authorization": f"Bearer {token}",
            "User-Agent": "FastMCP-Google-OAuth",
        }
        for attempt in range(max_retries + 1):
            try:
                return await client.get(url, headers=headers)
            except httpx2.RequestError as exc:
                sanitized = _sanitize_exception(exc, token)
                if attempt < max_retries:
                    logger.warning(
                        "Transient error calling Google %s (attempt %d/%d); retrying: %s",
                        endpoint_name,
                        attempt + 1,
                        max_retries + 1,
                        sanitized,
                    )
                    await asyncio.sleep(0.05)
                    continue
                logger.warning(
                    "Google %s request failed after %d attempts: %s",
                    endpoint_name,
                    max_retries + 1,
                    sanitized,
                )
                return None
        return None

    async def verify_token(self, token: str) -> AccessToken | None:
        if not token:
            logger.warning("Rejected empty Google access token")
            return None

        is_cached, cached_result = self._cache.get(token)
        if is_cached:
            if cached_result is not None:
                cached_email = (cached_result.claims or {}).get("email")
                allowed_set = self._current_allowed_emails()
                if (
                    not isinstance(cached_email, str)
                    or cached_email.strip().lower() not in allowed_set
                ):
                    logger.warning(
                        "Rejected cached token for email '%s' after allowlist update",
                        cached_email,
                    )
                    return None
            return cached_result

        client = self._http_client
        owns_temp_client = False
        if client is None:
            client = create_pooled_http_client(timeout_seconds=self.timeout_seconds)
            owns_temp_client = True

        try:
            response = await self._get_google_endpoint(
                client,
                self.GOOGLE_TOKENINFO_URL,
                token=token,
                endpoint_name="tokeninfo",
                max_retries=1,
            )
            if response is None:
                return None

            if response.status_code != 200:
                logger.warning(
                    "Google token verification failed with HTTP %d",
                    response.status_code,
                )
                return None

            try:
                token_data = response.json()
            except Exception as exc:
                logger.warning(
                    "Invalid JSON from Google tokeninfo: %s",
                    _sanitize_exception(exc, token),
                )
                return None

            if not isinstance(token_data, dict):
                logger.warning("Rejected Google tokeninfo response: expected JSON object")
                return None

            aud = token_data.get("aud")
            if not aud:
                logger.warning("Rejected Google token: missing 'aud' claim")
                return None

            if self.audience is not None:
                allowed = (
                    self.audience
                    if isinstance(self.audience, list)
                    else [self.audience]
                )
                if aud not in allowed:
                    logger.warning(
                        "Rejected Google token: 'aud' mismatch (got %r)",
                        aud,
                    )
                    return None

            sub = token_data.get("sub")
            if not sub:
                logger.warning("Rejected Google token: missing 'sub' claim")
                return None

            scope_str = token_data.get("scope", "")
            token_scopes = (
                scope_str.split() if isinstance(scope_str, str) and scope_str else []
            )

            if self.required_scopes:
                missing_scopes = set(self.required_scopes) - set(token_scopes)
                if missing_scopes:
                    logger.warning(
                        "Rejected Google token: missing required scopes %s",
                        sorted(missing_scopes),
                    )
                    return None

            expires_at: int | None = None
            expires_in = token_data.get("expires_in")
            if expires_in is not None:
                with contextlib.suppress(ValueError, TypeError):
                    expires_at = int(time.time()) + int(expires_in)

            # Best-effort user profile enrichment
            user_data: dict[str, Any] = {}
            try:
                userinfo_response = await self._get_google_endpoint(
                    client,
                    self.GOOGLE_USERINFO_URL,
                    token=token,
                    endpoint_name="userinfo",
                    max_retries=1,
                )
                if userinfo_response is not None:
                    if userinfo_response.status_code == 200:
                        parsed_user = userinfo_response.json()
                        if isinstance(parsed_user, dict):
                            user_data = parsed_user
                    else:
                        logger.warning(
                            "Google userinfo returned HTTP %d; continuing with tokeninfo claims",
                            userinfo_response.status_code,
                        )
            except Exception as exc:
                logger.warning(
                    "Failed to parse Google userinfo response: %s",
                    _sanitize_exception(exc, token),
                )

            email = token_data.get("email") or user_data.get("email")
            email_verified = (
                token_data.get("email_verified")
                if token_data.get("email_verified") is not None
                else user_data.get("verified_email")
            )

            # email_verified must be strictly truthy (True or "true")
            if email_verified not in (True, "true"):
                logger.warning("Rejected token with unverified email: %s", email)
                return None

            allowed_set = self._current_allowed_emails()
            if (
                not email
                or not isinstance(email, str)
                or email.strip().lower() not in allowed_set
            ):
                logger.warning(
                    "Rejected token with email '%s' (allowed: %s)",
                    email,
                    sorted(allowed_set),
                )
                return None

            access_token = AccessToken(
                token=token,
                client_id=sub,
                scopes=token_scopes,
                expires_at=expires_at,
                subject=sub,
                claims={
                    "sub": sub,
                    "aud": aud,
                    "email": email,
                    "email_verified": email_verified,
                    "name": user_data.get("name"),
                    "picture": user_data.get("picture"),
                    "given_name": user_data.get("given_name"),
                    "family_name": user_data.get("family_name"),
                    "locale": user_data.get("locale"),
                    "google_user_data": user_data or None,
                },
            )
            self._cache.set(token, access_token)
            return access_token
        except Exception as exc:
            logger.warning(
                "Unexpected error during Google token verification: %s",
                _sanitize_exception(exc, token),
            )
            return None
        finally:
            if owns_temp_client:
                await client.aclose()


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
        timeout_seconds: int = DEFAULT_HTTP_TIMEOUT_SECONDS,
        cache_ttl_seconds: int | None = DEFAULT_CACHE_TTL_SECONDS,
        token_expiry_threshold_seconds: int = DEFAULT_TOKEN_EXPIRY_THRESHOLD_SECONDS,
        fastmcp_access_token_expiry_seconds: int | None = DEFAULT_FASTMCP_ACCESS_TOKEN_EXPIRY_SECONDS,
        allowed_emails_provider: Callable[[], frozenset[str]] | None = None,
    ):
        redirect_uris = allowed_client_redirect_uris or DEFAULT_ALLOWED_REDIRECT_URIS
        logger.info("Allowed client redirect URIs registered: %s", redirect_uris)

        self._owns_http_client = http_client is None
        self._http_client = (
            http_client
            if http_client is not None
            else create_pooled_http_client(timeout_seconds=timeout_seconds)
        )

        token_verifier = AllowlistedGoogleTokenVerifier(
            allowed_email=allowed_email,
            required_scopes=[
                "openid",
                "https://www.googleapis.com/auth/userinfo.email",
                "https://www.googleapis.com/auth/userinfo.profile",
            ],
            timeout_seconds=timeout_seconds,
            cache_ttl_seconds=cache_ttl_seconds,
            audience=client_id,
            http_client=self._http_client,
            allowed_emails_provider=allowed_emails_provider,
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
            fastmcp_access_token_expiry_seconds=fastmcp_access_token_expiry_seconds,
            token_expiry_threshold_seconds=token_expiry_threshold_seconds,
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

    @property
    def http_client(self) -> httpx2.AsyncClient:
        return self._http_client

    async def aclose(self) -> None:
        """Close the shared pooled HTTP client if owned by this provider."""
        if (
            self._owns_http_client
            and self._http_client is not None
            and not self._http_client.is_closed
        ):
            await self._http_client.aclose()

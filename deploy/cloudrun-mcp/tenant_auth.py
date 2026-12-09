#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Fail-closed OIDC JWT, IAP, and IAM tenant-isolation middleware.

Derives the caller's verified tenant identifier exclusively from trusted
authentication credentials (cryptographically verified JWT claims, Google
Cloud IAP assertions, or Cloud Run single-tenant IAM configuration) — never
from user-supplied tool arguments or untrusted HTTP headers.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import logging
import os
import re
import time
from typing import Any, Callable, Mapping
import urllib.error
import urllib.request

logger = logging.getLogger(__name__)

TENANT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,62}$")
RAW_DOMAIN_CLAIM_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,126}[a-zA-Z0-9]$")

# Explicitly permit asymmetric signature algorithms only (blocks alg=none and HS* confusion).
ALLOWED_JWT_ALGS: tuple[str, ...] = (
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
)
IAP_JWKS_URL = "https://www.gstatic.com/iap/verify/public_key-jwk"
IAP_ISSUER = "https://cloud.google.com/iap"
GOOGLE_TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"
VALID_AUTH_MODES = frozenset(
    {"oauth_jwt", "google_oauth", "iap", "iam_single_tenant", "local_demo"}
)
_MAX_OAUTH_CACHE_ENTRIES = 1024


class AuthError(Exception):
    """Authentication or authorization failure mapped to HTTP 401 or 403."""

    def __init__(self, message: str, *, status_code: int = 401) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class AuthContext:
    """Verified identity and immutable tenant scope for a single request."""

    tenant_id: str
    subject: str
    auth_mode: str
    email: str = ""


@dataclass(frozen=True)
class AuthConfig:
    """Server-side authentication and tenant-binding configuration."""

    auth_mode: str = "oauth_jwt"
    oidc_issuer: str = ""
    oidc_audience: str = ""
    jwks_url: str = ""
    tenant_claim: str = "tenant_id"
    iap_audience: str = ""
    single_tenant_id: str = ""
    allowed_tenants: frozenset[str] = frozenset()
    oauth_client_ids: frozenset[str] = frozenset()
    subject_tenant_map: Mapping[str, str] = None  # type: ignore[assignment]
    allow_unauthenticated_demo: bool = False
    demo_tenant_id: str = "starter-demo"
    jwt_leeway_seconds: int = 30

    def __post_init__(self) -> None:
        if self.subject_tenant_map is None:
            object.__setattr__(self, "subject_tenant_map", {})

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "AuthConfig":
        """Build AuthConfig from environment variables with fail-closed defaults."""
        src = env if env is not None else os.environ
        mode = (src.get("KC_MCP_AUTH_MODE") or "oauth_jwt").strip().lower()
        allowed_raw = src.get("KC_MCP_ALLOWED_TENANTS") or ""
        allowed = frozenset(
            t.strip().lower() for t in allowed_raw.split(",") if t.strip()
        )
        client_ids_raw = src.get("KC_MCP_OAUTH_CLIENT_IDS") or ""
        oauth_client_ids = frozenset(
            c.strip() for c in client_ids_raw.split(",") if c.strip()
        )
        raw_map = (src.get("KC_MCP_SUBJECT_TENANT_MAP") or "").strip()
        subject_map: dict[str, str] = {}
        if raw_map:
            parsed = json.loads(raw_map)
            if not isinstance(parsed, dict):
                raise ValueError("KC_MCP_SUBJECT_TENANT_MAP must be a JSON object")
            for key, val in parsed.items():
                k_clean = str(key).strip().lower()
                v_clean = validate_tenant_id(str(val))
                if k_clean:
                    subject_map[k_clean] = v_clean

        allow_demo = (
            src.get("KC_MCP_ALLOW_UNAUTHENTICATED_DEMO") or ""
        ).strip().lower() in ("1", "true", "yes")
        default_claim = "hd" if mode == "google_oauth" else "tenant_id"
        tenant_claim = (src.get("KC_MCP_TENANT_CLAIM") or default_claim).strip() or default_claim

        return cls(
            auth_mode=mode,
            oidc_issuer=(src.get("KC_MCP_OIDC_ISSUER") or "").strip(),
            oidc_audience=(src.get("KC_MCP_OIDC_AUDIENCE") or "").strip(),
            jwks_url=(src.get("KC_MCP_JWKS_URL") or "").strip(),
            tenant_claim=tenant_claim,
            iap_audience=(src.get("KC_MCP_IAP_AUDIENCE") or "").strip(),
            single_tenant_id=(src.get("KC_MCP_SINGLE_TENANT_ID") or "").strip(),
            allowed_tenants=allowed,
            oauth_client_ids=oauth_client_ids,
            subject_tenant_map=subject_map,
            allow_unauthenticated_demo=allow_demo,
            demo_tenant_id=(src.get("KC_MCP_DEMO_TENANT_ID") or "starter-demo").strip(),
        )


def validate_tenant_id(raw_tenant: str) -> str:
    """Validate and normalize a tenant identifier strictly against TENANT_ID_RE."""
    cleaned = str(raw_tenant or "").strip().lower()
    if not TENANT_ID_RE.match(cleaned):
        raise ValueError(
            "Invalid tenant_id: must match ^[a-z0-9][a-z0-9_-]{1,62}$"
        )
    return cleaned


def normalize_claim_to_tenant_id(raw_value: Any, *, claim_name: str) -> str:
    """Normalize a verified JWT claim value into a strict tenant_id."""
    if not isinstance(raw_value, str):
        raise AuthError("Verified token missing string tenant claim", status_code=403)
    raw = raw_value.strip()
    if not raw or ".." in raw or "/" in raw or "\\" in raw:
        raise AuthError("Invalid tenant claim format", status_code=403)
    if claim_name in ("hd", "domain", "email_domain"):
        if not RAW_DOMAIN_CLAIM_RE.match(raw):
            raise AuthError("Invalid domain tenant claim", status_code=403)
        candidate = raw.lower().replace(".", "-")
    else:
        candidate = raw.lower()
    try:
        return validate_tenant_id(candidate)
    except ValueError as exc:
        raise AuthError("Tenant claim failed validation", status_code=403) from exc


def _extract_nested_claim(claims: Mapping[str, Any], claim_path: str) -> Any:
    """Extract a top-level or dot-delimited claim from verified JWT claims."""
    if claim_path in claims:
        return claims[claim_path]
    cur: Any = claims
    for part in claim_path.split("."):
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _header_get(headers: Mapping[str, str], name: str) -> str:
    """Case-insensitive HTTP header lookup."""
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return str(v)
    return ""


def _discover_jwks_uri(issuer: str, *, timeout: float = 8.0) -> str:
    """Resolve `jwks_uri` from an OIDC issuer's discovery document."""
    base = issuer.rstrip("/")
    if not base.startswith("https://"):
        raise ValueError("OIDC issuer must use https://")
    discovery_url = f"{base}/.well-known/openid-configuration"
    req = urllib.request.Request(
        discovery_url,
        headers={"Accept": "application/json", "User-Agent": "knowledge-compiler-mcp/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    jwks_uri = str(data.get("jwks_uri") or "").strip()
    if not jwks_uri.startswith("https://"):
        raise ValueError("OIDC discovery response missing https:// jwks_uri")
    return jwks_uri


class TenantAuthenticator:
    """Verifies incoming requests and binds each request to one verified tenant."""

    def __init__(
        self,
        config: AuthConfig,
        *,
        key_resolver: Callable[[str], Any] | None = None,
        tokeninfo_resolver: Callable[[str], Mapping[str, Any]] | None = None,
        is_cloud_run: bool | None = None,
    ) -> None:
        self.config = config
        self._key_resolver = key_resolver
        self._tokeninfo_resolver = tokeninfo_resolver
        self._jwk_client: Any = None
        self._resolved_jwks_url: str = config.jwks_url
        self._oauth_token_cache: dict[str, tuple[float, AuthContext]] = {}
        self._is_cloud_run = (
            bool(os.environ.get("K_SERVICE")) if is_cloud_run is None else is_cloud_run
        )
        self._validate_startup_config()

    def _validate_startup_config(self) -> None:
        mode = self.config.auth_mode
        if mode not in VALID_AUTH_MODES:
            raise ValueError(
                f"Unsupported KC_MCP_AUTH_MODE={mode!r}; expected one of {sorted(VALID_AUTH_MODES)}"
            )
        if mode == "local_demo":
            if self._is_cloud_run:
                raise ValueError(
                    "KC_MCP_AUTH_MODE=local_demo is forbidden on Cloud Run (K_SERVICE set)"
                )
            if not self.config.allow_unauthenticated_demo:
                raise ValueError(
                    "KC_MCP_AUTH_MODE=local_demo requires KC_MCP_ALLOW_UNAUTHENTICATED_DEMO=true"
                )
            validate_tenant_id(self.config.demo_tenant_id)
        elif mode == "iam_single_tenant":
            if not self.config.single_tenant_id:
                raise ValueError(
                    "KC_MCP_AUTH_MODE=iam_single_tenant requires KC_MCP_SINGLE_TENANT_ID"
                )
            validate_tenant_id(self.config.single_tenant_id)
        elif mode == "oauth_jwt":
            if not self.config.oidc_issuer or not self.config.oidc_audience:
                raise ValueError(
                    "KC_MCP_AUTH_MODE=oauth_jwt requires KC_MCP_OIDC_ISSUER and KC_MCP_OIDC_AUDIENCE"
                )
        elif mode == "google_oauth":
            if not (
                self.config.allowed_tenants
                or self.config.subject_tenant_map
                or self.config.oauth_client_ids
            ):
                raise ValueError(
                    "KC_MCP_AUTH_MODE=google_oauth requires at least one of "
                    "KC_MCP_ALLOWED_TENANTS, KC_MCP_SUBJECT_TENANT_MAP, or KC_MCP_OAUTH_CLIENT_IDS"
                )
        elif mode == "iap":
            if not self.config.iap_audience:
                raise ValueError(
                    "KC_MCP_AUTH_MODE=iap requires KC_MCP_IAP_AUDIENCE"
                )

    def _get_signing_key(self, token: str, *, default_jwks_url: str = "") -> Any:
        if self._key_resolver is not None:
            return self._key_resolver(token)
        try:
            import jwt as pyjwt
        except ImportError as exc:
            raise AuthError(
                "JWT verification library (PyJWT[crypto]) is not installed",
                status_code=500,
            ) from exc

        if self._jwk_client is None:
            jwks_url = default_jwks_url or self._resolved_jwks_url
            if not jwks_url:
                jwks_url = _discover_jwks_uri(self.config.oidc_issuer)
                self._resolved_jwks_url = jwks_url
            self._jwk_client = pyjwt.PyJWKClient(jwks_url, cache_keys=True)
        return self._jwk_client.get_signing_key_from_jwt(token).key

    def _decode_and_verify_jwt(
        self,
        token: str,
        *,
        issuer: str,
        audience: str,
        allowed_algs: tuple[str, ...],
        default_jwks_url: str = "",
    ) -> dict[str, Any]:
        try:
            import jwt as pyjwt
        except ImportError as exc:
            raise AuthError(
                "JWT verification library (PyJWT[crypto]) is not installed",
                status_code=500,
            ) from exc

        try:
            header = pyjwt.get_unverified_header(token)
        except Exception as exc:
            raise AuthError("Malformed JWT header", status_code=401) from exc

        alg = str(header.get("alg") or "")
        if alg not in allowed_algs:
            raise AuthError("Unsupported JWT signing algorithm", status_code=401)

        try:
            signing_key = self._get_signing_key(token, default_jwks_url=default_jwks_url)
            claims = pyjwt.decode(
                token,
                signing_key,
                algorithms=list(allowed_algs),
                audience=audience,
                issuer=issuer,
                leeway=self.config.jwt_leeway_seconds,
                options={
                    "require": ["exp", "sub"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_aud": True,
                    "verify_iss": True,
                },
            )
        except AuthError:
            raise
        except Exception as exc:
            logger.warning("JWT verification failed: %s", type(exc).__name__)
            raise AuthError("Invalid or expired authentication token", status_code=401) from exc

        if not isinstance(claims, dict):
            raise AuthError("Invalid JWT payload", status_code=401)
        return claims

    def _resolve_tenant_from_claims(self, claims: Mapping[str, Any]) -> tuple[str, str, str]:
        subject = str(claims.get("sub") or "").strip()
        email = str(claims.get("email") or "").strip().lower()
        email_verified = claims.get("email_verified")

        if not subject:
            raise AuthError("Token missing subject claim", status_code=401)

        tenant_id: str | None = None
        if self.config.subject_tenant_map:
            if email and email_verified is not False and email in self.config.subject_tenant_map:
                tenant_id = self.config.subject_tenant_map[email]
            elif subject.lower() in self.config.subject_tenant_map:
                tenant_id = self.config.subject_tenant_map[subject.lower()]

        if tenant_id is None:
            raw_claim = _extract_nested_claim(claims, self.config.tenant_claim)
            if raw_claim is not None:
                tenant_id = normalize_claim_to_tenant_id(
                    raw_claim, claim_name=self.config.tenant_claim
                )

        if not tenant_id:
            raise AuthError(
                "Authenticated principal is not mapped to an authorized tenant",
                status_code=403,
            )

        if self.config.allowed_tenants and tenant_id not in self.config.allowed_tenants:
            raise AuthError("Tenant is not authorized on this endpoint", status_code=403)

        return tenant_id, subject, email

    def authenticate(self, headers: Mapping[str, str]) -> AuthContext:
        """Authenticate an HTTP request and return its immutable AuthContext."""
        mode = self.config.auth_mode

        if mode == "local_demo":
            return AuthContext(
                tenant_id=validate_tenant_id(self.config.demo_tenant_id),
                subject="local-demo",
                auth_mode=mode,
            )

        if mode == "iam_single_tenant":
            tenant_id = validate_tenant_id(self.config.single_tenant_id)
            if self.config.allowed_tenants and tenant_id not in self.config.allowed_tenants:
                raise AuthError("Configured tenant is not in allowed_tenants", status_code=403)
            return AuthContext(
                tenant_id=tenant_id,
                subject="cloud-run-iam",
                auth_mode=mode,
            )

        if mode == "iap":
            assertion = _header_get(headers, "X-Goog-IAP-JWT-Assertion").strip()
            if not assertion:
                raise AuthError("Missing X-Goog-IAP-JWT-Assertion header", status_code=401)
            claims = self._decode_and_verify_jwt(
                assertion,
                issuer=IAP_ISSUER,
                audience=self.config.iap_audience,
                allowed_algs=("ES256",),
                default_jwks_url=IAP_JWKS_URL,
            )
            tenant_id, subject, email = self._resolve_tenant_from_claims(claims)
            return AuthContext(
                tenant_id=tenant_id,
                subject=subject,
                auth_mode=mode,
                email=email,
            )

        if mode == "google_oauth":
            return self._authenticate_google_oauth(headers)

        # Default: oauth_jwt
        auth_hdr = _header_get(headers, "Authorization").strip()
        if not auth_hdr.lower().startswith("bearer "):
            raise AuthError("Missing Bearer authentication token", status_code=401)
        token = auth_hdr.split(" ", 1)[1].strip()
        if not token:
            raise AuthError("Empty Bearer authentication token", status_code=401)

        claims = self._decode_and_verify_jwt(
            token,
            issuer=self.config.oidc_issuer,
            audience=self.config.oidc_audience,
            allowed_algs=ALLOWED_JWT_ALGS,
        )
        tenant_id, subject, email = self._resolve_tenant_from_claims(claims)
        return AuthContext(
            tenant_id=tenant_id,
            subject=subject,
            auth_mode=mode,
            email=email,
        )

    def _fetch_google_tokeninfo(self, access_token: str) -> Mapping[str, Any]:
        if self._tokeninfo_resolver is not None:
            return self._tokeninfo_resolver(access_token)
        req = urllib.request.Request(
            GOOGLE_TOKENINFO_URL,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
                "User-Agent": "knowledge-compiler-mcp/1.4.2",
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=8.0) as resp:
                if resp.status != 200:
                    raise AuthError("OAuth tokeninfo rejected token", status_code=401)
                data = json.loads(resp.read().decode("utf-8"))
        except AuthError:
            raise
        except urllib.error.HTTPError as exc:
            raise AuthError(
                f"OAuth token validation failed (HTTP {exc.code})", status_code=401
            ) from exc
        except Exception as exc:
            logger.warning("Google OAuth tokeninfo lookup failed: %s", type(exc).__name__)
            raise AuthError("OAuth token validation unavailable", status_code=401) from exc
        if not isinstance(data, Mapping):
            raise AuthError("Invalid OAuth tokeninfo payload", status_code=401)
        return data

    def _authenticate_google_oauth(self, headers: Mapping[str, str]) -> AuthContext:
        auth_hdr = _header_get(headers, "Authorization").strip()
        if not auth_hdr.lower().startswith("bearer "):
            raise AuthError("Missing Bearer OAuth 2.0 access token", status_code=401)
        token = auth_hdr.split(" ", 1)[1].strip()
        if not token or any(ord(ch) < 33 or ord(ch) > 126 for ch in token):
            raise AuthError("Invalid Bearer OAuth 2.0 access token", status_code=401)

        cache_key = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = time.monotonic()
        cached = self._oauth_token_cache.get(cache_key)
        if cached is not None and cached[0] > now:
            return cached[1]

        info = self._fetch_google_tokeninfo(token)
        email = str(info.get("email") or "").strip().lower()
        verified_raw = info.get("email_verified")
        is_verified = (
            verified_raw is True
            or (isinstance(verified_raw, str) and verified_raw.strip().lower() == "true")
        )
        if not email or "@" not in email or not is_verified:
            raise AuthError("OAuth token missing verified email claim", status_code=401)

        try:
            expires_in = int(str(info.get("expires_in", "0")).strip())
        except ValueError:
            expires_in = 0
        if expires_in <= 0:
            raise AuthError("OAuth access token is expired", status_code=401)

        if self.config.oauth_client_ids:
            aud = str(info.get("aud") or "").strip()
            azp = str(info.get("azp") or "").strip()
            if aud not in self.config.oauth_client_ids and azp not in self.config.oauth_client_ids:
                raise AuthError("OAuth client is not authorized on this endpoint", status_code=403)

        domain = email.split("@", 1)[1]
        subject = str(info.get("sub") or info.get("user_id") or email).strip()
        claims = {
            "sub": subject,
            "email": email,
            "email_verified": True,
            "hd": domain,
            "domain": domain,
        }
        tenant_id, resolved_sub, resolved_email = self._resolve_tenant_from_claims(claims)
        ctx = AuthContext(
            tenant_id=tenant_id,
            subject=resolved_sub,
            auth_mode="google_oauth",
            email=resolved_email,
        )
        ttl = min(300.0, max(15.0, float(expires_in) - 30.0))
        if len(self._oauth_token_cache) >= _MAX_OAUTH_CACHE_ENTRIES:
            self._oauth_token_cache.clear()
        self._oauth_token_cache[cache_key] = (now + ttl, ctx)
        return ctx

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
"""Hermetic unit and security isolation tests for deploy/cloudrun-mcp/."""

from __future__ import annotations

import base64
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import unittest
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent
DEPLOY_MCP_DIR = REPO_ROOT / "deploy" / "cloudrun-mcp"
SCRIPTS_DIR = REPO_ROOT / "scripts"
for _p in (str(DEPLOY_MCP_DIR), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from mcp_stdio import LocalStdioMcpServer  # noqa: E402
from mcp_server import (  # noqa: E402
    GRAPH_RESOURCE_URI,
    INDEX_RESOURCE_URI,
    KnowledgeCompilerMcpApp,
    create_http_handler,
)
from storage_backend import (  # noqa: E402
    ConcurrencyConflictError,
    GcsTenantVaultStore,
    LocalTenantVaultStore,
    PathSecurityError,
    validate_vault_rel_path,
    validate_writable_rel_path,
)
from tenant_auth import (  # noqa: E402
    AuthConfig,
    AuthError,
    TenantAuthenticator,
    normalize_claim_to_tenant_id,
)

try:
    from cryptography.hazmat.primitives.asymmetric import rsa
    import jwt as pyjwt

    HAS_CRYPTO_JWT = True
except Exception:
    HAS_CRYPTO_JWT = False


def _seed_tenant_vault(root: Path, tenant_id: str, marker_phrase: str, topic_title: str) -> None:
    t_dir = root / "tenants" / tenant_id
    (t_dir / "wiki" / "concepts").mkdir(parents=True, exist_ok=True)
    (t_dir / "raw").mkdir(parents=True, exist_ok=True)
    (t_dir / "index.md").write_text(
        f"---\nokf_version: '0.3'\ntitle: '{tenant_id} Vault'\ndescription: 'Isolated tenant vault'\n---\n"
        f"# {tenant_id} Index\n\n- [{topic_title}](wiki/concepts/Topic.md)\n",
        encoding="utf-8",
    )
    (t_dir / "wiki" / "index.md").write_text(
        f"# Wiki\n\n- [{topic_title}](concepts/Topic.md)\n",
        encoding="utf-8",
    )
    (t_dir / "wiki" / "concepts" / "index.md").write_text(
        f"# Concepts\n\n- [{topic_title}](Topic.md)\n",
        encoding="utf-8",
    )
    (t_dir / "wiki" / "concepts" / "Topic.md").write_text(
        "---\n"
        f'title: "{topic_title}"\n'
        "type: concept\n"
        "created: 2026-12-08\n"
        "updated: 2026-12-08\n"
        "status: stable\n"
        "tags:\n"
        "  - architecture/cloud\n"
        "sources:\n"
        "  - id: raw-src\n"
        '    resource: "../../raw/source.md"\n'
        "---\n"
        f"# {topic_title}\n\n"
        f"Isolated knowledge note containing marker `{marker_phrase}`.\n",
        encoding="utf-8",
    )
    (t_dir / "raw" / "source.md").write_text(
        f"# Raw Source\n\nImmutable source for {tenant_id}.\n",
        encoding="utf-8",
    )


def _seed_shared_plane(root: Path) -> None:
    s_dir = root / "shared" / "wiki" / "concepts"
    s_dir.mkdir(parents=True, exist_ok=True)
    (s_dir / "SharedPattern.md").write_text(
        "---\n"
        'title: "Shared Cloud Pattern"\n'
        "type: concept\n"
        "created: 2026-12-08\n"
        "updated: 2026-12-08\n"
        "status: stable\n"
        "tags:\n"
        "  - patterns/shared\n"
        "sources:\n"
        "  - id: shared-ref\n"
        '    resource: "https://example.com/shared"\n'
        "---\n"
        "# Shared Cloud Pattern\n\n"
        "Reusable sanitized pattern containing shared-blueprint-token.\n",
        encoding="utf-8",
    )


class _FakeBlob:
    def __init__(self, store: dict[str, tuple[bytes, int]], name: str) -> None:
        self._store = store
        self.name = name
        self.generation = store[name][1] if name in store else 0

    def exists(self) -> bool:
        return self.name in self._store

    def reload(self) -> None:
        if self.name in self._store:
            self.generation = self._store[self.name][1]

    def download_as_bytes(self) -> bytes:
        return self._store[self.name][0]

    def upload_from_string(self, data: bytes | str, **kwargs: Any) -> None:
        raw = data.encode("utf-8") if isinstance(data, str) else data
        cur_gen = self._store[self.name][1] if self.name in self._store else 0
        if "if_generation_match" in kwargs:
            expected = int(kwargs["if_generation_match"])
            if expected != cur_gen:
                raise RuntimeError("412 PreconditionFailed")
        new_gen = cur_gen + 1
        self._store[self.name] = (raw, new_gen)
        self.generation = new_gen


class _FakeBucket:
    def __init__(self) -> None:
        self.objects: dict[str, tuple[bytes, int]] = {}

    def blob(self, name: str) -> _FakeBlob:
        return _FakeBlob(self.objects, name)

    def list_blobs(self, prefix: str = "") -> list[_FakeBlob]:
        return [
            _FakeBlob(self.objects, k)
            for k in sorted(self.objects)
            if k.startswith(prefix)
        ]


class _FakeStorageClient:
    def __init__(self) -> None:
        self._bucket = _FakeBucket()

    def bucket(self, _name: str) -> _FakeBucket:
        return self._bucket


class TestTenantAuthAndPathSecurity(unittest.TestCase):
    """Verify fail-closed auth configuration, JWT guards, and path safety."""

    def test_startup_fails_closed_on_misconfiguration(self) -> None:
        with self.assertRaises(ValueError):
            TenantAuthenticator(AuthConfig(auth_mode="oauth_jwt"))
        with self.assertRaises(ValueError):
            TenantAuthenticator(AuthConfig(auth_mode="google_oauth"))
        with self.assertRaises(ValueError):
            TenantAuthenticator(AuthConfig(auth_mode="iam_single_tenant"))
        with self.assertRaises(ValueError):
            TenantAuthenticator(AuthConfig(auth_mode="iap"))
        with self.assertRaises(ValueError):
            TenantAuthenticator(
                AuthConfig(auth_mode="local_demo", allow_unauthenticated_demo=False)
            )
        with self.assertRaises(ValueError):
            TenantAuthenticator(
                AuthConfig(auth_mode="local_demo", allow_unauthenticated_demo=True),
                is_cloud_run=True,
            )

    def test_domain_claim_normalization_and_validation(self) -> None:
        self.assertEqual(
            normalize_claim_to_tenant_id("Acme.Example.com", claim_name="hd"),
            "acme-example-com",
        )
        with self.assertRaises(AuthError):
            normalize_claim_to_tenant_id("../other", claim_name="tenant_id")
        with self.assertRaises(AuthError):
            normalize_claim_to_tenant_id("a/b", claim_name="tenant_id")

    def test_path_traversal_and_raw_write_protection(self) -> None:
        for bad in (
            "",
            "/etc/passwd",
            "../beta/wiki/Note.md",
            "wiki/../../secret.md",
            "wiki/.hidden.md",
            "wiki/note.txt",
            "wiki\\note.md",
            "wiki/bad\x00.md",
            "tenants/beta/wiki/Note.md",
        ):
            with self.assertRaises(PathSecurityError, msg=f"Should reject {bad!r}"):
                validate_vault_rel_path(bad, allow_shared_prefix=True)

        with self.assertRaises(PathSecurityError):
            validate_writable_rel_path("raw/source.md")
        with self.assertRaises(PathSecurityError):
            validate_writable_rel_path("shared/wiki/concepts/SharedPattern.md")
        with self.assertRaises(PathSecurityError):
            validate_writable_rel_path("index.md")
        self.assertEqual(
            validate_writable_rel_path("wiki/concepts/NewNote.md"),
            "wiki/concepts/NewNote.md",
        )

    def test_cors_origin_canonicalization_blocks_crlf_injection(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="kc_cors_"))
        self.addCleanup(shutil.rmtree, tmp_dir, True)
        app = KnowledgeCompilerMcpApp(
            authenticator=TenantAuthenticator(
                AuthConfig(auth_mode="iam_single_tenant", single_tenant_id="default-tenant")
            ),
            store=LocalTenantVaultStore(tmp_dir),
            allowed_origins=frozenset(
                {"https://App.Example.com", "https://evil.example\r\nX-Injected: 1"}
            ),
        )
        self.assertEqual(
            app.resolve_allowed_origin("https://app.example.com"),
            "https://app.example.com",
        )
        self.assertIsNone(
            app.resolve_allowed_origin("https://app.example.com\r\nX-Injected: 1")
        )
        self.assertIsNone(app.resolve_allowed_origin("https://evil.example"))
        self.assertIsNone(app.resolve_allowed_origin("https://app.example.com/path"))

    def test_google_oauth_mode_verifies_bearer_and_isolates_domain_tenants(self) -> None:
        calls = {"count": 0}

        def fake_tokeninfo(bearer: str) -> dict[str, Any]:
            calls["count"] += 1
            if bearer == "valid-acme-bearer":
                return {
                    "sub": "10001",
                    "email": "alice@acme.example.com",
                    "email_verified": "true",
                    "aud": "client-123.apps.googleusercontent.com",
                    "expires_in": "1800",
                }
            if bearer == "unverified-bearer":
                return {
                    "sub": "10002",
                    "email": "bob@acme.example.com",
                    "email_verified": "false",
                    "aud": "client-123.apps.googleusercontent.com",
                    "expires_in": "1800",
                }
            if bearer == "wrong-client-bearer":
                return {
                    "sub": "10003",
                    "email": "alice@acme.example.com",
                    "email_verified": "true",
                    "aud": "other-client.apps.googleusercontent.com",
                    "expires_in": "1800",
                }
            if bearer == "other-domain-bearer":
                return {
                    "sub": "10004",
                    "email": "carol@other.example.com",
                    "email_verified": "true",
                    "aud": "client-123.apps.googleusercontent.com",
                    "expires_in": "1800",
                }
            raise AuthError("OAuth tokeninfo rejected token", status_code=401)

        cfg = AuthConfig.from_env(
            {
                "KC_MCP_AUTH_MODE": "google_oauth",
                "KC_MCP_ALLOWED_TENANTS": "acme-example-com",
                "KC_MCP_OAUTH_CLIENT_IDS": "client-123.apps.googleusercontent.com",
            }
        )
        self.assertEqual(cfg.tenant_claim, "hd")
        auth = TenantAuthenticator(cfg, tokeninfo_resolver=fake_tokeninfo)

        ctx1 = auth.authenticate({"Authorization": "Bearer valid-acme-bearer"})
        self.assertEqual(ctx1.tenant_id, "acme-example-com")
        self.assertEqual(ctx1.auth_mode, "google_oauth")
        self.assertEqual(ctx1.email, "alice@acme.example.com")
        self.assertEqual(calls["count"], 1)

        # Second call hits SHA-256 TTL cache without calling tokeninfo again
        ctx2 = auth.authenticate({"Authorization": "Bearer valid-acme-bearer"})
        self.assertEqual(ctx2.tenant_id, "acme-example-com")
        self.assertEqual(calls["count"], 1)

        for bad_hdr, expected_code in (
            ({}, 401),
            ({"Authorization": "Bearer unverified-bearer"}, 401),
            ({"Authorization": "Bearer wrong-client-bearer"}, 403),
            ({"Authorization": "Bearer other-domain-bearer"}, 403),
            ({"Authorization": "Bearer unknown-bearer"}, 401),
        ):
            with self.assertRaises(AuthError) as cm:
                auth.authenticate(bad_hdr)
            self.assertEqual(cm.exception.status_code, expected_code)


class TestGcsTenantVaultStore(unittest.TestCase):
    """Verify GCS backend enforces strict prefix isolation and if_generation_match."""

    def test_gcs_prefix_isolation_and_optimistic_locking(self) -> None:
        fake_client = _FakeStorageClient()
        tmp_cache = Path(tempfile.mkdtemp(prefix="kc_gcs_test_"))
        self.addCleanup(shutil.rmtree, tmp_cache, True)

        store = GcsTenantVaultStore(
            "demo-vault-bucket",
            storage_client=fake_client,
            cache_dir=tmp_cache,
            cache_ttl_seconds=0.0,
        )
        rec = store.write_note(
            "alpha",
            "wiki/concepts/NoteA.md",
            "---\ntitle: 'Note A'\ntype: concept\n---\n# Note A\n",
            expected_generation="0",
        )
        self.assertEqual(rec.generation, "1")
        self.assertIn("tenants/alpha/wiki/concepts/NoteA.md", fake_client._bucket.objects)

        # Creating again with generation 0 fails with ConcurrencyConflictError
        with self.assertRaises(ConcurrencyConflictError):
            store.write_note(
                "alpha",
                "wiki/concepts/NoteA.md",
                "---\ntitle: 'Note A'\ntype: concept\n---\n# Conflict\n",
                expected_generation="0",
            )

        # Tenant beta cannot list or read alpha's objects
        self.assertEqual(store.list_notes("beta"), [])
        notes_alpha = store.list_notes("alpha")
        self.assertEqual([n["path"] for n in notes_alpha], ["wiki/concepts/NoteA.md"])

        # Materializing alpha creates an isolated cache directory without beta objects
        alpha_dir, _ = store.materialize_tenant_dir("alpha")
        self.assertTrue((alpha_dir / "wiki/concepts/NoteA.md").is_file())


@unittest.skipUnless(HAS_CRYPTO_JWT, "PyJWT[crypto] required for RS256 end-to-end HTTP tests")
class TestMultiTenantMcpHttpIsolation(unittest.TestCase):
    """End-to-end HTTP tests verifying cryptographic JWT tenant isolation."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = Path(tempfile.mkdtemp(prefix="kc_mcp_e2e_"))
        _seed_tenant_vault(cls._tmp, "alpha", "zephyr-quasar-901", "Alpha Architecture")
        _seed_tenant_vault(cls._tmp, "beta", "obsidian-nebula-777", "Beta Architecture")
        _seed_shared_plane(cls._tmp)

        cls._priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls._pub_key = cls._priv_key.public_key()

        auth_cfg = AuthConfig(
            auth_mode="oauth_jwt",
            oidc_issuer="https://issuer.example.test",
            oidc_audience="knowledge-compiler-mcp-test",
            tenant_claim="tenant_id",
            allowed_tenants=frozenset({"alpha", "beta"}),
        )
        authenticator = TenantAuthenticator(
            auth_cfg, key_resolver=lambda _tok: cls._pub_key
        )
        store = LocalTenantVaultStore(cls._tmp, enable_shared=True)
        cls._app = KnowledgeCompilerMcpApp(
            authenticator=authenticator,
            store=store,
            allow_writes=True,
            enable_shared_patterns=True,
        )
        cls._server = ThreadingHTTPServer(("127.0.0.1", 0), create_http_handler(cls._app))
        cls._port = cls._server.server_address[1]
        cls._thread = threading.Thread(target=cls._server.serve_forever, daemon=True)
        cls._thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._server.shutdown()
        cls._server.server_close()
        shutil.rmtree(cls._tmp, ignore_errors=True)

    def _mint_jwt(
        self,
        *,
        tenant_id: str | None = "alpha",
        sub: str = "user-1",
        aud: str = "knowledge-compiler-mcp-test",
        iss: str = "https://issuer.example.test",
        exp_offset: int = 300,
    ) -> str:
        payload: dict[str, Any] = {
            "sub": sub,
            "iss": iss,
            "aud": aud,
            "exp": int(time.time()) + exp_offset,
            "iat": int(time.time()),
        }
        if tenant_id is not None:
            payload["tenant_id"] = tenant_id
        return pyjwt.encode(payload, self._priv_key, algorithm="RS256")

    def _request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, str], str]:
        url = f"http://127.0.0.1:{self._port}{path}"
        headers: dict[str, str] = {}
        data: bytes | None = None
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8")
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers.items()), err.read().decode("utf-8")

    def test_healthz_is_unauthenticated_and_leaks_no_tenant_data(self) -> None:
        status, _, raw = self._request("GET", "/healthz")
        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertEqual(data["status"], "ok")
        self.assertNotIn("alpha", raw)
        self.assertNotIn("beta", raw)

    def test_missing_expired_and_alg_none_tokens_rejected(self) -> None:
        status, _, _ = self._request(
            "POST", "/mcp", body={"jsonrpc": "2.0", "id": 1, "method": "ping"}
        )
        self.assertEqual(status, 401)

        expired = self._mint_jwt(exp_offset=-120)
        status, _, _ = self._request(
            "POST", "/mcp", token=expired, body={"jsonrpc": "2.0", "id": 1, "method": "ping"}
        )
        self.assertEqual(status, 401)

        # Unsigned alg=none forgery must be rejected
        hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
        pay = base64.urlsafe_b64encode(
            json.dumps(
                {
                    "sub": "attacker",
                    "tenant_id": "alpha",
                    "iss": "https://issuer.example.test",
                    "aud": "knowledge-compiler-mcp-test",
                    "exp": int(time.time()) + 300,
                }
            ).encode()
        ).decode().rstrip("=")
        forged = f"{hdr}.{pay}."
        status, _, _ = self._request(
            "POST", "/mcp", token=forged, body={"jsonrpc": "2.0", "id": 1, "method": "ping"}
        )
        self.assertEqual(status, 401)

        # Unauthorized tenant rejected with 403
        gamma_tok = self._mint_jwt(tenant_id="gamma")
        status, _, _ = self._request(
            "POST", "/mcp", token=gamma_tok, body={"jsonrpc": "2.0", "id": 1, "method": "ping"}
        )
        self.assertEqual(status, 403)

    def test_cross_tenant_isolation_and_shared_plane_over_mcp(self) -> None:
        alpha_tok = self._mint_jwt(tenant_id="alpha")
        beta_tok = self._mint_jwt(tenant_id="beta")

        # Alpha queries for beta's secret token -> zero tenant-beta leaks
        status, _, raw = self._request(
            "POST",
            "/mcp",
            token=alpha_tok,
            body={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "kc_query_vault",
                    "arguments": {"query": "obsidian-nebula-777", "include_shared": True},
                },
            },
        )
        self.assertEqual(status, 200)
        res = json.loads(raw)["result"]["structuredContent"]
        self.assertEqual(res["tenant_id"], "alpha")
        self.assertEqual(res["total_results"], 0)

        # Alpha queries its own token + shared pattern -> both visible
        status, _, raw = self._request(
            "POST",
            "/mcp",
            token=alpha_tok,
            body={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "kc_query_vault",
                    "arguments": {"query": "zephyr-quasar-901", "include_shared": False},
                },
            },
        )
        self.assertEqual(status, 200)
        res_a = json.loads(raw)["result"]["structuredContent"]
        self.assertEqual(res_a["total_results"], 1)
        self.assertEqual(res_a["results"][0]["plane"], "tenant")

        # Beta reads shared pattern cleanly
        status, _, raw = self._request(
            "POST",
            "/mcp",
            token=beta_tok,
            body={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "kc_read_note",
                    "arguments": {"path": "shared/wiki/concepts/SharedPattern.md"},
                },
            },
        )
        self.assertEqual(status, 200)
        shared_res = json.loads(raw)["result"]["structuredContent"]
        self.assertEqual(shared_res["plane"], "shared")
        self.assertIn("shared-blueprint-token", shared_res["content"])

        # Prompt-injected tenant_id override attempt MUST be rejected with -32602
        status, _, raw = self._request(
            "POST",
            "/mcp",
            token=alpha_tok,
            body={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "kc_list_notes",
                    "arguments": {"tenant_id": "beta"},
                },
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["error"]["code"], -32602)

    def test_lint_graph_resources_and_cas_writes(self) -> None:
        alpha_tok = self._mint_jwt(tenant_id="alpha")
        beta_tok = self._mint_jwt(tenant_id="beta")

        # Lint alpha
        status, _, raw = self._request(
            "POST",
            "/mcp",
            token=alpha_tok,
            body={
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "kc_lint_vault", "arguments": {}},
            },
        )
        self.assertEqual(status, 200)
        lint_sc = json.loads(raw)["result"]["structuredContent"]
        self.assertEqual(lint_sc["tenant_id"], "alpha")
        self.assertGreaterEqual(lint_sc["total_wiki_notes"], 1)

        # GET /mcp returns spec-compliant 405 Method Not Allowed with Allow header
        status, hdrs, _ = self._request("GET", "/mcp", token=alpha_tok)
        self.assertEqual(status, 405)
        self.assertIn("POST", hdrs.get("Allow", ""))

        # kc_get_graph_summary reports non-zero edges and merges shared plane
        status, _, raw = self._request(
            "POST",
            "/mcp",
            token=alpha_tok,
            body={
                "jsonrpc": "2.0",
                "id": 105,
                "method": "tools/call",
                "params": {"name": "kc_get_graph_summary", "arguments": {"top_k": 5}},
            },
        )
        self.assertEqual(status, 200)
        graph_sc = json.loads(raw)["result"]["structuredContent"]
        self.assertEqual(graph_sc["tenant_id"], "alpha")
        self.assertGreaterEqual(graph_sc["edge_count"], 1)
        self.assertIn("edge_type_counts", graph_sc)

        # Graph endpoint serves HTML strictly for alpha (never mentions beta),
        # uses the verified tenant slug as vaultName (not a temp cache hash),
        # and disables remote-tier UI toggles on Cloud Run.
        status, hdrs, html_body = self._request("GET", "/graph", token=alpha_tok)
        self.assertEqual(status, 200)
        self.assertIn("Alpha Architecture", html_body)
        self.assertNotIn("Beta Architecture", html_body)
        self.assertIn('"vaultName": "alpha"', html_body)
        self.assertIn('"hasRemoteTier": false', html_body)
        self.assertIn("connect-src 'none'", hdrs.get("Content-Security-Policy", ""))

        # MCP resources/read for index and graph-explorer
        for uri in (INDEX_RESOURCE_URI, GRAPH_RESOURCE_URI):
            status, _, raw = self._request(
                "POST",
                "/mcp",
                token=alpha_tok,
                body={
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "resources/read",
                    "params": {"uri": uri},
                },
            )
            self.assertEqual(status, 200)
            contents = json.loads(raw)["result"]["contents"]
            self.assertEqual(contents[0]["uri"], uri)

        # CAS create write in alpha, invisible to beta
        new_md = (
            "---\n"
            'title: "Alpha New Decision"\n'
            "type: concept\n"
            "status: stable\n"
            "---\n"
            "# Alpha New Decision\n\nScoped strictly to alpha.\n"
        )
        status, _, raw = self._request(
            "POST",
            "/mcp",
            token=alpha_tok,
            body={
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "kc_write_note",
                    "arguments": {
                        "path": "wiki/concepts/Decision.md",
                        "content": new_md,
                        "expected_generation": "0",
                    },
                },
            },
        )
        self.assertEqual(status, 200)
        write_sc = json.loads(raw)["result"]["structuredContent"]
        self.assertEqual(write_sc["status"], "written")

        # Stale generation returns conflict error
        status, _, raw = self._request(
            "POST",
            "/mcp",
            token=alpha_tok,
            body={
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "kc_write_note",
                    "arguments": {
                        "path": "wiki/concepts/Decision.md",
                        "content": new_md,
                        "expected_generation": "0",
                    },
                },
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["result"]["isError"])

        # Beta cannot read Alpha's newly created note
        status, _, raw = self._request(
            "POST",
            "/mcp",
            token=beta_tok,
            body={
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "kc_read_note",
                    "arguments": {"path": "wiki/concepts/Decision.md"},
                },
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["result"]["isError"])

    def test_http11_keepalive_prebody_rejection_closes_cleanly(self) -> None:
        """Rejected POST requests before body read must close HTTP/1.1 keep-alive cleanly."""
        import http.client
        import logging

        class _LogCapture(logging.Handler):
            def __init__(self) -> None:
                super().__init__()
                self.messages: list[str] = []

            def emit(self, record: logging.LogRecord) -> None:
                self.messages.append(record.getMessage())

        mcp_logger = logging.getLogger("mcp_server")
        capture = _LogCapture()
        mcp_logger.addHandler(capture)
        try:
            conn = http.client.HTTPConnection("127.0.0.1", self._port, timeout=5)
            body = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {}})
            conn.request(
                "POST",
                "/mcp",
                body=body,
                headers={"Content-Type": "application/json", "Connection": "keep-alive"},
            )
            resp = conn.getresponse()
            _ = resp.read()
            self.assertEqual(resp.status, 401)
            self.assertEqual((resp.getheader("Connection") or "").lower(), "close")
            self.assertTrue(resp.will_close)
            conn.close()
        finally:
            mcp_logger.removeHandler(capture)

        self.assertTrue(
            any('"POST /mcp HTTP/1.1" 401' in msg for msg in capture.messages),
            f"Expected 401 access log entry, got: {capture.messages}",
        )
        self.assertFalse(
            any("Bad request syntax" in msg or " 400 " in msg for msg in capture.messages),
            f"Unexpected HTTP/1.1 desync log after pre-body rejection: {capture.messages}",
        )


class TestAgentPluginsMcpPackagingAndStdio(unittest.TestCase):
    """Verify opt-in Agent Plugins 1.0.0 MCP templates, stdio server, and Cloud Run tool parity."""

    def test_root_has_no_auto_spawned_mcp_manifest(self) -> None:
        """Base plugin installs must remain 100% opt-in with zero auto-spawned MCP servers."""
        self.assertFalse(
            (REPO_ROOT / "mcp.json").exists(),
            "Root mcp.json must not exist; keep local stdio template opt-in under deploy/cloudrun-mcp/mcp.local.json",
        )
        self.assertFalse(
            (REPO_ROOT / "mcp_config.json").exists(),
            "Root mcp_config.json must not exist; keep MCP configuration strictly opt-in",
        )

    def test_agent_plugins_1_0_0_mcp_json_schema_compliance(self) -> None:
        schema_url = "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json"
        cwd_re = re.compile(r"^(?:\./|\$\{PLUGIN_ROOT\}(?:/|$)|\$\{PLUGIN_DATA\}(?:/|$))")

        local_cfg = json.loads(
            (DEPLOY_MCP_DIR / "mcp.local.json").read_text(encoding="utf-8")
        )
        self.assertEqual(local_cfg.get("$schema"), schema_url)
        self.assertEqual(set(local_cfg.keys()), {"$schema", "mcpServers"})
        srv = local_cfg["mcpServers"]["knowledge-compiler"]
        self.assertEqual(srv["type"], "stdio")
        self.assertTrue(srv["command"])
        self.assertTrue(srv["args"][0].startswith("./"))
        self.assertTrue((REPO_ROOT / srv["args"][0]).is_file())
        self.assertRegex(srv["cwd"], cwd_re)
        env = srv.get("env", {})
        self.assertNotIn("PLUGIN_ROOT", env)
        self.assertNotIn("PLUGIN_DATA", env)

        remote_cfg = json.loads(
            (DEPLOY_MCP_DIR / "mcp.remote.json").read_text(encoding="utf-8")
        )
        self.assertEqual(remote_cfg.get("$schema"), schema_url)
        self.assertEqual(set(remote_cfg.keys()), {"$schema", "mcpServers"})
        r_srv = remote_cfg["mcpServers"]["knowledge-compiler"]
        self.assertEqual(r_srv["type"], "streamable-http")
        self.assertTrue(r_srv["url"].startswith("https://"))

    def test_local_stdio_and_cloudrun_tool_contract_parity(self) -> None:
        local_srv = LocalStdioMcpServer(REPO_ROOT / "examples" / "starter-vault")
        local_tools = {t["name"]: t for t in local_srv.list_tools()}

        tmp_dir = Path(tempfile.mkdtemp(prefix="kc_parity_"))
        self.addCleanup(shutil.rmtree, tmp_dir, True)
        cloud_app = KnowledgeCompilerMcpApp(
            authenticator=TenantAuthenticator(
                AuthConfig(auth_mode="iam_single_tenant", single_tenant_id="default-tenant")
            ),
            store=LocalTenantVaultStore(tmp_dir),
            allow_writes=False,
        )
        cloud_tools = {t["name"]: t for t in cloud_app.list_tools()}

        self.assertEqual(set(local_tools.keys()), set(cloud_tools.keys()))
        for tool_name, l_def in local_tools.items():
            c_def = cloud_tools[tool_name]
            self.assertEqual(
                l_def["inputSchema"].get("required", []),
                c_def["inputSchema"].get("required", []),
                f"Required input schema drift on tool {tool_name}",
            )
            self.assertEqual(
                l_def["annotations"]["readOnlyHint"],
                c_def["annotations"]["readOnlyHint"],
            )

    def test_local_stdio_mcp_subprocess_roundtrip(self) -> None:
        starter = REPO_ROOT / "examples" / "starter-vault"
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "kc_query_vault",
                    "arguments": {"query": "BigQuery partition pruning", "limit": 3},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "kc_lint_vault", "arguments": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "kc_read_note",
                    "arguments": {"path": "../secret.md"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "resources/read",
                "params": {"uri": "okf://vault/index.md"},
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "kc_get_graph_summary", "arguments": {"top_k": 5}},
            },
        ]
        stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
        env = dict(sys.modules["os"].environ)
        env["KC_VAULT_PATH"] = str(starter)
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "mcp_stdio.py")],
            input=stdin_payload,
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=True,
        )
        responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(responses), 7)
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "knowledge-compiler")
        self.assertEqual(len(responses[1]["result"]["tools"]), 5)
        self.assertGreaterEqual(
            responses[2]["result"]["structuredContent"]["total_results"], 1
        )
        self.assertTrue(responses[3]["result"]["structuredContent"]["is_healthy"])
        self.assertEqual(responses[4]["error"]["code"], -32602)
        self.assertIn("index.md", responses[5]["result"]["contents"][0]["uri"])
        graph_sc = responses[6]["result"]["structuredContent"]
        self.assertEqual(graph_sc["node_count"], 32)
        self.assertGreaterEqual(graph_sc["edge_count"], 200)
        self.assertIn("edge_type_counts", graph_sc)


if __name__ == "__main__":
    unittest.main()

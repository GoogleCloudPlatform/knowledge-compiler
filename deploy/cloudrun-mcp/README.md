# Knowledge Compiler — Turnkey Cloud Run MCP Server (Tenant-Isolated)

Deploy a self-hosted, client-isolated **Model Context Protocol (`2025-06-18`)** server — with built-in **Interactive MCP Apps (`text/html;profile=mcp-app`)** inline 2D/3D WebGL graph rendering — for Open Knowledge Format (`OKF v0.3`) vaults on **Google Cloud Run** and **versioned Cloud Storage (GCS) Managed Folders**, directly inside your own Google Cloud project.

[![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://console.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https://github.com/GoogleCloudPlatform/knowledge-compiler&cloudshell_tutorial=deploy/cloudrun-mcp/tutorial.md)

> **Disclaimer:** This is not an officially supported Google product.

---

## Architecture & Tenant Isolation Model

```
MCP Client (Antigravity, Claude Desktop, Cursor, Custom ADK/MCP Agents)
        │  HTTPS POST /mcp  +  Identity Token / Google OAuth 2.0 / OIDC JWT / IAP
        ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Cloud Run: knowledge-compiler-mcp (Non-Root Python 3.12, Zero-CDN Graph)  │
│  1. Verifies Google OAuth / OIDC JWT / IAP / Cloud Run IAM (fail-closed)   │
│  2. Extracts verified tenant_id from server-configured claim or mapping    │
│  3. Hard-rejects any client-supplied tenant_id / org_id tool argument      │
│  4. Enforces strict POSIX path containment (blocks .., symlinks, raw/)     │
└──────────────────────────────┬─────────────────────────────────────────────┘
                               │
                               ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ GCS Vault Bucket (UBLA + Public Access Prevention + Versioning + CMEK)     │
│  ├── tenants/<client-a>/   (GCS Managed Folder — strictly isolated)        │
│  ├── tenants/<client-b>/   (GCS Managed Folder — strictly isolated)        │
│  └── shared/               (Optional read-only sanitized patterns plane)   │
└────────────────────────────────────────────────────────────────────────────┘
```

### Security Invariants
- **Fail-closed authentication:** Refuses to start with missing issuer/audience/tenant configuration. Rejects `alg=none` and symmetric `HS*` JWT algorithms (asymmetric `RS*`, `ES*`, `EdDSA` only).
- **Zero prompt-injection tenant escape:** No MCP tool accepts a `tenant_id`, `org_id`, `client_id`, or `bucket` parameter. Any attempt to pass one returns JSON-RPC `-32602`.
- **Two-layer isolation:**
  - *Cross-organization:* Each organization deploys into its own GCP project, region, VPC, and optional Cloud KMS CMEK key.
  - *Within one deployment:* Multi-tenant `google_oauth` / `oauth_jwt` / `iap` mode scopes every read, search, lint, graph render, and write strictly to `tenants/<verified_tenant_id>/`.
- **Read-only by default, hardened when writes are enabled:** Write, capture, and compile tools are disabled unless `KC_MCP_ALLOW_WRITES=true`. When enabled, `kc_write_note` restricts writes strictly to `wiki/*.md` with OKF frontmatter validation, BM25 near-duplicate warnings, verified caller provenance, and CAS-protected `index.md`/`log.md` bookkeeping; `kc_capture_raw` enforces strict create-only `if_generation_match=0` under `raw/` (never overwrites or deletes); and `kc_read_note` / `kc_query_vault` fence all `raw/` content inside `<untrusted-source path="raw/...">` boundaries (`untrusted_source: true`) to mitigate indirect prompt injection.
- **Domain-agnostic `purpose.md`-driven async compilation (opt-in):** Setting `enable_compiler_worker = true` in Terraform provisions a dedicated, least-privilege Cloud Run v2 Job (`compiler_worker.py` using the Apache-2.0 `google-genai` SDK on Vertex AI `gemini-3.8-flash` @ `global`) with a per-tenant GCS compile lock (`if_generation_match=0` + 15-minute stale-lease recovery). Each tenant's `purpose.md` defines its own domain taxonomy and synthesis priorities with zero vertical hardcoding.

---

## Authentication Modes

| Mode (`KC_MCP_AUTH_MODE`) | Best For | How Tenant Scope Is Derived | Cloud Run Invoker IAM |
| :--- | :--- | :--- | :--- |
| **`iam_single_tenant`** *(Terraform default)* | Dedicated single-org deployment | Fixed `KC_MCP_SINGLE_TENANT_ID` behind Cloud Run IAM (`roles/run.invoker`) | Private (`invoker_iam_disabled = false`) |
| **`google_oauth`** | OAuth 2.0 MCP platforms sending Google Workspace Bearer access tokens (`ya29...`) | Verified `oauth2.googleapis.com/tokeninfo` email domain (`hd` -> `example-com`) or `KC_MCP_SUBJECT_TENANT_MAP`, restricted by `KC_MCP_ALLOWED_TENANTS` / `KC_MCP_OAUTH_CLIENT_IDS` | `invoker_iam_disabled = true` (no `allUsers` IAM binding needed; delegates auth to in-app OAuth validation) |
| **`oauth_jwt`** *(Container default)* | Multi-tenant OIDC (Google Workspace, Microsoft Entra ID, Okta, Auth0) | Cryptographically verified JWT claim (`KC_MCP_TENANT_CLAIM`, e.g., `tenant_id`, `tid`, `hd`) or `KC_MCP_SUBJECT_TENANT_MAP` | `invoker_iam_disabled = true` (delegates auth to in-app asymmetric JWT verification) |
| **`iap`** | Browser + MCP behind Google Cloud Identity-Aware Proxy | Verified `X-Goog-IAP-JWT-Assertion` (`ES256`) claim / subject map | Private behind IAP |
| **`local_demo`** | Local laptop testing only | Requires both `KC_MCP_AUTH_MODE=local_demo` and `KC_MCP_ALLOW_UNAUTHENTICATED_DEMO=true`; hard-blocked on Cloud Run (`K_SERVICE`) | Localhost only |

---

## Exposed MCP Surface (`POST /mcp`, `GET /graph`, `GET /health`)

### Tools
| Tool | Read-Only | Description |
| :--- | :---: | :--- |
| `kc_list_notes` | Yes | Lists notes in the caller's isolated tenant vault (and optional `shared/` plane). |
| `kc_query_vault` | Yes | Multi-field Okapi BM25 search (`scripts/vault_query.py`) over the caller's tenant vault. |
| `kc_read_note` | Yes | Reads a note by vault-relative path, returning OKF frontmatter, trust tier, generation token, and body. |
| `kc_lint_vault` | Yes | Runs OKF v0.3 conformance, link integrity, and orphan audits (`scripts/vault_lint.py`). |
| `kc_get_graph_summary` | Yes | Computes tenant graph stats, epistemic edge counts, and top PageRank hubs (linked to `ui://knowledge-compiler/graph-explorer`). |
| `kc_write_note` | No *(opt-in)* | Creates or updates a `wiki/*.md` note with OKF frontmatter validation, BM25 near-duplicate check, deterministic `index.md`/`log.md` CAS bookkeeping with caller provenance, and `expected_generation` optimistic concurrency (`KC_MCP_ALLOW_WRITES=true`). |
| `kc_capture_raw` | No *(opt-in)* | Create-only (`if_generation_match=0`) drop into `raw/YYYY-MM-DD-<slug>.md` with SHA-256, verified `captured_by`, and optional `source_type` / `source_system` / `https://` `source_uri` provenance (`KC_MCP_ALLOW_WRITES=true`) — enables single-turn capture from sibling host connectors (e.g. email, Drive, SharePoint, Jira). |
| `kc_start_compile` | No *(opt-in)* | Triggers a tenant-scoped Cloud Run Job (`compiler_worker.py`) to compile `raw/` drops into OKF v0.3 `wiki/` notes guided by `purpose.md` (`KC_MCP_ALLOW_WRITES=true` + `enable_compiler_worker=true`). |
| `kc_get_compile_status` | Yes *(opt-in)* | Polls a compile `job_id` strictly owned by the authenticated tenant, returning `{ status, wiki_notes, is_healthy, strict_passed, uploaded_count, elapsed_sec }` and invalidating the read cache on completion. |

### Interactive MCP Apps, Resources & Endpoints
- **`ui://knowledge-compiler/graph-explorer` (Two-Way MCP App — `text/html;profile=mcp-app`)**: Bound via `_meta.ui.resourceUri` on `kc_get_graph_summary`, rendering the zero-CDN **60 FPS 2D/3D WebGL Knowledge Graph** inline directly inside MCP Apps-compatible chat hosts with strict `connectDomains: []` CSP, SEP-1865 `ui/initialize` + `ui/notifications/size-changed`, host light/dark theme adaptation (`:root[data-theme="light"]` + toggle), lazy on-demand note loading via `tools/call -> kc_read_note`, and domain-neutral **"Ask in Chat"** (`ui/message`).
- **Complete MCP Tool `annotations`**: Every exposed tool declares explicit `readOnlyHint`, `destructiveHint`, `idempotentHint`, and `openWorldHint` metadata so MCP hosts can apply appropriate confirmation prompts before mutating tools run.
- **`okf://tenant/index.md`**: Caller's progressive-disclosure root `index.md`.
- **`GET /graph`**: Authenticated standalone 2D/3D WebGL graph for full-screen browser viewing.
- **`GET /health`**: Unauthenticated Cloud Run startup/liveness probe (emits zero tenant metadata; preferred over `/healthz` which Google Front End reserves on `*.run.app`).

---

## Quick Start

### Option 1: Guided Cloud Shell Deployment (5 Minutes)
Click the **Open in Cloud Shell** badge above, or follow [`tutorial.md`](tutorial.md) step by step.

### Option 2: Run Locally Against the Starter Vault (Zero GCP Required)
```bash
# Seed a local multi-tenant directory from the repo root
mkdir -p ./local_mcp_vaults/tenants/starter-demo
cp -r examples/starter-vault/* ./local_mcp_vaults/tenants/starter-demo/

KC_MCP_AUTH_MODE=local_demo \
KC_MCP_ALLOW_UNAUTHENTICATED_DEMO=true \
KC_MCP_DEMO_TENANT_ID=starter-demo \
KC_MCP_LOCAL_ROOT=./local_mcp_vaults \
python3 deploy/cloudrun-mcp/mcp_server.py
```

Test a live BM25 query:
```bash
curl -sS -X POST http://127.0.0.1:8080/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kc_query_vault","arguments":{"query":"BigQuery partition pruning","limit":3}}}' \
  | python3 -m json.tool
```

### Option 3: Connect Opt-In Local or Hosted MCP Clients (Agent Plugins 1.0.0)
Installing the base **Knowledge Compiler** plugin registers **zero** MCP servers automatically — all bundled skills, CLI tools, and the 3D WebGL Graph side pane work standalone without an MCP server, preserving local-first defaults and avoiding enterprise MCP allowlist prompts.

When you want to expose vault tools over MCP, choose one of the two **Agent Plugins 1.0.0 (`mcp.schema.json`)** templates in this directory (both share the exact same 5 read-only tool names: `kc_list_notes`, `kc_query_vault`, `kc_read_note`, `kc_lint_vault`, `kc_get_graph_summary`):

- **Local zero-dependency `stdio` MCP (`mcp.local.json`)**: Copy [`mcp.local.json`](mcp.local.json) to the plugin root as `mcp.json` (for Agent Plugins 1.0.0 clients) or add its `knowledge-compiler` server entry to your client's MCP configuration (`mcp_config.json` / Customizations UI) to run [`scripts/mcp_stdio.py`](../../scripts/mcp_stdio.py) locally with zero network calls.
- **Self-hosted Cloud Run `streamable-http` MCP (`mcp.remote.json`)**: Copy [`mcp.remote.json`](mcp.remote.json) into your MCP client configuration and replace `<your-cloud-run-service>` and the bearer token with your Cloud Run deployment details:

```json
{
  "$schema": "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
  "mcpServers": {
    "knowledge-compiler": {
      "type": "streamable-http",
      "url": "https://<your-cloud-run-service>/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_OIDC_JWT_OR_IDENTITY_TOKEN>"
      }
    }
  }
}
```

> **Zero-Token-Refresh Local Access (`iam_single_tenant`):** For local MCP clients and direct browser viewing of `/graph` against a private Cloud Run IAM service without refreshing 60-minute identity tokens, run:
> ```bash
> gcloud run services proxy knowledge-compiler-mcp --region=northamerica-northeast1 --port=8080
> ```
> Then point your MCP client at `http://127.0.0.1:8080/mcp` or open `http://127.0.0.1:8080/graph` in your browser.

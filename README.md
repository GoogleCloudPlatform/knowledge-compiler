<div align="center">

<img src="assets/logo.svg" width="72" height="72" alt="Knowledge Compiler Animated 3D Knowledge Crystal Logo" />

<h1>Knowledge Compiler</h1>

<p>
  <strong>Give your AI coding agent persistent, inspectable memory saved across sessions.</strong><br />
  Turn slide decks, PDFs, Office docs, and long working sessions into a clean, local-first Markdown library (<a href="https://github.com/open-knowledge-format/open-knowledge-format">OKF v0.3</a>) with a built-in 60 FPS 3D WebGL graph viewer.
</p>

<p>
  <a href="https://googlecloudplatform.github.io/knowledge-compiler/"><strong>Live 3D Demo &#8599;</strong></a> &middot;
  <a href="https://github.com/GoogleCloudPlatform/knowledge-compiler/releases"><strong>v1.4.7</strong></a> &middot;
  <a href="https://github.com/GoogleCloudPlatform/knowledge-compiler/discussions"><strong>Discussions</strong></a> &middot;
  <a href="https://github.com/GoogleCloudPlatform/knowledge-compiler/actions/workflows/ci.yml"><strong>CI</strong></a> &middot;
  <a href="https://github.com/open-knowledge-format/open-knowledge-format"><strong>OKF v0.3 Strict</strong></a> &middot;
  <a href="https://okf.md/tools/#knowledge-compiler"><strong>okf.md</strong></a> &middot;
  <a href="pyproject.toml"><strong>Python 3.10+</strong></a> &middot;
  <a href="LICENSE"><strong>Apache-2.0</strong></a>
</p>

<p>
  <a href="#how-it-helps-in-day-to-day-work">How It Works</a> &middot;
  <a href="#quick-start-60-second-walkthrough">60-Second Demo</a> &middot;
  <a href="#compile-once-consume-anywhere">OKF v0.3 Interoperability</a> &middot;
  <a href="#interactive-60-fps-webgl-workbench">WebGL Workbench</a> &middot;
  <a href="#10-portable-agent-skills-and-cli">Skills &amp; CLI</a> &middot;
  <a href="#reproducible-graph-benchmarks">Benchmarks</a> &middot;
  <a href="#optional-opt-in-mcp-server">Optional MCP Server</a> &middot;
  <a href="#local-first-privacy-and-offline-proof">Offline Proof</a>
</p>

</div>

<br />

<div align="center">

[![Knowledge Compiler Starter Vault Demo — Query with 1-Hop Graph Boost, Live 3D WebGL Graph & Reader, Self-Healing Write-Correctness, and Strict OKF v0.3 Audit](assets/starter-vault-demo.gif)](https://googlecloudplatform.github.io/knowledge-compiler/demo.html)

<sub><em>Recorded directly against <code>examples/starter-vault/</code> &mdash; <a href="https://googlecloudplatform.github.io/knowledge-compiler/demo.html">click to explore the live interactive 3D Starter Vault in your browser &#8599;</a></em></sub>

</div>

---

## How It Helps in Day-to-Day Work

If you work with AI assistants on complex projects, you have probably hit the same walls: uploading 100-slide decks and PDFs into chat quickly hits context limits, details inside tables and diagrams get lost in chunking, and lessons you spent hours figuring out disappear the moment you open a new conversation.

**Knowledge Compiler** fixes that by giving your AI agent a structured, local Markdown memory that compounds from session to session:

- **Turn messy files and sessions into lasting memory**: Drop in slide decks, PDFs, Office docs, web pages, or notes from a working session. It compiles them into an organized library of linked Markdown notes right on your machine, so your AI assistant still knows your project context weeks later without re-uploading a single slide.
- **Solve hard problems once and reuse them**: Capture what worked during a deep dive or architecture review, automatically scrub private details, and share clean, reusable playbooks with your team.
- **Keep facts accurate without rewriting history**: When a requirement, target, or design changes mid-project, update the current truth across your notes while leaving original meeting notes and historical records completely untouched.
- **Stay 100% local and portable**: Everything stays on your computer in plain UTF-8 Markdown files built on Google Cloud's open [**Open Knowledge Format (`OKF v0.3`)**](https://github.com/open-knowledge-format/open-knowledge-format) with zero cloud backend or lock-in. It works out of the box across Antigravity, Gemini CLI, Claude Code, Cursor, GitHub Copilot, Codex, OpenCode, Hermes Agent, OpenClaw, GitHub, and Obsidian, and includes an interactive 3D graph viewer to explore how all your ideas connect.

---

## Quick Start (60-Second Walkthrough)

**Prerequisites**: Python `>= 3.10` (`>= 3.11` recommended) and Git on Windows, macOS, or Linux. Zero cloud accounts or API keys required.

### Option 1: Install in Antigravity (Recommended, 1 Command)

Install the full plugin directly from GitHub. All 10 skills, the cross-platform 3D WebGL Graph side pane, workspace rules, and the 21-note Starter Vault preview work out of the box with zero `pip install` needed:

```bash
agy plugin install https://github.com/GoogleCloudPlatform/knowledge-compiler
```

In the **Antigravity App** or **Antigravity for IDEs**, run `/plugin` or ask the agent to install `https://github.com/GoogleCloudPlatform/knowledge-compiler`, then open the **Vault WebGL Graph** side pane or try `/ingest`, `/distill-session`, `/vault-query`, or `/vault-lint`.

> **Optional PDF CLI extra**: `.pptx`, `.docx`, `.xlsx`, `.html`, Markdown, and web URLs extract using Python's standard library alone, and Antigravity can also read PDFs natively. For offline CLI PDF extraction on machines without `pdftotext`, optionally run `python3 -m pip install pypdf` (`py -3 -m pip install pypdf` on Windows).

### Option 2: Other AI Coding Agents (Gemini CLI, Claude Code, Cursor, Copilot, Codex, OpenCode, Hermes &amp; OpenClaw)

The repository also ships `gemini-extension.json` and standard open `skills/<name>/SKILL.md` (`agentskills.io`) bundles so every other major agent installs cleanly in one command:

<!-- mdformat off -->
| AI Coding Agent | Native Install Command | What You Get |
| :--- | :--- | :--- |
| **Gemini CLI** | `gemini extensions install https://github.com/GoogleCloudPlatform/knowledge-compiler` | All 10 skills + `rules/AGENTS.md` context |
| **Cursor, Copilot, Codex &amp; OpenCode** | `npx skills add GoogleCloudPlatform/knowledge-compiler -g` | All 10 `SKILL.md` workflows in `~/.agents/skills/` (`agentskills.io`) |
| **Claude Code** | `npx skills add GoogleCloudPlatform/knowledge-compiler -g -a claude-code` | All 10 `SKILL.md` workflows in `~/.claude/skills/` |
| **Hermes Agent** | `npx skills add GoogleCloudPlatform/knowledge-compiler -g -a hermes-agent` | All 10 skills in `~/.hermes/skills/` |
| **OpenClaw** | `npx skills add GoogleCloudPlatform/knowledge-compiler -g -a openclaw` | All 10 skills in `~/.openclaw/skills/` (also reads `~/.agents/skills/`) |
<!-- mdformat on -->

> **Alternative installs**: For Gemini CLI skills only (without `rules/AGENTS.md`), run `gemini skills install https://github.com/GoogleCloudPlatform/knowledge-compiler --path skills`. For Hermes Agent taps, run `hermes skills tap add GoogleCloudPlatform/knowledge-compiler`, then `hermes skills install GoogleCloudPlatform/knowledge-compiler/skills/<name>`.
>
> **Optional CLI commands on `$PATH`**: Run `python3 -m pip install "knowledge-compiler[extract] @ git+https://github.com/GoogleCloudPlatform/knowledge-compiler.git"` (`py -3` on Windows) to install the standalone Python CLI tools (`vault-lint`, `vault-query`, `vault-correct`, `vault-extract`, and `vault-graph`) alongside skills in any agent above. Note: this non-editable install ships CLI tools only; use **Option 3** below (`git clone` + `python3 -m pip install -e ".[extract]"`) to run the universal `kc-install-plugin` installer.

<details>
<summary><strong>Hermes Agent notes (audit prompt &amp; legacy folder upgrades)</strong></summary>

- **Audit prompt**: `npx skills` runs a Snyk check on `ingest` (`W011`, third-party content exposure); review the finding and add `--yes` to proceed.
- **Tap discovery**: `hermes skills tap add` registers the repo without indexing skills in `hermes skills search`; install by path (`GoogleCloudPlatform/knowledge-compiler/skills/<name>`).
- **Upgrading from an older manual folder**: If `~/.hermes/skills/knowledge-compiler/` already exists as a category folder (`SKILLS_CATEGORY_DIR_CONFLICT` — a skill in this repo shares the name `knowledge-compiler`), move it aside before reinstalling:

```bash
mkdir -p ~/.hermes/skills_backup && mv ~/.hermes/skills/knowledge-compiler ~/.hermes/skills_backup/
npx skills add GoogleCloudPlatform/knowledge-compiler -g -a hermes-agent --yes
```

</details>

### Option 3: Standalone CLI, Universal Installer (`kc-install-plugin`), or CI

Use this setup for CI pipelines, local development, full PDF/Office extras on your `$PATH`, or a single Python command that installs across every agent detected on your machine:

```bash
git clone https://github.com/GoogleCloudPlatform/knowledge-compiler.git
cd knowledge-compiler
python3 -m pip install -e ".[extract]"
```

*(On Windows, use `py -3` instead of `python3`.)*

<details>
<summary><strong>CLI walkthrough: starter vault demo, <code>vault-init</code>, OKF v0.3 migration &amp; <code>kc-install-plugin</code></strong></summary>

#### 1. Explore the Included 21-Note OKF v0.3 Starter Vault

The repository ships a clean-room Google Cloud architecture vault in [`examples/starter-vault/`](examples/starter-vault/index.md) (`32` total Markdown files, `434` standard inter-note relative Markdown links, `0` prose wikilinks, `57` `x-kc-*` epistemic edges, `10` inline Mermaid diagrams, `33` GFM tables, a deprecated concept with `superseded_by`, and an `Attested Computation`):

```bash
# Audit strict OKF v0.3 conformance, links, and footnotes
vault-lint examples/starter-vault --strict

# Query with zero-index-file Okapi BM25 ranking (no .sqlite files)
vault-query "BigQuery partition pruning" --vault examples/starter-vault

# Launch the 60 FPS 2D/3D WebGL Workbench (http://127.0.0.1:8765)
vault-graph examples/starter-vault
```

#### 2. Initialize Your Vault &amp; Sync Across All Local Agents

```bash
# Scaffold a fresh OKF v0.3 vault (bundle root '.', concepts in wiki/)
vault-init --target ~/KnowledgeVault

# Extract a deck, PDF, Office doc, or URL into raw/ (SHA-256 cached)
vault-extract /path/to/architecture-deck.pptx --vault ~/KnowledgeVault

# Upgrade an OKF v0.2 vault (index.md, log.md, x-kc-* keys, wiki/**/index.md)
vault-lint ~/KnowledgeVault --fix --migrate-v03

# Optional: rewrite legacy [[wikilinks]] to portable OKF v0.3 .md links
vault-lint ~/KnowledgeVault --fix --migrate-v03 --portable-links

# Install into ~/.gemini/config/plugins/knowledge-compiler and link detected agents
# (Cursor/Codex/Copilot/OpenCode/Gemini -> ~/.agents/skills;
#  Claude Code -> ~/.claude/skills; Hermes -> ~/.hermes/skills;
#  OpenClaw -> ~/.openclaw/skills)
kc-install-plugin
# Or link every cross-agent skill directory unconditionally:
# kc-install-plugin --agents all

# Optional: enable Git sync & WikiSkill hooks in the Antigravity plugin
vault-hooks enable
```

</details>

---

## Compile Once, Consume Anywhere

![Compile Once into OKF v0.3, Consume Anywhere](assets/okf-ecosystem-flow.svg)

Under the hood, **Knowledge Compiler** implements Google Cloud's [**Open Knowledge Format (`OKF v0.3`)**](https://github.com/open-knowledge-format/open-knowledge-format) (with full `OKF v0.2` backward compatibility) and Andrej Karpathy's compiled LLM-Wiki pattern. Agents scan a `~500`-token root `index.md` and follow 1-hop / 2-hop links instead of saturating context windows, preserving Markdown tables, inline Mermaid diagrams, footnote citations, verification freshness (`verified[].at >= generated.at`), and deprecation chains (`status: deprecated` + `superseded_by`), while passing upstream `open-knowledge-format` `validate.py --strict` with **`0 errors, 0 warnings, 0 info`**:

<!-- mdformat off -->
| Consumer | What Works Out of the Box |
| :--- | :--- |
| **Generic OKF v0.3 Consumers** (`validate.py`, `okf-consume`, `viz.html`, CI) | Sees the complete link graph (`bundle_root: "."`, RFC 3986 relative `.md` links, frontmatter-free `wiki/**/index.md` catalogs, `x-kc-*` §4.1 extensions, and fail-closed staleness). |
| **AI Coding Agents** (Antigravity, Gemini CLI, Claude Code, Cursor, Copilot, Codex, OpenCode, Hermes, OpenClaw) | Native `plugin.json`, `gemini-extension.json`, and **10 portable `SKILL.md` workflows** (`agentskills.io`) + `rules/AGENTS.md` guidelines. |
| **Built-In 60 FPS WebGL Workbench** (`vault-graph`, `127.0.0.1:8765`) | Zero-CDN 3D Orbit & 2D Force graph, `WASD` camera flight, inline SVG Mermaid & GFM table Reader, in-memory BM25 Search Hub, and 1-click standalone HTML export. |
| **Obsidian & GitHub** | Every inter-note link clicks straight through natively on GitHub and inside Obsidian, while remaining 100% backward-compatible with Obsidian `[[wikilinks]]` and OKF v0.2 vaults. |
<!-- mdformat on -->

---

## Interactive 60 FPS WebGL Workbench

`vault-graph` launches a **zero-CDN, loopback-only (`127.0.0.1:8765`)** workbench designed to stay smooth at 60 FPS even on GPU-less Linux VMs and remote desktops:

![60 FPS 3D WebGL Workbench and Inline Mermaid and Table Reader](assets/webgl-workbench-preview.svg)

- **3D WebGL Orbit & 2D Force Views**: Hardware-accelerated WebGL2/WebGL1 shaders with a single-pass Batched Turbo 2D fallback, `WASD` + `Shift` sprint flight, PageRank node sizing, and 1-hop / 2-hop BFS spotlighting.
- **Split-Pane OKF v0.3 Reader**: Renders inline CSP-safe SVG Mermaid diagrams (`flowchart`/`graph`, `sequenceDiagram`, `pie`) with full-screen lightbox (`Expand`), formatted GFM tables, YAML trust metadata, and clickable relative `.md` link navigation.
- **First-Run Sample Preview & Offline Export**: Switch between your own vault and the built-in 21-note read-only `Sample Vault` in one click, or emit a single self-contained HTML artifact with `vault-graph --export`.

<details>
<summary><strong>View Search Hub &amp; Multi-Mode Web UI Architecture</strong></summary>
<br />

![2D/3D WebGL Orbit Graph and Search Hub](assets/webgl-search-hub.svg)

</details>

---

## 4-Layer OKF v0.3 Vault Architecture

Every compiled vault maintains a strict separation between immutable raw evidence (`raw/`), compiled semantic notes (`wiki/`), and progressive-disclosure root anchors (`.`):

![4-Layer OKF v0.3 Vault Compilation Stack](assets/vault-layer-topology.svg)

---

## 10 Portable Agent Skills and CLI

Use **Knowledge Compiler** through slash commands inside your AI coding agent or directly from the terminal and CI pipelines:

<!-- mdformat off -->
| Capability | Agent Skill | CLI Command | What It Does |
| :--- | :--- | :--- | :--- |
| **Multimodal Ingestion** | `/ingest` | `vault-extract` | Unpacks `.pptx`, `.pdf`, `.docx`, `.xlsx`, `.html`, `.mhtml`, and URLs into `raw/` with SHA-256 caching and a pure-stdlib OOXML fallback. |
| **Session Distillation** | `/distill-session` | Agent workflow | Retrospectively compiles newly discovered architecture decisions, entities, and bug fixes from your chat trajectory into OKF notes. |
| **In-Memory BM25 &amp; Graph Search** | `/vault-query` | `vault-query` | Multi-field Okapi BM25 ranking with opt-in 1-hop typed epistemic graph expansion (`--expand-hops 1`), duplicate detection (`--check-duplicate`), and zero index files. |
| **Graph Evaluation &amp; Benchmarks** | *(CLI / CI)* | `vault-eval` (`make eval`) | Reproducible 4-arm retrieval/epistemic ablation, duplicate F1, `100`/`500`-node synthetic scale stress, CI thresholds, and opt-in `--llm-eval`. |
| **Strict OKF Linting** | `/vault-lint` | `vault-lint` | Validates OKF v0.3 / v0.2 schemas, relative `.md` links, `[[wikilinks]]`, footnotes, drift (`--strict-drift`), v0.3 migration, and `--portable-links`. |
| **Tri-State Fact Sweep** | `/vault-correct` | `vault-correct` | Safe plan-and-apply sweep that updates the canonical note, refactors living restatements into links, and preserves historical sources untouched. |
| **60 FPS WebGL Graph** | `/vault-graph` | `vault-graph` | Serves the local 3D Orbit / 2D Force visualizer, inline Mermaid/table Reader, and Search Hub (`127.0.0.1:8765`), or exports standalone HTML. |
| **Sanitized Sharing** | `/vault-share` & `/vault-pull` | `vault-sync-patterns` | Strips private entities and local paths before sharing reusable concepts to a team Git patterns repository (`--open-pr`) and pulls upstream updates safely. |
| **DLP & Link Gate** | *(CLI / CI)* | `vault-sanitize-check` | Fail-closed scanner verifying zero leaked private identifiers, local paths, or broken links across shared pattern repositories. |
| **Closed-Loop Skill Evals** | `/wikiskill` | `vault-analyze-trace`, `vault-wikiskill-eval` | Clusters redacted local tool-error traces and gates candidate `SKILL.md` refinements with deterministic offline Asymmetric Rollback evaluation. |
| **Lifecycle Hook Manager** | *(CLI)* | `vault-hooks` | Inspects, enables, or disables the 3 opt-in hooks cleanly across both writable installs and read-only Marketplace mounts. |
<!-- mdformat on -->

<details>
<summary><strong>Full agent &amp; CI install matrix (including <code>kc-install-plugin --agents</code> flags)</strong></summary>

<!-- mdformat off -->
| Environment | Setup | Included Surfaces |
| :--- | :--- | :--- |
| **Antigravity (CLI, App &amp; IDEs)** | `agy plugin install https://github.com/GoogleCloudPlatform/knowledge-compiler` (or `/plugin`) | All 10 slash-command skills, workspace rule, opt-in hooks, and 3D WebGL Graph side pane |
| **Gemini CLI** | `gemini extensions install https://github.com/GoogleCloudPlatform/knowledge-compiler` (or `kc-install-plugin --agents gemini`) | All 10 `SKILL.md` bundles + `rules/AGENTS.md` context |
| **Cursor, Copilot, Codex &amp; OpenCode** | `npx skills add GoogleCloudPlatform/knowledge-compiler -g` (or `kc-install-plugin --agents cursor`) | All 10 `SKILL.md` workflows in `~/.agents/skills/` + optional `vault-*` CLI |
| **Claude Code** | `npx skills add GoogleCloudPlatform/knowledge-compiler -g -a claude-code` (or `kc-install-plugin --agents claude`) | All 10 portable `SKILL.md` bundles in `~/.claude/skills/` |
| **Hermes Agent** | `npx skills add GoogleCloudPlatform/knowledge-compiler -g -a hermes-agent` (or `hermes skills tap add` + `hermes skills install .../skills/<name>`) | All 10 portable `SKILL.md` bundles in `~/.hermes/skills/` |
| **OpenClaw** | `npx skills add GoogleCloudPlatform/knowledge-compiler -g -a openclaw` (or `kc-install-plugin --agents openclaw`) | All 10 portable `SKILL.md` bundles in `~/.openclaw/skills/` (or `~/.agents/skills/`) |
| **Standalone CLI &amp; CI Pipelines** | `python3 -m pip install -e ".[extract]"` (+ `kc-install-plugin --agents all`) | Deterministic `vault-lint --strict --json`, `vault-query`, `vault-correct`, `vault-graph --export`, and universal skill sync |
<!-- mdformat on -->

</details>

---

## Reproducible Graph Benchmarks

Run `make eval` (or `vault-eval`) to reproduce our clean-room 4-arm ablation over `examples/starter-vault/` (`36` retrieval queries + `16` duplicate checks + `100`/`500`-node synthetic scale stress, zero API keys required) and optional live `gemini-3.8-flash` end-to-end QA (`--llm-eval`). All offline and live QA numbers below are measured on `v1.4.7`.

<!-- mdformat off -->
| Arm | Recall@1 | MRR | Multi-Hop@5 | Deprecation Win | Epistemic Discovery | Fact Cov@3 | Live `gemini-3.8-flash` Fact Recall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `closed_book` *(no vault)* | — | — | — | — | — | — | 0.0% |
| `raw-only-bm25` (`raw/`) | — | — | — | — | — | 75.3% | 54.3% |
| `flat-markdown-bm25` (`wiki/`) | 61.3% | 0.780 | 70.0% | 60.0% | 0.0% | 95.2% | — |
| `kc-bm25` (`vault-query`) | **93.5%** | **0.960** | 90.0% | 93.3% | 0.0% | 96.8% | 79.6% (`100%` valid cites) |
| `kc-graph-hybrid` (`--expand-hops 1`) | 90.3% | 0.952 | **100.0%** | **100.0%** | **100.0%** | **96.8%** | **82.8%** (`100%` valid cites) |
<!-- mdformat on -->

- **Duplicate Guard (`--check-duplicate`):** `100.0%` Precision, `100.0%` Recall, `100.0%` F1 (`16` cases).
- **Token Reduction:** `95.2%` progressive index reduction on `examples/starter-vault/`, scaling to `97.0%` (`100` notes) and `99.4%` (`500` notes) with `0` OKF v0.3 strict errors.
- See [`docs/benchmarks.md`](docs/benchmarks.md) for full methodology, latency tables, honest lexical abstention caveats (`20%` lexical vs. `100%` end-to-end LLM abstention), and exact commands.

---

## Optional Opt-In MCP Server

Installing the base **Knowledge Compiler** plugin registers **zero** MCP servers automatically. All 10 skills, `vault-*` CLI commands, and the 3D WebGL Graph side pane work completely standalone without an MCP server, preserving local-first offline defaults and avoiding enterprise MCP allowlist prompts.

When you want to expose vault tools to external MCP clients or host a shared, client-isolated team deployment in your own Google Cloud project, choose either **Agent Plugins 1.0.0 (`mcp.schema.json`)** opt-in template under [`deploy/cloudrun-mcp/`](deploy/cloudrun-mcp/README.md):

<!-- mdformat off -->
| Deployment Mode | Enabled By Default? | Transport & Runtime | Best For |
| :--- | :---: | :--- | :--- |
| **Standalone Plugin & CLI** | **Yes (Default)** | Local `SKILL.md` + `vault-*` CLI + loopback WebGL side pane | Individual engineers wanting zero background MCP processes and 100% offline local Markdown vaults. |
| **Opt-In Local `stdio` MCP** | Opt-in ([`mcp.local.json`](deploy/cloudrun-mcp/mcp.local.json)) | Local `stdio` (`scripts/mcp_stdio.py`, zero external dependencies) | Connecting MCP-native desktop clients locally over stdin/stdout with zero network calls. |
| **Opt-In Self-Hosted Cloud Run MCP** | Opt-in ([`mcp.remote.json`](deploy/cloudrun-mcp/mcp.remote.json)) | Cloud Run `streamable-http` (`POST /mcp`) + versioned GCS Managed Folders | Teams deploying a client-isolated, IAM / OIDC JWT / Google OAuth 2.0 / IAP authenticated MCP endpoint inside their own GCP project. |
<!-- mdformat on -->

<details>
<summary><strong>MCP tools, Interactive MCP Apps (SEP-1865) &amp; optional async compiler worker</strong></summary>

- **Identical 5-tool read-only contract**: Both local `stdio` and Cloud Run expose `kc_list_notes`, `kc_query_vault`, `kc_read_note`, `kc_lint_vault`, and `kc_get_graph_summary`, keeping workflows portable from local testing to team Cloud Run deployments.
- **Two-way Interactive MCP Apps (`text/html;profile=mcp-app`)**: On Cloud Run, `kc_get_graph_summary` binds to `ui://knowledge-compiler/graph-explorer` with SEP-1865 `ui/initialize`, light/dark host theming, lazy `tools/call -> kc_read_note` inside `connectDomains: []` CSP, and `"Ask in Chat"` (`ui/message`).
- **Opt-in write/capture &amp; async compiler**: Cloud Run also supports opt-in `kc_write_note` (BM25 duplicate guard + deterministic `index.md`/`log.md` CAS bookkeeping), create-only `kc_capture_raw`, and an optional `purpose.md`-driven `google-genai` async compiler worker (`enable_compiler_worker = false` by default).

</details>

[![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://console.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https://github.com/GoogleCloudPlatform/knowledge-compiler&cloudshell_tutorial=deploy/cloudrun-mcp/tutorial.md)

See [`deploy/cloudrun-mcp/README.md`](deploy/cloudrun-mcp/README.md) and [`deploy/cloudrun-mcp/tutorial.md`](deploy/cloudrun-mcp/tutorial.md) for architecture details, Terraform variables, and step-by-step setup.

---

## Local-First Privacy and Offline Proof

- **100% Local Default Operation**: All Markdown notes (`wiki/`, `index.md`, `log.md`), SHA-256 caches (`.ingest_cache.json`), and local WebGL views stay strictly on your filesystem and `127.0.0.1`.
- **Independently Verifiable Offline Test**: Don't take our word for it. Run the bundled socket-blocking release gate, which monkeypatches `socket.socket` to raise on any network attempt across `vault-init`, `vault-lint`, `vault-query`, `vault-correct`, and `vault-graph`:
  ```bash
  python3 -m unittest tests.test_v1_release_gates.TestV1ReleaseGates.test_gate1_offline_plane1_socket_blocked
  ```
- **Explicit User-Initiated Network Calls Only**: Outbound requests happen only when you explicitly pass an HTTP(S) URL to `vault-extract`, run `vault-lint --check-okf-upstream`, run `vault-sync-patterns share --open-pr`, or opt in to Git `origin` sync hooks via `vault-hooks enable`.

<details>
<summary><strong>What This Plugin Installs &amp; Opt-In Lifecycle Hooks (All Disabled by Default)</strong></summary>
<br />

- **10 Agent Skills (`skills/*/SKILL.md`)**: `knowledge-compiler`, `ingest`, `distill-session`, `vault-correct`, `vault-query`, `vault-lint`, `vault-graph`, `vault-share`, `vault-pull`, and `wikiskill`.
- **1 Workspace Rule (`rules/AGENTS.md`)**: Progressive disclosure and OKF v0.3 / v0.2 formatting guidelines.
- **3 Lifecycle Hooks (`hooks.json`, all opt-in / disabled by default)**:
  - `wikiskill-error-recorder` (`PostToolUse`, **disabled by default**): Enable via `vault-hooks enable --hooks wikiskill` to capture redacted local tool failure diagnostics in `$XDG_STATE_HOME/knowledge-compiler/logs/error_traces.jsonl` (defaults to `~/.local/share/knowledge-compiler/logs/error_traces.jsonl`).
  - `vault-session-start` & `vault-stop-hook` (**disabled by default**): Enable via `vault-hooks enable` for users who explicitly back their vault with a Git `origin` remote (with OKF-aware union rebasing for `log.md` and `index.md`).
- **1 Interactive Sidecar (`sidecars/vault_graph`)**: Local loopback 2D/3D WebGL Knowledge Graph server (`127.0.0.1:8765`).
- **Zero Auto-Spawned MCP Servers (Opt-In Templates in `deploy/cloudrun-mcp/`)**: Base installs ship zero root `mcp.json` / `mcp_config.json` files. Teams that want MCP can opt in via Agent Plugins 1.0.0 templates [`deploy/cloudrun-mcp/mcp.local.json`](deploy/cloudrun-mcp/mcp.local.json) (local zero-dependency `stdio` via `scripts/mcp_stdio.py`) or [`deploy/cloudrun-mcp/mcp.remote.json`](deploy/cloudrun-mcp/mcp.remote.json) (self-hosted, tenant-isolated Cloud Run `streamable-http` with Terraform, versioned GCS Managed Folders, `Dockerfile`, `cloudbuild.yaml`, and Cloud Shell [`tutorial.md`](deploy/cloudrun-mcp/tutorial.md)).
- **1 Clean-Room Starter Vault (`examples/starter-vault/`)**: 21-note / 32-file OKF v0.3 reference bundle passing official `validate.py --strict` with zero errors.

</details>

---

## Stability, Troubleshooting, Contributing and Security

- **Troubleshooting**: Run `vault-lint --fix` to repair broken links or escaped table pipes, `vault-lint --fix --migrate-v03` to upgrade an OKF v0.2 vault, or `vault-lint --fix --portable-links` to convert Obsidian `[[wikilinks]]` to standard OKF relative Markdown links. If port `8765` is busy, pass `--port <PORT>` to `vault-graph`.
- **Stability & Compatibility**: See [STABILITY.md](STABILITY.md) for the frozen `1.x` CLI surface (`vault-*`), deterministic exit codes (`0`/`1`/`2`), JSON contract, and OKF v0.3 / v0.2 guarantees.
- **Contributing**: Pull requests are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for CLA, testing (`python3 -m unittest discover -s tests -p "test_*.py" -v`), and Apache-2.0 header guidelines.
- **Feedback & Issues**: Report bugs or request features at [https://github.com/GoogleCloudPlatform/knowledge-compiler/issues](https://github.com/GoogleCloudPlatform/knowledge-compiler/issues).
- **Security**: See [SECURITY.md](SECURITY.md) for vulnerability reporting instructions (`https://g.co/vulnz`).

---

## Release History

### **v1.4.7** (`Latest`)
- **Mixed-Identifier CJK Tokenization & Subdirectory-Scoped 1-Hop Graph Expansion (`scripts/vault_query.py`)**: Fixes `#43` and `#46` (contributed by `@Hughhhhcoder`) by emitting adjacent 2-character CJK/Kana/Hangul bigrams inside mixed-script identifiers (`AI模型`, `GCP東京1`, `推理v2`, `AI모델`) without 2× CamelCase wrapper double-counting, and by forwarding `subdirs` into `_expand_hits_with_graph()` so 1-hop expansion, degree weights, and epistemic alerts stay strictly inside requested subdirectories (excluding sibling-prefix folders such as `wiki/concepts_archive/`).
- **Graph Path Resolution, Multiline Inline-Code Protection & Subfolder Pattern Sync (`scripts/vault_graph.py`, `scripts/vault_correct.py`, `scripts/sync_patterns.py`)**: Fixes `#48` and `#51` (`@Hughhhhcoder`) so relative Markdown links resolve strictly by vault path rather than falling back to unrelated basename matches in other folders and `vault-correct` reuses `vault_lint._mask_inline_code_spans()` to preserve inline code spans across soft line breaks; fixes `#50` (`@ZainnQureshii`) so `vault-sync-patterns pull` recursively pulls shared patterns stored in subfolders while skipping hidden directories, symlinks, and colliding local paths (`refused_files`).
- **Stdlib XLSX Blank-Cell Alignment, Abstention-Only Eval, Benchmark Docs & Security Maintenance (`scripts/extract_source.py`, `scripts/vault_eval.py`, `scripts/vault_graph.py`, `docs/benchmarks.md`, `deploy/cloudrun-mcp/requirements-worker.txt`, `pyproject.toml`)**: Fixes `#53` (`@ChinmayShringi`) so the zero-dependency XLSX extractor pads omitted blank cells up to each cell's column reference (capped at 100 columns); fixes `#49` (`@Hughhhhcoder`) so `vault_eval.py` reports `null` ranking metrics instead of crashing on abstention-only suites; resolves `#52` (`@DaveTseng2019`) via `#54` (`@Hughhhhcoder`) refreshing documented Layer A starter-vault retrieval scores and adding a 90% hybrid Recall@1 regression floor; raises `LocalThreadingHTTPServer.request_queue_size` to `64` (`#44`) to avoid BSD/macOS listen-queue resets; and bumps `pypdf>=7.2.0,<8.0.0` (`#45`, resolving `CVE-2026-150312` / `GHSA-vxwm-8m4v-3m2w`).

<details>
<summary><strong>Previous Releases (v1.4.6 &ndash; v1.0.0)</strong></summary>

### **v1.4.6**
- **Reserved OKF `index.md` & `log.md` Guard Across Pattern Sync & Sibling Modules (`scripts/okf.py`, `scripts/sync_patterns.py`, `scripts/federation_provider.py`, `scripts/sanitize_check.py`, `scripts/vault_correct.py`, `scripts/vault_query.py`, `scripts/vault_lint.py`, `deploy/cloudrun-mcp/storage_backend.py`)**: Resolves `#39` (reported by `@Almusweb`) and builds on `#40` (contributed by `@inchang-ing`) by centralizing `okf.RESERVED_BUNDLE_FILENAMES` and `okf.is_reserved_bundle_file()` across every pattern transfer, audit, entity discovery, federation, sanitization, and lint/query/correction walk so reserved OKF v0.3 §3.1 metadata files (`index.md`, `log.md`) at root or nested sub-index paths are never flagged, overwritten, or transferred as shareable patterns.
- **OKF v0.3 `sanitize-check` & `starter-vault` Sharing Parity (`scripts/sanitize_check.py`, `scripts/sync_patterns.py`)**: Updates `sanitize_check.py` to accept OKF v0.3 `generated: { by, at }` provenance alongside legacy `created`/`updated` timestamps (`0` violations on `examples/starter-vault`), expands `PUBLIC_TECH_ENTITIES` for standard GCP services shipped in `examples/starter-vault/wiki/entities/`, and allowlists explicit synthetic placeholder IAM domains (`my-project.iam`, `example-project.iam`, `your-project.iam`, `project-id.iam`) so all 11 starter-vault concepts and patterns share cleanly.
- **Windows & macOS Production Fixes + Full 3-OS CI Matrix (`scripts/vault_graph.py`, `scripts/analyze_trace.py`, `scripts/install_plugin.py`, `scripts/okf.py`, `.github/workflows/ci.yml`)**:
  - **Windows**: Configures UTF-8 stdout/stderr (`okf.configure_utf8_stdio()`) across CLI entrypoints to prevent `cp1252` `UnicodeEncodeError` when stdout is redirected without `PYTHONUTF8=1`, fixes Windows 8.3 short-path NTFS junction resolution in `install_plugin.py`, guards `Path.home()` when `USERPROFILE` is unset, and skips `*.egg-info` build artifacts in compliance scans.
  - **macOS**: Eliminates 5–15s blocking `socket.getfqdn()` mDNS stalls on every local WebGL Graph HTTP request and server bind (`LocalThreadingHTTPServer` + loopback fast-path with `socket.gethostname()`), sends `Content-Length` + `Connection: close` on pre-body `POST` rejections to prevent BSD TCP `RST` (`Errno 54`), and allows macOS OS-level root symlinks (`/var`, `/tmp`, `/etc` -> `/private/*`) in `analyze_trace._resolve_proposal_dir()` while continuing to reject all user/workspace symlinks.
  - **CI**: Expands `.github/workflows/ci.yml` to run the full Compliance Gate, Skill Baseline Gate, and hermetic unit test suite on `ubuntu-latest`, `macos-latest`, and `windows-latest` on every PR and push.

### **v1.4.5**
- **Universal Multi-Agent Packaging & Cross-Agent Installer (`gemini-extension.json`, `scripts/install_plugin.py`, `skills/*/SKILL.md`)**: Fixes `kc-install-plugin` to target `~/.gemini/config/plugins/knowledge-compiler` (replacing the stale `~/.agent/plugins` path), ships native `gemini-extension.json` alongside root `plugin.json` and open `skills/` (`agentskills.io`), adds cross-agent script-resolution guidance to exported `SKILL.md` workflows, and upgrades `kc-install-plugin` (`--agents auto|all|none|<list>`) to auto-detect and symlink portable skills across Antigravity, Gemini CLI, Claude Code (`~/.claude/skills/`), Cursor, GitHub Copilot, OpenAI Codex, OpenCode (`~/.agents/skills/`), Hermes Agent (`~/.hermes/skills/`), and OpenClaw (`~/.openclaw/skills/`) with Windows NTFS junction / copy fallback and live/dangling symlink & junction non-clobber protection.
- **Installed-Plugin `vault-hooks` Resolution (`scripts/vault_hooks.py`)**: Updates `resolve_plugin_dir()` to prefer an installed non-symlink `~/.gemini/config/plugins/knowledge-compiler` directory (containing `hooks.json` or `plugin.json`) before falling back to the repository checkout, so running `vault-hooks enable` from a Git clone activates hooks in the live plugin without dirtying tracked repo files.
- **Multi-Agent Quick Start & GitHub Pages Polish (`README.md`, `docs/index.html`)**: Keeps 1-command Antigravity install (`agy plugin install`) prominent as Option 1 / Tab 1, adds native install commands and per-agent 1-click Copy rows on GitHub Pages covering Gemini CLI, Cursor, Copilot, Codex, OpenCode, Claude Code, Hermes Agent, and OpenClaw, and uses PEP 508 URL syntax for optional CLI installs.

### **v1.4.4**
- **OKF v0.3 §9 Newest-First `log.md` Conformance (`scripts/okf.py`, `scripts/sync_patterns.py`, `scripts/vault_correct.py`, `scripts/vault_lint.py`, `deploy/cloudrun-mcp/mcp_server.py`)**: Fixes `#24` by introducing a shared canonical `okf.prepend_log_entry()` helper (reusing same-day `## YYYY-MM-DD` headings with trailing-whitespace and blank-line tolerance, skipping CommonMark variable-length code fences, and preserving UTF-8 BOM, CRLF, and optional legacy frontmatter) and routing `vault-sync-patterns share`/`pull`, `vault-correct --apply`, `vault-lint --apply-manifest`, and the Cloud Run MCP server through it so multi-day operations always pass `vault-lint --strict` (while preserving legacy `OKF v0.2` behavior on v0.2 vaults).
- **OKF v0.3 Verification Invalidation & `%20` Stale-Synthesis Detection (`scripts/okf.py`, `scripts/vault_correct.py`, `scripts/vault_lint.py`, `skills/vault-correct/SKILL.md`)**: Adds `okf.bump_generated_at_in_yaml()` (supporting block, inline flow, missing, and null `generated:` mappings) so `vault-correct --apply` bumps `generated.at` in place to UTC RFC 3339 (with a same-second collision guard against `verified[].at`) without appending bare `updated:`, ensuring edited `human-reviewed` notes surface in `stale_verification_notes`; updates `vault_lint._detect_stale_syntheses()` to decode RFC 3986 `%20`-encoded relative Markdown links and fall back to `generated.at`.
- **Skill Prompts, Protocol Docs & Guard Tests Aligned to OKF v0.3 `log.md` (`skills/**/SKILL.md`, `skills/ingest/references/compiler_protocol.md`, `tests/test_skill_log_format.py`)**: Updates all agent-facing skill instructions and protocol docs to prepend `- **<op>** | ...` bullets under today's newest-first `## YYYY-MM-DD` heading (qualifying legacy `## [YYYY-MM-DD]` strictly as v0.2 fallback) and adds `tests/test_skill_log_format.py` to prevent future drift (`#27`).
- **Regression Tests & CI Maintenance (`tests/`, `.github/workflows/ci.yml`)**: Adds multi-day `share`/`pull`, `vault-correct`, `vault-lint`, skill log format, and Cloud Run MCP delegation tests (verified both with PyYAML and pure-stdlib fallback) and bumps `astral-sh/setup-uv` to `v10.4.2` (`#23`).

### **v1.4.3**
- **Reproducible Two-Layer Knowledge Graph Benchmark Harness (`scripts/vault_eval.py`, `benchmarks/starter_vault_eval.json`, `docs/benchmarks.md`, `make eval`)**: Adds a zero-dependency Layer A offline benchmark (`36` retrieval cases across single-hop, multi-hop, superseded/deprecated traps, contradiction discovery, and out-of-scope negatives + `16` duplicate-detection cases + deterministic `100`/`500`-node synthetic OKF v0.3 scale stress) with CI regression exit gates (`--fail-below-*`) and fail-closed personal-vault air-gap checks, plus an opt-in Layer B live `gemini-3.8-flash` end-to-end QA ablation (`--llm-eval`) demonstrating `82.8%` Fact Recall vs. `54.3%` raw-only and `0.0%` closed-book, `100.0%` valid citations (`0.0%` hallucinated paths), and `100.0%` out-of-scope abstention.
- **Opt-In 1-Hop Typed Epistemic Graph Expansion (`scripts/vault_query.py`, `scripts/mcp_stdio.py`, `deploy/cloudrun-mcp/mcp_server.py`)**: Adds backward-compatible `--expand-hops 1` (default `0`) to `vault-query` and `kc_query_vault` across local `stdio` and Cloud Run MCP, traversing `SUPERSEDES`, `CONTRADICTS`, `CORROBORATES`, `EXTENDS`, and `COMPLEMENTS` edges to promote active replacements over `deprecated` traps (`93.3%` -> `100.0%` Deprecation Win Rate), lift starter-vault Recall@1 (`90.3%` -> `96.8%`) and MRR (`0.944` -> `0.984`), and attach structured `epistemic_alerts`.

### **v1.4.2**
- **Two-Way Interactive MCP Apps Bridge & Host Light/Dark Theming (`scripts/vault_graph.py`, `deploy/cloudrun-mcp/mcp_server.py`)**: Upgrades `ui://knowledge-compiler/graph-explorer` to a two-way SEP-1865 MCP App (`ui/initialize`, `ui/notifications/size-changed`, `ui/notifications/host-context-changed`, `ui/notifications/tool-result`) with adaptive light/dark theme tokens (`:root[data-theme="light"]`, theme-aware WebGL/Canvas2D clear colors and HUD pills, plus manual toggle), lazy on-demand note reading via host `tools/call -> kc_read_note` inside `connectDomains: []` CSP, domain-neutral `"Ask in Chat"` (`ui/message`), and complete MCP tool `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) with `_meta.ui.visibility = ["model", "app"]`.
- **Hardened Write/Capture Workflow & Prompt-Injection Fencing (`deploy/cloudrun-mcp/storage_backend.py`, `deploy/cloudrun-mcp/mcp_server.py`)**: Wraps untrusted `raw/` excerpts and bodies returned by `kc_read_note` and `kc_query_vault` inside `<untrusted-source path="raw/...">` boundaries (`untrusted_source: true`); enhances opt-in `kc_write_note` with BM25 near-duplicate detection (`check_duplicates`, `force_create`), verified caller provenance, and deterministic CAS-protected `index.md` + `log.md` bookkeeping so every write stays `vault_lint` healthy; and adds create-only `kc_capture_raw` (`if_generation_match=0`, `https://`-validated `source_uri`, `source_system`, SHA-256) for cross-connector chat capture into `raw/`.
- **Optional Headless Async GCS Compiler Worker (`deploy/cloudrun-mcp/compiler_worker.py`, `Dockerfile.worker`, `cloudbuild.worker.yaml`, Terraform `enable_compiler_worker`)**: Adds a strictly opt-in (`enable_compiler_worker = false` default) Cloud Run v2 Job powered by the Apache-2.0 `google-genai` SDK (`gemini-3.8-flash` on Vertex AI `location="global"`) steered by each tenant's Layer-0 `purpose.md`, with per-tenant GCS compile locks (`if_generation_match=0` + 15-minute stale-lease recovery), `.eml` + binary pre-extraction, `<untrusted-source>` prompt fencing, deterministic `vault_lint --fix --migrate-v03 --portable-links` + `--strict` gates, and tenant-isolated `kc_start_compile` / `kc_get_compile_status` MCP tools.

### **v1.4.1**
- **Google OAuth 2.0 Access-Token Auth Mode & Cloud Run `invoker_iam_disabled` (`deploy/cloudrun-mcp/`)**: Adds fail-closed `google_oauth` authentication validating `Authorization: Bearer` tokens via `oauth2.googleapis.com/tokeninfo` (with SHA-256 TTL caching, verified email/domain tenant binding, and optional OAuth client ID allowlisting), switches Terraform to native Cloud Run v2 `invoker_iam_disabled` (eliminating `allUsers` IAM bindings under strict organization policies), uses GFE-safe `/health` probes, and closes HTTP/1.1 connections cleanly on pre-body `POST` rejections.
- **Graph Topology Edge Counts, Compact MCP App Iframe Polish & MCP `405` Compliance (`deploy/cloudrun-mcp/mcp_server.py`, `scripts/mcp_stdio.py`, `scripts/vault_graph.py`)**: Fixes `kc_get_graph_summary` to read `edges` and `edge_type_counts` from `build_vault_graph()`, passes `shared/` positionally while isolating disabled shared planes from host directories, returns spec-compliant `405 Method Not Allowed` (`Allow: POST, OPTIONS`) on `GET /mcp`, displays the verified tenant slug as the graph title, and auto-collapses graph sidebars on compact embedded viewports.
- **Day-0 Fresh-Project Deployment Polish (`deploy/cloudrun-mcp/tutorial.md`, `terraform/outputs.tf`, `README.md`)**: Bootstraps Artifact Registry via Terraform before regional `gcloud builds submit`, documents fresh-project Cloud Build SA IAM grants and `gcloud run services proxy` for zero-token-refresh local clients, and formats `mcp_client_config_snippet` cleanly without HTML-escaped angle brackets.

### **v1.4.0**
- **Opt-In Tenant-Isolated Cloud Run MCP Server & Terraform Deployment (`deploy/cloudrun-mcp/`)**: Adds a self-hosted **Model Context Protocol (`2025-06-18`)** Streamable HTTP server (`POST /mcp`, `GET /graph`, `GET /healthz`) backed by versioned Cloud Storage (GCS) Managed Folders (`tenants/<verified_tenant_id>/` + optional read-only `shared/`), fail-closed authentication (`iam_single_tenant`, `oauth_jwt` with asymmetric `RS*`/`ES*`/`EdDSA` verification, and `iap`), strict POSIX path containment, opt-in `kc_write_note` with `if_generation_match` optimistic locking, Terraform modules, `Dockerfile`, `cloudbuild.yaml`, and an interactive Cloud Shell [`tutorial.md`](deploy/cloudrun-mcp/tutorial.md).
- **Zero-Dependency Local `stdio` MCP Server & Opt-In Agent Plugins 1.0.0 Templates (`scripts/mcp_stdio.py`, `deploy/cloudrun-mcp/mcp.local.json`, `deploy/cloudrun-mcp/mcp.remote.json`)**: Ships matching **Agent Plugins 1.0.0 (`mcp.schema.json`)** templates sharing the exact same 5 read-only tool names (`kc_list_notes`, `kc_query_vault`, `kc_read_note`, `kc_lint_vault`, `kc_get_graph_summary`) across local `stdio` and hosted Cloud Run `streamable-http`.
- **Zero-Auto-Spawn Default Guarantee (`tests/test_cloudrun_mcp.py`)**: Installing the base plugin registers **zero** MCP servers automatically so all 10 skills, CLI tools, and the 3D WebGL Graph side pane stay 100% standalone and offline unless you explicitly opt in.

### **v1.3.2**
- **WebGL Graph UI Polish & Direct SVG DOM Cloning (`vault-graph`, `docs/demo.html`)**: Adds clean H1/directory titles for frontmatter-free sub-indexes, styled GitHub callout badges (`[!NOTE]`/`[!WARNING]`/`[!TIP]`), 2-hop visible reach stats, wider 3D orbit spacing, and direct SVG DOM cloning (`cloneNode`) in the Mermaid diagram lightbox.
- **Stdlib HTML Parsing, Linear Tag Matching & Code Quality (`extract_source.py`, `sync_patterns.py`, `vault_graph.py`, `launcher.mjs`)**: Migrates URL HTML text/title extraction to Python's stdlib `html.parser.HTMLParser`, replaces nested-quantifier tag matching with a linear-time parser, canonicalizes local CORS origin handling and path containment checks, omits raw matched tokens from egress diagnostics, and generates synthetic test fixtures dynamically at runtime.
- **Cross-Platform Hook Telemetry Discovery (`analyze_trace.py`, `log_tool_failure.py`, `skills/wikiskill/SKILL.md`)**: Aligns `error_traces.jsonl` discovery with platform-aware `$XDG_STATE_HOME` / `$PLUGIN_DATA` paths and surfaces fuller error snippets in trace proposals.

### **v1.3.1**
- **Cross-Platform Bundled Node.js Sidecar Launcher (`sidecars/vault_graph/launcher.mjs`)**: Runs the interactive 3D WebGL Graph side pane reliably across Windows, macOS, and Linux via Antigravity's bundled Node runtime, probing Python 3.9+ while skipping Windows Store stubs, enforcing `PYTHONUTF8=1` and hidden console windows (`windowsHide: true`), and serving a theme-adaptive setup page with live `POST /api/recheck` when Python is not yet installed.
- **Cross-Platform Opt-In Hooks & 1-Command Antigravity Quick Start (`hooks.json`, `README.md`, `docs/index.html`, `skills/ingest/SKILL.md`)**: Adds `cmd.exe`/`sh` Python fallback chains (`python3 || py -3 || python` with `-X utf8 -B`), promotes `agy plugin install https://github.com/GoogleCloudPlatform/knowledge-compiler` (zero `pip install` needed for core workflows) to Option 1 in Quick Start, and updates `/ingest` to run pure Python 3 stdlib first with `uv --with pypdf` and native `read_file` PDF fallbacks.

### **v1.3.0**
- **Full OKF v0.3 Interoperability (`vault-lint`, `vault-graph`, `vault-init`, `examples/starter-vault/`)**:
  - **Portable Standard Relative Markdown Links (`--portable-links`)**: First-class validation, orphan/index tracking, BM25 excerpt unwrapping, and clickable WebGL Reader navigation for standard RFC 3986 `%20`-encoded relative Markdown links (`[Label](../dir/Note%20Name.md)`) alongside full backward compatibility for Obsidian `[[wikilinks]]`. Adds deterministic `vault-lint --fix --portable-links` conversion and upgrades `examples/starter-vault/` (434 inter-note Markdown links, 0 prose wikilinks) so generic OKF consumers (`okf-consume`, `viz.html`, GitHub, and Obsidian) all see the complete graph.
  - **Unambiguous OKF v0.3 Bundle Root (`.`) & Subdirectory Indexes (§8)**: Reports `"bundle_root": "."` and `"concepts_dir": "wiki"` in `vault-lint`, scaffolds frontmatter-free `wiki/index.md` on `vault-init`, and generates frontmatter-free `wiki/index.md` + `wiki/<subdir>/index.md` progressive-disclosure indexes in `examples/starter-vault/` and `--fix --migrate-v03`.
  - **OKF v0.3 §4.1 Namespaced `x-kc-*` Epistemic Extensions**: Adopts `x-kc-corroborates`, `x-kc-complements`, `x-kc-extends`, `x-kc-contradicts`, and `x-kc-supersedes` as canonical v0.3 frontmatter keys (migrated automatically by `--fix --migrate-v03` while remaining 100% backward-compatible with legacy unprefixed keys). `examples/starter-vault/` passes the official OKF v0.3 `validate.py --strict` with **0 errors, 0 warnings, and 0 info**.

### **v1.2.0**
- **Native Open Knowledge Format (`OKF v0.3`) Support with Full `v0.2` Backward Compatibility**: Upgrades `scripts/okf.py`, `scripts/init_vault.py`, `scripts/vault_lint.py`, `scripts/vault_graph.py`, `scripts/sync_patterns.py`, and `scripts/hooks/auto_sync_vault.py` to conform to the [OKF v0.3 specification](https://github.com/open-knowledge-format/open-knowledge-format):
  - **Root Bundle Metadata & Reserved Files (§8, §9)**: Fresh vaults emit `okf_version: "0.3"` with `title`/`description` in root `index.md` and frontmatter-free `log.md` using newest-first `## YYYY-MM-DD` date headings (with union merge support for both `v0.3` and legacy `v0.2` logs).
  - **Verification Currency & Fail-Closed Staleness (§5.3, §5.5, §11.2)**: `derive_trust_tier()` ignores verifications older than `generated.at` (`stale_verification_notes` tracked in `vault-lint --json`), unparseable `stale_after` fails closed as stale, and `parse_iso_datetime(..., require_offset=True)` enforces RFC 3339 offsets (date-only values map to UTC midnight).
  - **Path Resolution, `superseded_by` Edges, `team:` Actors & Attested Computation (§5.4, §6.2, §7, §10.2–§10.3)**: Supports relative vs leading-`/` bundle-root path resolution with automatic `v0.2` fallback, graphs `superseded_by` as `SUPERSEDES` edges, validates `team:` actors, `usage_window`/`usage_count`, and Attested Computation `parameters`/`executor`/`attester` + `# Computation` fence counts.
  - **One-Command Idempotent Migration (`vault-lint --fix --migrate-v03`)**: Deterministically upgrades existing `OKF v0.2` vaults (`index.md`, `log.md`, sub-`index.md`, and bare bundle-root path fields) to pass official OKF v0.3 validation with zero errors.
- **21-Note OKF v0.3 Starter Vault & First-Run Read-Only Sample Preview (`vault-graph`)**: Ships a clean-room Google Cloud starter vault in `examples/starter-vault/` (lighting up all 7 node categories, all 6 epistemic edge types, 10 inline Mermaid diagrams, and 33 GFM tables), relative `.md` Markdown link graphing (`0` orphans on fresh `vault-init` vaults), a dismissible first-run welcome card, and a 1-click read-only `Sample Vault` / `My Vault` switcher in the WebGL visualizer.

### **v1.1.3**
- **Zero-CDN Inline SVG Mermaid & GFM Table Reader (`vault-graph`)**: Renders Mermaid `flowchart`/`graph` (nested subgraphs, sibling grids, labeled solid/dashed/thick/bidirectional edges), `sequenceDiagram`, and `pie` charts inline as CSP-safe SVG 1.1 with a full-screen lightbox (`Expand`) plus GFM Markdown tables inside the WebGL Reader drawer, alongside hardened desktop sidecar gateway and Linux VM forwarding.
- **Opt-In Lifecycle Hook Manager (`vault-hooks`) & Upgrade Preservation**: Adds `scripts/vault_hooks.py` (`status`, `enable`, `disable`) handling both writable plugin directories and read-only (`EROFS`) Marketplace mounts via non-colliding `kc-user-*` entries in user config, while `install_plugin.py` preserves existing `"enabled"` booleans across upgrades.
- **`/wikiskill` Graduated to `Stable` (`vault-wikiskill-eval` & `vault-analyze-trace --propose`)**: Adds deterministic offline Asymmetric Rollback Evaluation (`scripts/wikiskill_eval.py`) with SHA-256 CAS updates strictly limited to `wiki/skill-impact.md`, plus redacted out-of-vault proposal clustering (`0700`/`0600`) in `scripts/analyze_trace.py`.
- **Graph Intelligence (`vault-lint` & `vault-graph`)**: Adds synthesis drift detection (`stale_syntheses`, `--strict-drift`), plain-text unlinked mention scanning (`--mentions`), two-phase CAS entity/concept deduplication (`--dedup-manifest` / `--apply-manifest`), one-command isolated worktree pattern PRs (`vault-sync-patterns share --open-pr`), and lazy `/api/note` markdown loading in `vault_graph.py`.
- **Open Source Compliance CI Gate (`tests/test_oss_cross_compliance.py`)**: Enforces Apache-2.0 headers, UTF-8/LF endings, clean-room disclaimers, and zero secret/sensitive tokens on every CI run.

### **v1.0.0**
- **`1.x` Stability & Unified `vault-*` CLI Contract ([STABILITY.md](STABILITY.md))**: Standardizes `vault-init`, `vault-extract`, `vault-lint`, `vault-correct`, `vault-query`, `vault-graph`, `vault-sync-patterns`, `vault-sanitize-check`, and `kc-install-plugin` with deterministic exit codes (`0`/`1`/`2`).
- **Zero-Dependency In-Memory BM25 Retrieval & Incremental Graph Cache**: Adds `vault-query` (`scripts/vault_query.py`) with identifier splitting, CJK bigrams, duplicate check (`--check-duplicate`), and raw fence isolation (`--include-raw`), plus `(mtime_ns, ctime_ns, size)` incremental caching in `vault-graph`.
- **Pluggable Federation Architecture**: `FederationProvider` interface (`scripts/federation_provider.py`) supporting `LocalGitPatternProvider` for a Git-backed shared patterns repository.
- **Marketplace Native Packaging**: Top-level `plugin.json`, `hooks.json`, `skills/`, `rules/`, and `sidecars/vault_graph` ready for one-click installation.
- **Zero-Dependency OOXML Extraction**: Pure-Python stdlib XML/ZIP fallback extractors for `.pptx`, `.docx`, and `.xlsx` alongside `pypdf` and `python-pptx`.

</details>

---

## Disclaimer

This is not an officially supported Google product. Eligibility for the [Google Open Source Software Vulnerability Rewards Program](https://bughunters.google.com/open-source-security) is determined by the Google OSS VRP Rules.

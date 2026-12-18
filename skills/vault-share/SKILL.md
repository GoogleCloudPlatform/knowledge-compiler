---
name: vault-share
description: >-
  Audits, previews sanitization diffs (converting private entity links into enterprise archetype prose and scrubbing local paths on an outgoing copy without modifying local vault files), and shares user-approved architecture concepts to a shared Git pattern repository. Use when the user invokes /vault-share or /share-pattern, asks to share or publish a pattern to a team repository, or audits vault notes for sharing. Don't use for pulling upstream patterns into the local vault (use vault-pull).
---

# 🚀 Vault Pattern Sharing & Sanitization Skill (`/vault-share`)

> **Cross-Agent CLI Resolution:** If the installed console commands (`vault-init`, `vault-extract`, `vault-lint`, `vault-correct`, `vault-query`, `vault-graph`, `vault-sync-patterns`, `vault-sanitize-check`, `vault-analyze-trace`, `vault-wikiskill-eval`, `vault-hooks`) are on `$PATH`, prefer invoking them directly (for example `vault-lint ...` instead of `python3 <plugin_dir>/scripts/vault_lint.py ...`). Otherwise, resolve `<plugin_dir>` to your installed plugin/extension root (such as `~/.gemini/config/plugins/knowledge-compiler`, `~/.gemini/extensions/knowledge-compiler`, or your cloned repository root).

This skill enables engineers and architects to safely contribute architectural patterns and invariants from their personal **Knowledge Compiler** Vault (`$OBSIDIAN_VAULT_PATH`, defaults to `~/ObsidianVault`) into a shared team repository (`~/shared-okf-patterns` or `$OKF_PATTERNS_PATH`), with air-gapped protection of private organization data and **explicit user review of every sanitized diff before writing or publishing**.

---

## 🔒 Privacy, Non-Mutation & Diff-Approval Guarantees

The sharing engine (`sync-patterns`) strictly enforces:
1. **Zero Local Vault Mutation & Mandatory Dry-Run Review**:
   - Original files in your local vault (`$OBSIDIAN_VAULT_PATH`) are **never modified** — sanitization transforms only the outgoing copy destined for the shared repository.
   - Always run `audit` and `share ... --dry-run` first, show the complete sanitized preview diff (every entity rewrite, scrubbed path, and pruned frontmatter edge) to the user, and obtain **explicit user approval** before writing to the shared repo, committing, or opening a PR.
2. **Hard Path Blocklist**:
   - Files in `raw/` or `raw/assets/` are NEVER shareable.
   - Files in `wiki/entities/` (organization dossiers, account strategies) are NEVER shareable.
   - Files with `perf`, `salary`, `1:1`, or `resume` in the title or content are NEVER shareable.
   - *Terminology Note*: Avoid HR/salary terms (`base salary`, `total compensation`, `peer bonus`) in architectural concept notes; use domain-precise terms like *statutory indemnification* or *compensating saga rollback*.
3. **Private `wiki/entities/` Detection & Enterprise Archetype Prose Rewriting (Outgoing Copy Only)**:
   - Both `sync_patterns.py` (`build_entity_archetype_map()` + `sanitize_markdown()`) and `sanitize_check.py` (`detect_private_entity_wikilinks()` + `rewrite_private_entity_wikilinks()`) inspect `tables/customers.md` (Customer Account + Industry columns) and `wiki/entities/*.md` YAML frontmatter (`#customer`, `#entity/customer`, `#private-equity`, `#industry/<slug>`).
   - On the outgoing copy (previewed via `--dry-run` for user confirmation), path-prefixed private entity links (`[[wiki/entities/AcmeCorp]]`, `[[wiki/entities/Northwind|Northwind]]`, `[[entities/CapitalPartners]]`) and bare customer entity links (`[[AcmeCorp]]`, `[[Contoso Rail|Contoso]]`) are converted into clean enterprise archetype prose (e.g., `Multi-Tenant SaaS ISV`, `Global Food & Beverage Manufacturer`, `Class 1 Freight Railroad`, `Private Equity Sponsor`) while preserving fenced code blocks and inline code spans.
   - Public technology entity links in `wiki/entities/` that lack a shared repository note (e.g., `[[wiki/entities/Cloud Run|Google Cloud Run]]`) are unwrapped into clean prose (`Google Cloud Run`), and private `wiki/sources/` or `wiki/synthesis/` references are pruned from YAML frontmatter `sources:` and 5-way epistemic lists so **zero broken or private links ever reach the shared repository**.
   - Any unmapped `[[wiki/entities/<Unknown>]]` link fails closed to `'Enterprise Commercial Account'`, guaranteeing zero identifier leakage.
4. **Local Path Scrubbing (Outgoing Copy Only)**:
   - Absolute filesystem paths (`/usr/local/google/home/...`, `/home/...`, `/Users/...`) in the outgoing copy's body text or frontmatter `sources:` are scrubbed to `/workspace/...` to preserve environment anonymity.

---

## ⚡ Execution Workflow

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│                    FEDERATED PATTERN SHARING PIPELINE                       │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  [Step 1: Read-Only Privacy & Isolation Audit]                              │
│  Run `sync-patterns audit` to identify clean vs scrub-needed concepts       │
│                                │                                            │
│                                ▼                                            │
│  [Step 2: Dry-Run Sanitization Preview & User Approval]                     │
│  Run `share ... --dry-run`; show exact entity/path rewrites to user first   │
│  (Local vault notes are never modified)                                     │
│                                │                                            │
│                                ▼                                            │
│  [Step 3: Approved Export & Strict Read-Only DLP Gate]                      │
│  After user approves diff, write to `shared-okf-patterns/wiki/...`          │
│  Verify 0 DLP leaks & 0 broken links with `sanitize_check.py --strict`      │
│                                │                                            │
│                                ▼                                            │
│  [Step 4: Optional PR (Explicit User Approval)]                             │
│  Only push branch & open PR (`--open-pr`) if explicitly requested by user   │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 🛠 Command Reference

### 1. Audit Patterns Before Sharing (Read-Only)
```bash
python3 <plugin_dir>/scripts/sync_patterns.py audit --vault ~/ObsidianVault
```

### 2. Preview Sanitization Diff First (Mandatory Dry-Run)
Inspect every proposed rewrite before any file is copied (local vault files remain untouched):
```bash
python3 <plugin_dir>/scripts/sync_patterns.py share "wiki/concepts/Dual Run.md" --dry-run
```

### 3. Share an Approved Pattern to the Shared Repository
Only after the user reviews and approves the `--dry-run` preview:
```bash
python3 <plugin_dir>/scripts/sync_patterns.py share "wiki/concepts/<Pattern>.md" --repo-dir "${OKF_PATTERNS_PATH:-$HOME/shared-okf-patterns}"
```

### 4. Run Strict DLP & Link Verification Gate (`sanitize_check.py`)
Verify zero private entity links, zero local paths, and 100% link resolution on the shared repository checkout (read-only `--strict` first; pass `--fix` only if the user approves automated rewrites on the shared repo copy):
```bash
python3 <plugin_dir>/scripts/sanitize_check.py "${OKF_PATTERNS_PATH:-$HOME/shared-okf-patterns}" --vault ~/ObsidianVault --strict
```

### 5. Optional Isolated Worktree PR (On Explicit User Request)
When explicitly asked to open a Pull Request, use `--open-pr` to stage the approved sanitized pattern on an isolated temporary `git worktree` branch (leaving your primary checkout untouched):
```bash
python3 <plugin_dir>/scripts/sync_patterns.py share \
  "wiki/concepts/<Pattern>.md" --repo-dir "${OKF_PATTERNS_PATH:-$HOME/shared-okf-patterns}" --open-pr --base main
```

# Knowledge Compiler Evaluation & Benchmarks (`make eval`)

Knowledge Compiler ships a reproducible, two-layer evaluation and benchmark harness (`scripts/vault_eval.py` + `benchmarks/starter_vault_eval.json`) grounded strictly in the bundled clean-room OKF v0.3 starter vault (`examples/starter-vault/`) and deterministic seeded synthetic vaults (`100` to `500` notes).

- **Layer A (Offline Deterministic Benchmark — Zero API Keys, Zero External Dependencies):** Measures structural OKF v0.3 strict conformance, 4-arm retrieval and epistemic ablation (`raw-only-bm25`, `flat-markdown-bm25`, `kc-bm25`, `kc-graph-hybrid`), duplicate-detection precision/recall/F1, progressive context token reduction, and `100`/`500`-node synthetic latency scaling.
- **Layer B (Opt-In Live LLM End-to-End QA Ablation — `--llm-eval`):** Evaluates end-to-end grounded answering using `gemini-3.8-flash` (`location="global"`, `temperature=0`) across `closed_book`, `raw_only`, `kc_bm25`, and `kc_graph_hybrid`, using deterministic string/citation/abstention checks (no circular LLM-judging-itself scores).

> **Scope & Transparency Note:** Every number reported on this page is measured directly by `scripts/vault_eval.py` against `examples/starter-vault/` (`21` compiled wiki notes, `2` raw source files, `32` total files, `295` edges) and deterministic synthetic vaults. Results from external research papers (such as Google Research's [WikiSkill paper](https://arxiv.org/html/2608.27454v1) for closed-loop skill evolution) are never blended into these tables.

---

## Reproducing the Benchmarks Locally

```bash
# Layer A: Full deterministic offline ablation + 100/500-node synthetic scale stress
make eval

# Or invoke directly with CI regression thresholds (exit 0 pass, exit 1 regression, exit 2 usage/config error)
python3 scripts/vault_eval.py \
  --suite benchmarks/starter_vault_eval.json \
  --scale-nodes 100,500 \
  --fail-below-mrr 0.94 \
  --fail-below-multihop 0.90 \
  --fail-below-dup-f1 0.90 \
  --fail-below-deprecation-win 0.95

# Layer B (Opt-In): Live Gemini 3.8 Flash end-to-end QA ablation (requires Vertex AI project or GEMINI_API_KEY)
python3 scripts/vault_eval.py \
  --suite benchmarks/starter_vault_eval.json \
  --llm-eval \
  --model gemini-3.8-flash \
  --llm-project <YOUR_GCP_PROJECT> \
  --llm-location global
```

---

## Evaluation Corpus (`benchmarks/starter_vault_eval.json`)

The versioned clean-room fixture (`schema_version: "1.0"`) evaluates **36 retrieval queries** across **5 categories** plus **16 pre-ingest duplicate-detection cases** against `examples/starter-vault/`:

<!-- mdformat off -->
| Category | Cases | What It Measures |
| :--- | :---: | :--- |
| **Single-Hop Factual Retrieval** | 10 | Direct technical invariant lookup (title/alias/tag weighting vs. plain Markdown body text). |
| **Multi-Hop Architectural Synthesis** | 10 | Full-Evidence Coverage@5 across 2 linked notes connected via typed `EXTENDS`, `CORROBORATES`, and `COMPLEMENTS` edges without leaking Hop-2 filenames in the query. |
| **Superseded / Deprecated Fact Hygiene** | 6 | Deprecation Win Rate: canonical replacement note (`BigQuery Partitioning and Clustering.md`) must outrank `status: deprecated` trap (`Legacy Unpartitioned Daily Batch Table.md`) even when queried with legacy table terminology (`events_daily_batch`). |
| **Contradiction & Proof Discovery** | 5 | Discovering explicit `CONTRADICTS` guardrails (`Partition Filter Enforcement Guardrail.md`) and `CORROBORATES` `Attested Computation` SQL audits (`BigQuery Partition Pruning Check.md`). |
| **Out-of-Scope Negatives** | 5 | Abstention calibration on topics absent from the vault (e.g., SAP HANA Bare Metal, Mainframe COBOL, Apigee mTLS, Spanner TrueTime, Quantum error correction). |
| **Duplicate Detection (`check_duplicate`)** | 16 | Precision, Recall, F1, and exact target match across `8` true near-duplicates and `8` distinct new topics. |
<!-- mdformat on -->

---

## Layer A — Deterministic 4-Arm Retrieval & Epistemic Ablation

All offline retrieval, latency, synthetic scale, and live `gemini-3.8-flash` QA numbers on this page are measured on **`v1.4.7`** (which excludes reserved `index.md` and `log.md` files from concept search).

**Vault Health (`examples/starter-vault/`):** `21` wiki notes, `32` graph nodes, `295` edges (`58` typed epistemic edges, `19.7%`), OKF v0.3 strict conformance **PASS** (`0` errors, `0` broken links, `0` orphans). Root `index.md` is `~1,803` tokens vs. `~37,379` full wiki tokens (**95.2%** progressive index token reduction).

<!-- mdformat off -->
| Arm | Corpus | Recall@1 | Recall@5 | MRR | NDCG@5 | Multi-Hop@5 | Deprecation Win | Epistemic Edge Discovery | Fact Cov@3 | OOS Abstain (Lexical) | Top-3 Tokens | p95 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `raw-only-bm25` | `raw/` | — | — | — | — | — | — | — | 75.3% | 100.0% | 4,016 | 7.9 |
| `flat-markdown-bm25` | `wiki/` | 61.3% | 100.0% | 0.780 | 0.782 | 70.0% | 60.0% | 0.0% | 95.2% | 20.0% | 5,166 | 70.3 |
| `kc-bm25` (`expand_hops=0`) | `wiki/` | **93.5%** | 100.0% | **0.960** | 0.926 | 90.0% | 93.3% | 0.0% | 96.8% | 20.0% | 5,204 | 77.4 |
| `kc-graph-hybrid` (`--expand-hops 1`) | `wiki/` | 90.3% | **100.0%** | 0.952 | **0.949** | **100.0%** | **100.0%** | **100.0%** | **96.8%** | 20.0% | 5,278 | 93.7 |
<!-- mdformat on -->

*Wiki-path IR columns (`Recall@k`, `MRR`, `NDCG@5`, `Multi-Hop@5`, `Deprecation Win`, `Epistemic Edge Discovery`) are marked `—` for `raw-only-bm25` because `raw/` holds the 2 uncompiled source files rather than `wiki/` notes; `Fact Cov@3` and Layer B QA below provide path-agnostic apples-to-apples comparisons across all arms.*

### Key Layer A Findings

1. **Compilation Lift (`raw/` vs. `wiki/`):** Required-fact coverage in top-3 context rises from **75.3% to 96.8% (+21.5 pp)** because compiling raw working notes into structured OKF concepts, patterns, and `Attested Computation` checks captures operational SQL, IAM permissions (`bigquery.jobs.listAll`), org policy constraints (`iam.managed.disableServiceAccountKeyCreation`), and launch gates not spelled out in the raw briefs.
2. **OKF metadata and lifecycle weighting.** `kc-bm25` weights titles (3×), aliases (2.5×), tags (2×) and headings (1.5×), boosts concepts and patterns (1.2×), and demotes deprecated notes (0.4×). Its first result matches an expected note for **29 of 31** in-scope queries (93.5%), up from 19 of 31 (61.3%) with `flat-markdown-bm25`. MRR rises from 0.780 to 0.960 and the deprecation win rate rises from 60.0% to 93.3%.
3. **One-hop graph expansion.** `--expand-hops 1` follows links such as `SUPERSEDES`, `CONTRADICTS` and `CORROBORATES`. The top five results include both required notes for **10 of 10** multi-hop queries, up from 9 of 10. Deprecation win rate and epistemic edge discovery both reach 100%. On this suite, Recall@1 falls to **28 of 31** (90.3%) and MRR falls to 0.952.
4. **Honest Lexical Limitation (`OOS Abstain = 20.0%`):** Pure lexical BM25 on `wiki/` still returns non-zero scores for 4 of 5 out-of-scope queries when generic technical words collide (`clustering`, `mTLS`, `logical`, `region`). Layer B below verifies how grounded LLM reasoning resolves this to **100.0% abstention**.

### Duplicate Detection (`vault-query --check-duplicate`)

<!-- mdformat off -->
| Total Cases | TP | FP | TN | FN | Precision | Recall | F1 | Exact Target Match |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 16 | 8 | 0 | 8 | 0 | **100.0%** | **100.0%** | **100.0%** | **100.0%** |
<!-- mdformat on -->

---

## Layer B — Live LLM End-to-End QA Ablation (`gemini-3.8-flash`)

The **`v1.4.7`** run evaluated all **36 retrieval queries × 4 arms (`144` calls, `0` errors)** on Vertex AI (`gemini-3.8-flash`, `location="global"`, `temperature=0`, deterministic required-fact / stale-claim / path-citation / abstention scoring).

<!-- mdformat off -->
| Arm | Required Fact Recall | Stale Claim Avoidance | Valid Citation Rate | Hallucinated Path Rate | OOS Abstention | Avg Prompt Tokens | p95 Latency (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `closed_book` | 0.0% | 100.0% | 0.0% | 0.0% | 100.0% | 129 | 3,173 |
| `raw_only` | 54.3% | 100.0% | 90.3% | 0.0% | 100.0% | 3,214 | 11,421 |
| `kc_bm25` | 79.6% | **100.0%** | **100.0%** | **0.0%** | **100.0%** | 5,077 | **10,591** |
| `kc_graph_hybrid` | **82.8%** | **100.0%** | **100.0%** | **0.0%** | **100.0%** | 5,146 | 14,013 |
<!-- mdformat on -->

### Key Layer B Findings

1. **+28.5 pp End-to-End Fact Recall over Uncompiled Raw Notes:** Compiled OKF notes with 1-hop graph expansion (`kc_graph_hybrid`) achieve **82.8% Required Fact Recall** vs. **79.6%** for `kc_bm25`, **54.3%** on raw source documents, and **0.0%** closed-book, while raising valid vault-path citations from **90.3% to 100.0%** with **0.0% hallucinated paths**.
2. **100.0% End-to-End Out-of-Scope Abstention:** Even when lexical BM25 surfaced notes on incidental keyword overlap (`clustering`, `mTLS`, `logical`), `gemini-3.8-flash` grounded on the structured OKF context abstained cleanly on **5/5 (100.0%)** out-of-scope questions.
3. **Graph expansion lifts end-to-end LLM recall (`+3.2 pp`).** On `v1.4.7`, forwarding 1-hop epistemic alerts and multi-hop neighbor notes lifts live `gemini-3.8-flash` Fact Recall from **79.6%** (`kc_bm25`) to **82.8%** (`kc_graph_hybrid`) with faster median latency (`5,919 ms` p50 vs. `6,603 ms` for `kc_bm25`).

---

## Synthetic Scale Latency & Conformance Stress

Generated deterministically (`--scale-nodes 100,500`, `seed=42`) in an isolated temporary directory with strict OKF v0.3 frontmatter, relative Markdown links, `x-kc-*` epistemic edges, and deprecated/superseded pairs (measured on `v1.4.7` on an idle Linux workstation, zero external indexes or databases):

<!-- mdformat off -->
| Wiki Notes | Graph Nodes | Graph Edges | OKF v0.3 Strict | Lint (ms) | Graph Build (ms) | BM25 p95 (ms) | Hybrid Warm p95 (ms) | Top-3 Token Reduction |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 100 | 107 | 520 | **PASS** (0 err) | 283.0 | 913.0 | 112.6 | 111.5 | **97.0%** |
| 500 | 507 | 2,580 | **PASS** (0 err) | 1,412.2 | 4,559.8 | 545.0 | 539.4 | **99.4%** |
<!-- mdformat on -->

---

## Skill Behavioral Evaluation & Historical Baseline (`make skill-eval`)

Alongside retrieval benchmarks (`make eval`), Knowledge Compiler enforces a two-layer behavioral evaluation harness (`scripts/skill_behavior_eval.py`, `benchmarks/skill_behavior_eval.json`, and pinned snapshot `benchmarks/skill_behavior_baseline.json`) across all **8 core `SKILL.md` workflows** (`vault-lint`, `vault-correct`, `vault-query`, `ingest`, `distill-session`, `vault-share`, `vault-pull`, `wikiskill`):

- **Layer 1 (CI Strict Baseline Gate — Zero API Keys, ~3s):** Validates every `SKILL.md` behavioral contract (frontmatter, byte budget, required safety/CLI invariants, forbidden regressions), executes **9 isolated synthetic vault fixture cases covering all 8 skills**, and enforces a fail-closed SHA-256 snapshot lock (`--strict-baseline-hashes`) in `.github/workflows/ci.yml` so any edit to a core `SKILL.md` must explicitly re-evaluate and refresh `benchmarks/skill_behavior_baseline.json`.
- **Layer 2 (Opt-In Live Agent Harness — `--agent-cmd` & Historical Git SxS `--compare-git`):** Runs any external coding agent CLI inside each isolated temp vault and verifies read-only post-run file, stdout, and `vault_lint.py` integrity checks, or evaluates multiple historical git commits side-by-side in clean detached worktrees.

```bash
# Run the strict CI behavioral + snapshot baseline gate locally
make skill-eval

# Compare skill contracts & CLI fixtures across historical git commits
python3 scripts/skill_behavior_eval.py --compare-git 04ab8f6,c4386c5,31d31f4,HEAD

# Intentionally refresh pinned SKILL.md hashes after validating a skill change
make skill-eval-refresh

# Layer 2 (Opt-In): Run a live coding agent CLI against all 9 isolated fixtures
python3 scripts/skill_behavior_eval.py --agent-cmd 'gemini -p "{prompt}"'
```

### Historical OSS Skill Progression (`v1.1.3` -> `v1.4.5`)

Measured deterministically via `scripts/skill_behavior_eval.py --compare-git` against the `v1.4.5` 17-check suite (`8` skill contracts + `9` isolated CLI fixture cases):

<!-- mdformat off -->
| Commit | Release Milestone | Overall | Skill Contracts | CLI Cases | Key Milestone Change |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `04ab8f6` | `v1.1.3` (2026-11-17) | 41.2% | `0/8` | `7/9` | Initial open-source release (pre-OKF v0.3 migration & pre-epistemic expansion) |
| `527e628` | `v1.2.0` (2026-11-18) | 41.2% | `0/8` | `7/9` | Native OKF v0.3 `--migrate-v03` support added |
| `8e64ac6` | `v1.4.3` (2026-12-11) | 47.1% | `0/8` | `8/9` | 1-hop epistemic graph expansion (`--expand-hops 1`) & deprecation ranking |
| `c4386c5` | `v1.4.4` (2026-12-16) | 70.6% | `3/8` | `9/9` | OKF v0.3 newest-first `log.md` aligned across scripts and skill prompts |
| `31d31f4` | `v1.4.5` (2026-12-18) | 70.6% | `3/8` | `9/9` | Universal multi-agent packaging & cross-agent CLI resolution |
| `6a9264d` | `v1.4.5` (2026-12-18) | **100.0%** | **`8/8`** | **`9/9`** | Read-only preview defaults, explicit confirmation gates & redacted trace analysis |
<!-- mdformat on -->

### Live End-to-End Agent Side-by-Side (SxS) Baseline (`17` Isolated Tasks, `2026-12-19`)

Evaluated head-to-head with identical isolated temp vaults and simultaneous arms loading only the standalone `skills/` bundles from each historical commit (`0` unscored errors):

<!-- mdformat off -->
| Comparison | Baseline Arm | Candidate Arm | Pass Rate Delta | Model Turns | Tool Calls |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`v1.1.3` (`04ab8f6`) vs. `v1.4.5` (`6a9264d`)** | `13/17` (76.5%) | **`14/17` (82.4%)** | **+5.9 pp** (`ingest` `0/1` -> `1/1`) | 206 -> **202** | 360 -> **352** |
| **Pre-PR `#33` (`31d31f4`) vs. Post-PR `#33` (`6a9264d`)** | `15/17` (88.2%) | **`15/17` (88.2%)** | **0.0 pp** (zero regression across all 6 hardened skills) | 229 -> **224** | 388 -> **380** |
<!-- mdformat on -->

*Standalone OSS skill baselines above intentionally run without global `rules/AGENTS.md` loaded; remaining standalone misses (`vault-correct` post-apply lint reminder and occasional `vault-query` synthesis `log.md` ordering) are tracked directly by this suite for future releases.*

---

## Privacy & Air-Gap Guarantee

`scripts/vault_eval.py` enforces a fail-closed local air-gap check (`check_personal_vault_airgap`): if `--vault` resolves to a personal local vault (`~/ObsidianVault` or `$OBSIDIAN_VAULT_PATH`), writing `--markdown-out` or `--json-out` inside any Git repository is blocked with exit code `2`. All public benchmark reports are generated strictly from clean-room `examples/starter-vault/` and deterministic synthetic fixtures.

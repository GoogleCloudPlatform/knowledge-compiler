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

**Vault Health (`examples/starter-vault/`):** `21` wiki notes, `32` graph nodes, `295` edges (`58` typed epistemic edges, `19.7%`), OKF v0.3 strict conformance **PASS** (`0` errors, `0` broken links, `0` orphans). Root `index.md` is `~1,803` tokens vs. `~37,379` full wiki tokens (**95.2%** progressive index token reduction).

<!-- mdformat off -->
| Arm | Corpus | Recall@1 | Recall@5 | MRR | NDCG@5 | Multi-Hop@5 | Deprecation Win | Epistemic Edge Discovery | Fact Cov@3 | OOS Abstain (Lexical) | Top-3 Tokens | p95 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `raw-only-bm25` | `raw/` | — | — | — | — | — | — | — | 75.3% | 100.0% | 4,016 | 8.7 |
| `flat-markdown-bm25` | `wiki/` | 61.3% | 100.0% | 0.780 | 0.782 | 70.0% | 60.0% | 0.0% | 95.2% | 20.0% | 5,166 | 71.4 |
| `kc-bm25` (`expand_hops=0`) | `wiki/` | 90.3% | 100.0% | 0.944 | 0.929 | 100.0% | 93.3% | 0.0% | 96.8% | 20.0% | 5,152 | 83.7 |
| `kc-graph-hybrid` (`--expand-hops 1`) | `wiki/` | **96.8%** | **100.0%** | **0.984** | **0.966** | **100.0%** | **100.0%** | **100.0%** | **96.8%** | 20.0% | 5,273 | 102.9 |
<!-- mdformat on -->

*Wiki-path IR columns (`Recall@k`, `MRR`, `NDCG@5`, `Multi-Hop@5`, `Deprecation Win`, `Epistemic Edge Discovery`) are marked `—` for `raw-only-bm25` because `raw/` holds the 2 uncompiled source files rather than `wiki/` notes; `Fact Cov@3` and Layer B QA below provide path-agnostic apples-to-apples comparisons across all arms.*

### Key Layer A Findings

1. **Compilation Lift (`raw/` vs. `wiki/`):** Required-fact coverage in top-3 context rises from **75.3% to 96.8% (+21.5 pp)** because compiling raw working notes into structured OKF concepts, patterns, and `Attested Computation` checks captures operational SQL, IAM permissions (`bigquery.jobs.listAll`), org policy constraints (`iam.managed.disableServiceAccountKeyCreation`), and launch gates not spelled out in the raw briefs.
2. **OKF Metadata & Lifecycle Lift (`flat-markdown-bm25` vs. `kc-bm25`):** Adding OKF frontmatter field weighting (`title 3.0x`, `aliases 2.5x`, `tags 2.0x`, `headings 1.5x`, `concept/pattern 1.2x`) and lifecycle demotion (`deprecated 0.4x`) raises **Recall@1 from 61.3% to 90.3% (+29.0 pp)**, **MRR from 0.780 to 0.944 (+0.164)**, **Multi-Hop@5 from 70.0% to 100.0% (+30.0 pp)**, and **Deprecation Win Rate from 60.0% to 93.3% (+33.3 pp)**.
3. **1-Hop Typed Epistemic Graph Lift (`kc-bm25` vs. `kc-graph-hybrid`):** Opt-in `--expand-hops 1` traversal over `SUPERSEDES`, `CONTRADICTS`, `CORROBORATES`, `EXTENDS`, and `COMPLEMENTS` edges lifts **Recall@1 to 96.8%**, **MRR to 0.984**, **Deprecation Win Rate to 100.0%** (zero deprecated traps outrank their replacement), and **Epistemic Edge Discovery from 0.0% to 100.0%** with ~19 ms p95 overhead.
4. **Honest Lexical Limitation (`OOS Abstain = 20.0%`):** Pure lexical BM25 on `wiki/` still returns non-zero scores for 4 of 5 out-of-scope queries when generic technical words collide (`clustering`, `mTLS`, `logical`, `region`). Layer B below verifies how grounded LLM reasoning resolves this to **100.0% abstention**.

### Duplicate Detection (`vault-query --check-duplicate`)

<!-- mdformat off -->
| Total Cases | TP | FP | TN | FN | Precision | Recall | F1 | Exact Target Match |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 16 | 8 | 0 | 8 | 0 | **100.0%** | **100.0%** | **100.0%** | **100.0%** |
<!-- mdformat on -->

---

## Layer B — Live LLM End-to-End QA Ablation (`gemini-3.8-flash`)

Evaluated live across all **36 retrieval queries × 4 arms (`144` calls)** on Vertex AI (`gemini-3.8-flash`, `location="global"`, `temperature=0`, deterministic required-fact / stale-claim / path-citation / abstention scoring):

<!-- mdformat off -->
| Arm | Required Fact Recall | Stale Claim Avoidance | Valid Citation Rate | Hallucinated Path Rate | OOS Abstention | Avg Prompt Tokens | p95 Latency (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `closed_book` | 0.0% | 100.0% | 0.0% | 0.0% | 100.0% | 129 | 3,484 |
| `raw_only` | 54.3% | 100.0% | 93.5% | 0.0% | 100.0% | 3,214 | 7,965 |
| `kc_bm25` | **82.8%** | **100.0%** | **100.0%** | **0.0%** | **100.0%** | 4,865 | 12,316 |
| `kc_graph_hybrid` | **82.8%** | **100.0%** | **100.0%** | **0.0%** | **100.0%** | 4,985 | **9,994** |
<!-- mdformat on -->

### Key Layer B Findings

1. **+28.5 pp End-to-End Fact Recall over Uncompiled Raw Notes:** Compiled OKF notes (`kc_bm25` and `kc_graph_hybrid`) achieve **82.8% Required Fact Recall** vs. **54.3%** on raw source documents and **0.0%** closed-book, while raising valid vault-path citations from **93.5% to 100.0%** with **0.0% hallucinated paths**.
2. **100.0% End-to-End Out-of-Scope Abstention:** Even when lexical BM25 surfaced notes on incidental keyword overlap (`clustering`, `mTLS`, `logical`), `gemini-3.8-flash` grounded on the structured OKF context abstained cleanly on **5/5 (100.0%)** out-of-scope questions.
3. **Top-3 Parity Between `kc_bm25` and `kc_graph_hybrid` on a 21-Note Vault:** Both compiled arms tie at **82.8% Fact Recall** when the LLM sees Top-3 full notes because both already achieve `96.8%` Top-3 fact coverage on this compact 21-note corpus. `kc_graph_hybrid` differentiates itself on **Rank-1 precision (`96.8%` vs. `90.3%`)**, **100% Deprecation Win Rate**, **100% explicit Epistemic Edge Discovery**, and lower p95 end-to-end latency (**9.99s vs. 12.32s**) when `=== EPISTEMIC GRAPH ALERTS ===` are provided directly in context.

---

## Synthetic Scale Latency & Conformance Stress

Generated deterministically (`--scale-nodes 100,500`, `seed=42`) in an isolated temporary directory with strict OKF v0.3 frontmatter, relative Markdown links, `x-kc-*` epistemic edges, and deprecated/superseded pairs (measured on an idle Linux workstation, zero external indexes or databases):

<!-- mdformat off -->
| Wiki Notes | Graph Nodes | Graph Edges | OKF v0.3 Strict | Lint (ms) | Graph Build (ms) | BM25 p95 (ms) | Hybrid Warm p95 (ms) | Top-3 Token Reduction |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 100 | 107 | 520 | **PASS** (0 err) | 294.3 | 908.8 | 123.1 | 122.9 | **97.0%** |
| 500 | 507 | 2,580 | **PASS** (0 err) | 1,548.5 | 4,597.7 | 585.9 | 610.3 | **99.4%** |
<!-- mdformat on -->

---

## Privacy & Air-Gap Guarantee

`scripts/vault_eval.py` enforces a fail-closed local air-gap check (`check_personal_vault_airgap`): if `--vault` resolves to a personal local vault (`~/ObsidianVault` or `$OBSIDIAN_VAULT_PATH`), writing `--markdown-out` or `--json-out` inside any Git repository is blocked with exit code `2`. All public benchmark reports are generated strictly from clean-room `examples/starter-vault/` and deterministic synthetic fixtures.

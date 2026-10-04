# SPECTRA AI/ML Plane (Filtered Architecture)

Neuro-symbolic AppSec: **deterministic detect + template fix** are authoritative. AI sits beside them for triage, ranking, and explanations—aligned with GitHub Copilot Autofix, Cisco AI Deep SAST, IRIS, and hybrid LLM+SAST research.

## Non-negotiables

1. Deterministic SAST / AST adapters own vulnerability existence and code patches.
2. No auto-merge; humans review ZIP/PR artifacts.
3. Fail-closed: `AI_TRIAGE_ENABLED=false` (default) → upload → scan → fixed ZIP unchanged.
4. Tenant isolation; AI calls audited.
5. Freeform LLM does **not** rewrite production fixes for SQLi / NoSQLi / XSS.

## Industry patterns (filtered in)

| Pattern | Technique | SPECTRA use |
|---------|-----------|-------------|
| SAST then Autofix | Symbolic detect + LLM narrative | Template fix + LLM explain |
| Semgrep + AI triage | Rules + LLM FP/rank | Heuristic/LLM triage on findings |
| IRIS neuro-symbolic | LLM specs + static proof | Future Semgrep rule proposals only |
| Hybrid Deep SAST | Semgrep + optional local LLM | Phase 2 worker Semgrep |

## Analysis plane (roadmap update, 2026-09-14)

The enterprise roadmap reverses the earlier "no custom GNN/CPG" filter. Phase 1 builds the
foundation in `apps/ml-python/spectra_analysis`: tree-sitter parsing for JavaScript/TypeScript,
Python, Java, C#, C/C++, Go and PHP into versioned AST and control-flow graph tables
(`spectra.graph/v1`). Data-flow graphs, a rule-based SAST baseline, the labeled dataset pipeline
and the evaluation harness follow within Phase 1; the GNN + Transformer detector is Phase 2.
Non-negotiable 1 still holds until a later phase replaces it with measured evidence: the
deterministic scanner remains the source of truth for findings.

## Filtered out (v1–v1.5)

- ~~Custom GNN / CPG training~~ (moved to the roadmap above: graph extraction in Phase 1, model in Phase 2)
- Pure LLM-as-SAST
- Freeform LLM code remediates
- Federated learning / exploit-PoC agents

## Layers

```
Ingest → Layer D (Detect) → Layer A1 (Triage) → Findings
Findings → Layer F (Template fix) → Layer A2 (Explain) → ZIP/PR
Findings → Layer V (Verify / rescan)
Shield (later): RF/XGBoost or LSTM on traffic — separate plane
```

| Layer | Package / hook | Authority |
|-------|----------------|-----------|
| D Detect | `scanner.ts`, Semgrep pack | Source of truth |
| A1 Triage | `@aisecurity/ai-triage` | Soft: confidence, likely FP, priority |
| A2 Explain | `@aisecurity/ai-triage` explain | Narrative in `SECURITY_CHANGES.md` |
| A3 Advisory | Future worker classifier | Score only; fail-closed |
| F Fix | `@aisecurity/fix-adapters` | Only patch writer |
| V Verify | `verify.ts` + rescan | `verified_fixed` gate |
| S Shield | `shield-worker` (deferred) | Runtime IP |

## Feature flags

| Env | Default | Effect |
|-----|---------|--------|
| `AI_TRIAGE_ENABLED` | `false` | When false, heuristic triage only (no network LLM) |
| `AI_EXPLAIN_ENABLED` | `false` | When false, changelog stays template-only |
| `AI_PROVIDER` | `null` | `null` \| `openai` \| `ollama` |
| `AI_BASE_URL` | — | OpenAI-compatible or Ollama base URL |
| `AI_API_KEY` | — | Provider key (never logged) |
| `AI_MODEL` | `gpt-4o-mini` | Chat model id |

## Packages

- `@aisecurity/ai-core` — `AiProvider`, config, null/OpenAI/Ollama factories
- `@aisecurity/ai-triage` — heuristic + optional LLM triage, changelog explainer, Python ML client
- `apps/ml-python` — **Python algorithms** (scikit-learn RandomForest + LogisticRegression blend)

## Python algorithms sidecar

Use Python for creating/tuning ML algorithms; keep Node for the SaaS shell.

| Module | Algorithm role |
|--------|----------------|
| scikit-learn `RandomForestClassifier` | Primary advisory TP probability |
| scikit-learn `LogisticRegression` | Blend stabilizer |
| numpy | Feature matrix |
| FastAPI | `/v1/score`, `/v1/train` |

Enable with `AI_PYTHON_ENABLED=true` and `AI_PYTHON_URL=http://127.0.0.1:5001`. See [apps/ml-python/README.md](../../apps/ml-python/README.md).

## Algorithm cheat-sheet

| Concern | Technique | Status |
|---------|-----------|--------|
| Injection/XSS detect | Regex + Semgrep (+ later AST) | Core |
| FP / rank | Heuristic + optional LLM | Phase 1 |
| Fix generation | Template / AST | Core |
| Fix explanation | Optional LLM | Phase 1 |
| CodeBERT-class classifier | Advisory score | Phase 3 |
| AST / CFG extraction | tree-sitter + generic CFG builder (`spectra_analysis`) | Phase 1 (built) |
| GNN / CPG | GNN + Transformer over the graph tables | Phase 2 (planned) |
| Network IDS | RF / XGBoost / LSTM | Shield Phase 4 |

## Plug points

1. After `runSastScan` — triage → `findings.ai_meta_json`
2. `PhaseReviewer` — advisory AI lines in codebase review
3. After `applyFixes` — optional explain section in `SECURITY_CHANGES.md`
4. Worker (later) — Semgrep / heavy LLM offline

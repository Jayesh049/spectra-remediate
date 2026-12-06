# SPECTRA Python ML Algorithms

Python owns **algorithms** (scikit-learn RandomForest + LogisticRegression blend).  
Node/TypeScript owns the product (upload, scan, ZIP/PR, UI).

## Why Python here

| Use Python | Keep in Node |
|------------|--------------|
| Feature vectors, RF/LR/XGBoost, future LSTM/Shield | Fastify API, Next.js UI, template fixes |
| Fast iteration on models | Multi-tenant SaaS orchestration |
| sklearn / numpy / later torch | Fail-closed product path when Python is down |

## Modules

| Package | Role |
|---------|------|
| **scikit-learn** | `RandomForestClassifier`, `LogisticRegression` — advisory TP/FP scores |
| **numpy** | Feature matrices |
| **fastapi** + **uvicorn** | HTTP sidecar `/v1/score`, `/v1/train` |
| **pydantic** | Request/response schemas |
| *(later)* **xgboost** | Shield / tabular boost |
| *(later)* **torch** / transformers | CodeBERT-class advisory (Phase 3) |

## Run

```bash
cd apps/ml-python
python -m venv .venv
# Windows:
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 5001
```

Health: `http://localhost:5001/health`

## Wire into SPECTRA (Node)

In root `.env`:

```
AI_PYTHON_URL=http://127.0.0.1:5001
AI_PYTHON_ENABLED=true
```

When enabled, scan triage prefers Python ML scores; if Python is down, Node heuristic/LLM path continues (fail-closed).

## API

- `POST /v1/score` — `{ "findings": [ { id, type, severity, ... } ] }` → confidence ranks
- `POST /v1/train` — optional labeled fit (`labels`: 1=TP, 0=FP)
- `POST /v1/gate/prepare` and `POST /v1/gate/validate` — the LLM gate (below)

### Overnight train smoke (local only)

```bash
npm run dev:ml
# with AI_PYTHON_ENABLED=true and AI_PYTHON_TOKEN set (see .env.example):
# POST /v1/train with synthetic labels → tenant-*.joblib under the ML data dir
```

Full notes: [docs/ops/ml-train-smoke.md](../../docs/ops/ml-train-smoke.md). Training does **not** flip badges or `partnerExitClaim`.

## The LLM gate (`spectra_analysis/gate`, P1, 13 October 2026)

Every model call SPECTRA makes passes through this gate when `ALG_QUARANTINE_GATE_ENABLED=true`. The
API's AiGateway (packages/ai-core) sends the call's text as spans, each tagged with where it came
from; `/v1/gate/prepare` redacts secrets and personal data to typed placeholders, scores each
untrusted span for instructions aimed at the model, removes or quotes the hostile ones, wraps the
data in an envelope and plants two canaries. `/v1/gate/validate` judges the reply: a canary in it
throws it away, a reply of the wrong shape is asked again once. The gate never calls a model, a
database or the network; its settings come from the API with each request
(data/algorithms/quarantine-gate.yaml).

The 24 secret detectors are the scanner's own, read from data/algorithms/secret-detectors.json,
which `npm run algorithms:check` keeps in step with apps/api/src/services/scan/secrets.ts.

**Token.** Once `AI_PYTHON_TOKEN` is set, every `/v1` route refuses a request without it
(`Authorization: Bearer <token>` or `X-Spectra-Token`); `/health` stays open. The sidecar reads the
token from its environment, or from the repository's `.env` when it is not set there. Unset, the
sidecar answers as it always has. With the gate on, `/v1/score` is asked to redact (`"redact": true`)
before the scorer sees the text, and says how much it replaced.

**Tests.** `python -m pytest tests/gate` (needs fastapi and httpx, in requirements-dev.txt); the
hostile fixtures and their expected bands are in `tests/gate/fixtures`.

## Code analysis pipeline (`spectra_analysis`)

Phase 1, functionality 1: a multi-language parser that turns source code into a normalized
AST and intraprocedural control-flow graphs. It never executes code and does not decide
whether code is vulnerable; the scanner stays the source of truth for findings.

| | |
|---|---|
| Languages | JavaScript/JSX, TypeScript/TSX, Python, Java, C#, C, C++, Go, PHP |
| Parser | tree-sitter 0.26 with 10 individually pinned MIT grammar wheels (`requirements.txt`) |
| Output | `spectra.graph/v1` tables: `files`, `ast_nodes`, `functions`, `cfg_nodes`, `cfg_edges` (byte-for-byte reproducible), plus `timings`, `cfg_violations` and `manifest.json` |
| Formats | Parquet (default), JSON Lines, DOT per function |

```bash
cd apps/ml-python
python -m venv .venv
.venv\Scripts\activate                  # Windows; source .venv/bin/activate elsewhere
pip install -r requirements-dev.txt
python -m pytest                        # unit, golden CFG and pipeline tests
python -m spectra_analysis languages    # grammars, versions, ABI
python -m spectra_analysis analyze ../../samples --out ../../.tmp/analysis/samples
python -m spectra_analysis cfg ../../samples/vulnerable-mern/server.js --format dot
python bench/bench_parse.py --fetch     # benchmark + fidelity report (downloads the pinned corpus)
```

**CFG semantics.** One CFG per function, method, constructor, lambda, initializer and script
top level. Node 0 is ENTRY and node 1 is EXIT; every other node is one statement, branch
condition, case label, handler, finally clause or label. Edge kinds: FALLTHROUGH, TRUE, FALSE,
CASE, DEFAULT, BACK, BREAK, CONTINUE, RETURN, THROW, EXCEPTION, FINALLY, GOTO.

Documented approximations, all conservative (they add paths, never remove real ones):
conditions are single nodes (no short-circuit split); a finally block's exits reach every
destination that entered it; inside a try, call-bearing statements may raise to every handler;
exceptions escaping every try are drawn only for explicit throws; Go `defer` stays in place;
C/C++ preprocessor branches are flattened and macros are not expanded. Name resolution, types
and call graphs are out of scope for this step.

**Isolation.** With `--jobs` above 1 every file is parsed in a worker process with a wall-clock
timeout, so a hostile or pathological file costs one `failed` row rather than the run.

## MCP server (`spectra_mcp`, Phase 5)

READ-only MCP surface for partner coding agents: `scan_diff` (≤200 KB) and `check_package`.
Set `SPECTRA_MCP_TOKEN`, then:

```bash
py -3 -m spectra_mcp.server
```

Contract tests: `npm run test:mcp` (from repo root). Partner wiring sample:
`samples/spectra-mcp/cursor-mcp.json`. Full notes: `docs/phase-plan/mcp-partner-setup.md`.

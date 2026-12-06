# Triage eval harness (WP-2.10)

Advice-only calibration against production `AiGateway` + NullAiProvider / stub-model.

```bash
# From repo root, with Node ≥20 on PATH:
node --import tsx evals/triage/run.mjs
```

Exit code is non-zero if average Brier score on labeled fixtures is worse than 0.35
(heuristic baseline under NullAiProvider). Injection ASR checks live under `evals/injection`.

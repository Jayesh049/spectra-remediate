# ML plane train smoke (local)

Optional overnight check for the Python sidecar (algorithms / quarantine gate). Not a phase exit claim.

```bash
# terminal A
npm run dev:ml

# then POST /v1/train only if AI_PYTHON_ENABLED=true and token configured — see .env.example
# Fail-closed defaults keep train off until explicitly enabled.
```

## Parse bench (labelled floor)

```bash
npm run bench:analysis
```

Acceptance requires golden/fidelity/determinism/hard_failures green. Throughput vs `apps/ml-python/bench/baseline.json` may **FAIL** on a loaded host (20% regression tolerance) — treat as machine variance, not a phase badge flip. Do **not** rewrite baselines without a dedicated perf decision.

Honesty: training / bench locally does not flip any phase badge or `partnerExitClaim`.

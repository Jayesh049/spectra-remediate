# AttackLab (Preview)

Labelled HTTP telemetry fixtures for Phase 3 detector / ROUTE-PULSE evaluation.

- `fixtures/labelled-routes.json` — gold set: benign/spike slices **and** per-ruleId attack cases for `detectEvents` (`rule.sqli_probe`, `xss_probe`, `path_traversal`, `scanner_ua`, `auth_fail`, `auth_burst`).
- Eng proof: `apps/api/test/attacklab-fixtures.test.ts` (`T-A5-PULSE-lab`, `T-A5-ATTACKLAB-detectors`) via `test:algorithms` / `npm run lab:attack`.
- CI also runs `npm run bench:pulse-load` (L1 synthetic). Optional eng L2-local: `PULSE_LOAD_LEVEL=L2 npm run bench:pulse-load`.
- Full AttackLab orchestration + IsolationForest + live ClickHouse **5k eps × 10 min** remain partner/infra exit debt; do **not** flip Phase 3 to **built** on this folder alone.
- Collector wiring: [docs/ops/telemetry-collector-runbook.md](../../docs/ops/telemetry-collector-runbook.md).

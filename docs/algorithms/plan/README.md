# Implementation plan for the ten algorithms

Step 2 of the programme, written 2 October 2026 after the blueprint was approved. Six phases, in order, each ending at a measured gate and at your own try-out, built the way this repository already works: one phase at a time, every step behind a flag, every number from a command.

![Roadmap](diagrams/roadmap.svg)

*Each band is a phase with the algorithms it delivers; the diamond is its gate with the one number that defines it. Dashed boxes are work packages the phase plan already names that this programme builds on the way.*

## The phases

| Phase | Name | Algorithms | Weeks | Where in the phase plan | Page |
| --- | --- | --- | --- | --- | --- |
| P1 | The LLM gate | 06 QUARANTINE-GATE | weeks 1–2 | now · no dependency on open work (corrected 8 October 2026) | [p1.md](p1.md) |
| P2 | Noise reduction | 01 CLEANSE-INFER, 04 VERDICT-MEMORY | weeks 3–5 | Phase 2 · slice B | [p2.md](p2.md) |
| P3 | Reach and exposure | 02 PATHWEAVE, 03 EDGEMAP (static) | weeks 6–9 | Phase 2 · slice C (WP-2.2) | [p3.md](p3.md) |
| P4 | Verified fixes | 05 TWIN-RUN | weeks 10–13 | Phase 2 · slice D (WP-2.6, WP-2.7) · Phase 2 exit gate | [p4.md](p4.md) |
| P5 | Runtime signals | 07 ROUTE-PULSE, 03 EDGEMAP (runtime), 09 TIDEWALL (engine and intel; moved from P1 on 8 October 2026) | weeks 14–19 | Phase 3 (WP-3.4, 3.5, 3.7, 3.9) | [p5.md](p5.md) |
| P6 | Correlation and approved response | 08 CONSTELLATE, 10 SEAL | weeks 20–27 | Phases 4, 5 and 6 (WP-4.2 to 4.8, WP-5.4, WP-6.2, WP-6.6) | [p6.md](p6.md) |

## How every algorithm ships

![Rollout](diagrams/rollout.svg)

| Rule | What it means |
| --- | --- |
| Flag | Every algorithm ships behind an environment flag that defaults to off (ALG_<NAME>_ENABLED=false), the same way the AI plane does. With every flag off, upload → scan → fixed ZIP is byte-for-byte unchanged. |
| Settings | Thresholds live in data/algorithms/<name>.yaml (τ, θ, α, β, weights, half-lives), loaded by apps/api/src/services/algorithms/settings.ts, the way data/risk/risk-v2.yaml is loaded today. Tests pin the values. |
| Fail-closed | A sidecar, store or feed that is unreachable leaves the existing behaviour in place: no reach verdict (unknown), no suggestion, no model call, no block. |
| Files per algorithm | A module, a migration when it keeps state (numbered from 0016, in build order: 0011 to 0015 were taken by other work in October 2026; every number in a phase page is provisional until that phase builds), a test file apps/api/test/alg-<name>.test.ts with fixtures under test/fixtures/algorithms/<name>/, Python tests where the code is Python, a benchmark where a score changes, and a page under docs/algorithms/. |
| Test IDs | T-A<phase>-<ALGO>-<nn>, in the repository’s T-P0-TEN-03 style, so a failure names the phase and the algorithm. One script runs them all: npm run test:algorithms. |
| Vocabulary | IMPLEMENTED – NOT YET VERIFIED until a test or a lab run has executed; WORKING / VERIFIED only after execution; MANUAL VERIFICATION REQUIRED when automation cannot decide. The same words the engine deliverables use. |
| Order | One phase at a time, in order. A phase does not start until the one before it passed its gate and you tried it. Weeks are estimates in the style of the phase documents, not commitments. |

## Test and benchmark matrix

`npm run test:algorithms` runs every `alg-*.test.ts` file; the Python suites run with `python -m pytest` in `apps/ml-python`.

| Algorithm | Phase | Tests | IDs | Benchmark | Gate number |
| --- | --- | --- | --- | --- | --- |
| 01 CLEANSE-INFER | P2 | test/alg-cleanse-infer.test.ts · ml-python tests/test_sanitizers.py | T-A2-CLN-01…07 | bench:corpora (noise before/after) | ≥ 25 % fewer FPs, 0 new FNs |
| 02 PATHWEAVE | P3 | test/alg-pathweave.test.ts · tests/test_callgraph.py, test_reach.py | T-A3-PATH-01…08 | bench:risk (reach column) | ≥ 95 % not-reachable correct |
| 03 EDGEMAP | P3 · P5 | test/alg-edgemap.test.ts | T-A3-EDGE-01…07 · T-A5-PULSE-08 | bench:risk (exposure column) | ≥ 90 % routes classed |
| 04 VERDICT-MEMORY | P2 | test/alg-verdict-memory.test.ts · tenancy.test.ts | T-A2-VRD-01…08 | verdict replay | re-triage < 5 % |
| 05 TWIN-RUN | P4 | test/alg-twin-run.test.ts · sandbox.test.ts | T-A4-TWIN-01…08 | remediation corpus run | ≥ 50 % verified, 0 broken to PR |
| 06 QUARANTINE-GATE | P1 | test/alg-quarantine-gate.test.ts, test/alg-flag-off.test.ts, apps/ml-python/tests/gate | T-A1-GATE-01…10 | prompt-injection suite | 100 % suite, 0 secrets |
| 07 ROUTE-PULSE | P5 | test/alg-route-pulse.test.ts · labs/AttackLab | T-A5-PULSE-01…10 | pulse-load, lab:attack | 90 % in a minute, < 1 false/app/day |
| 08 CONSTELLATE | P6 | test/alg-constellate.test.ts · labs/Scenarios | T-A6-CONST-01…08 | constellate_score.py | B-cubed ≥ 85 %, merges < 5 % |
| 09 TIDEWALL | P5 | shield-worker tc-shield-001/002 | T-A5-TIDE-01…08 · T-A5-PULSE-09 | test:shield | 0 collateral, p99 < 5 ms (measured under Node until a deploy) |
| 10 SEAL | P6 | test/alg-seal.test.ts · audit-chain.test.ts | T-A6-SEAL-01…10 | game day | 0 unapproved, 100 % undo |

## What was measured

Filled in per phase as each one executes, in the phase page’s own “What was measured” section, the way `docs/phase-plan/phase-2.md` records slice A.

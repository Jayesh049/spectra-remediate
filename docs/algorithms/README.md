# SPECTRA algorithms

Ten original algorithms for SPECTRA Remediate, designed and approved on 2 October 2026, and the phase-wise plan to build them. Everything here is drawn as well as written: every algorithm has its working as a diagram, every phase has its module map.

| Folder | What it holds |
| --- | --- |
| [blueprint/](blueprint/README.md) | The ten algorithms: name, what it does, how it works (drawn), inputs and outputs, plug points, guarantees, proof, what is original |
| [plan/](plan/README.md) | Six implementation phases: work packages, module maps, test IDs, exit gates, what to try, flags; a “What was measured” section per phase, filled as each one runs |

## The ten in one line each

| # | Algorithm | In one line |
| --- | --- | --- |
| 01 | [CLEANSE-INFER](blueprint/01-cleanse-infer.md) | Project-specific sanitizer inference |
| 02 | [PATHWEAVE](blueprint/02-pathweave.md) | Evidence-decayed reachability with a proof trail |
| 03 | [EDGEMAP](blueprint/03-edgemap.md) | Exposure inferred from deployment artifacts |
| 04 | [VERDICT-MEMORY](blueprint/04-verdict-memory.md) | Structural verdict propagation |
| 05 | [TWIN-RUN](blueprint/05-twin-run.md) | Differential fix verification |
| 06 | [QUARANTINE-GATE](blueprint/06-quarantine-gate.md) | Provenance-tagged LLM gateway defence |
| 07 | [ROUTE-PULSE](blueprint/07-route-pulse.md) | Per-route baseline with sequential testing |
| 08 | [CONSTELLATE](blueprint/08-constellate.md) | Order-independent incident correlation and progression score |
| 09 | [TIDEWALL](blueprint/09-tidewall.md) | Collateral-safe adaptive edge shield |
| 10 | [SEAL](blueprint/10-seal.md) | Argument-bound approvals and a reversible action ledger |

## The six phases in one line each

| Phase | Delivers | Gate |
| --- | --- | --- |
| [P1 Gate and shield](plan/p1.md) | 06 QUARANTINE-GATE, 09 TIDEWALL | Prompt-injection suite 100 % |
| [P2 Noise reduction](plan/p2.md) | 01 CLEANSE-INFER, 04 VERDICT-MEMORY | ≥ 25 % fewer false positives on taint rules across the nine corpora, 0 new false negatives |
| [P3 Reach and exposure](plan/p3.md) | 02 PATHWEAVE, 03 EDGEMAP (static) | ≥ 95 % “not reachable” correct; ≥ 60 % fewer findings to look at on the corpora (with slice A) |
| [P4 Verified fixes](plan/p4.md) | 05 TWIN-RUN | ≥ 50 % of attempted fixes verified on the corpora |
| [P5 Runtime signals](plan/p5.md) | 07 ROUTE-PULSE, 03 EDGEMAP (runtime), 09 TIDEWALL (intel) | 90 % of lab attacks detected within a minute |
| [P6 Correlation and approved response](plan/p6.md) | 08 CONSTELLATE, 10 SEAL | B-cubed ≥ 85 %, wrong merges < 5 %, permutation test on every scenario |

## Status

- Step 1, algorithm design: **approved** (2 October 2026).
- Step 2, implementation plan: **written; corrected against the code on 8 October 2026 (P1 is the gate alone, TIDEWALL in P5, migrations from 0016, hooks where the code is); approved**.
- Step 3, build: P1 (06 QUARANTINE-GATE) built on 13 October 2026 behind ALG_QUARANTINE_GATE_ENABLED, measured in plan/p1.md, awaiting your review before P2 starts. Each phase reports its numbers in its page before the next one starts.

The live, visual versions of both documents are the two Claude artifacts “SPECTRA Algorithm Blueprint” and “SPECTRA Algorithm Implementation Plan”; the files here are the copies that travel with the code.

# The ten algorithms (blueprint)

Approved 2 October 2026. Each page names an algorithm, what it does, how it works (drawn), what it takes and gives, where it plugs into SPECTRA, what it guarantees and how it proves itself. The phase-wise build is in [../plan/README.md](../plan/README.md).

![Where the ten plug in](diagrams/overview.svg)

*Plug-in map. Each numbered algorithm feeds the stage above or below it; the label on the arrow is what it contributes. Existing components are dashed; nothing existing is replaced.*

| # | Algorithm | What it adds | Stage | Phase in the plan | Defining guarantee |
| --- | --- | --- | --- | --- | --- |
| 01 | [CLEANSE-INFER](01-cleanse-infer.md) | Project-specific sanitizer inference | Detect | Phase 1–2 · scanner precision | No finding is ever dropped, only re-weighted with the reason attached |
| 02 | [PATHWEAVE](02-pathweave.md) | Evidence-decayed reachability with a proof trail | Risk v2 · reach input | Phase 2 slice B · WP-2.2 | “Not reachable” only when the graph is closed |
| 03 | [EDGEMAP](03-edgemap.md) | Exposure inferred from deployment artifacts | Risk v2 · exposure input | Phase 2 → 3 · wave 4 parsers | Never lowers exposure below what traffic has shown |
| 04 | [VERDICT-MEMORY](04-verdict-memory.md) | Structural verdict propagation | Triage | Phase 2 · noise reduction | No automatic dismissal, ever |
| 05 | [TWIN-RUN](05-twin-run.md) | Differential fix verification | Verify | Phase 2 · WP-2.6 / WP-2.7 | No fix is published on build and rescan alone |
| 06 | [QUARANTINE-GATE](06-quarantine-gate.md) | Provenance-tagged LLM gateway defence | Triage · Explain · Agent | Phase 2 · WP-2.4, Phase 5 · WP-5.5 | Fail-closed: upload → scan → fixed ZIP works with no model |
| 07 | [ROUTE-PULSE](07-route-pulse.md) | Per-route baseline with sequential testing | Runtime detect | Phase 3 · WP-3.7 | Metadata only (T-P3-PRV-01) |
| 08 | [CONSTELLATE](08-constellate.md) | Order-independent incident correlation and progression score | Incidents | Phase 4 · WP-4.3, WP-4.4 | Order independence proven by permutation replay in CI |
| 09 | [TIDEWALL](09-tidewall.md) | Collateral-safe adaptive edge shield | Edge | Shield · apps/shield-worker | Zero collateral by construction: a shared address is never blocked outright |
| 10 | [SEAL](10-seal.md) | Argument-bound approvals and a reversible action ledger | Agent · Respond | Phase 5 · WP-5.4, Phase 6 · WP-6.2, WP-6.6 | Zero unapproved actions, no replay, no argument substitution |

## How they reinforce each other

![How the ten feed each other](diagrams/synergy.svg)

*Solid arrows are the main data products, dashed arrows are reads, dotted arrows are feedback. Risk v2 stays the decision point and gains three measured inputs (reach, exposure, actively probed). The only path by which a fix reaches a ZIP or a pull request is TWIN-RUN.*

## Dependencies between the ten

| Algorithm | Needs first | Feeds |
| --- | --- | --- |
| 01 CLEANSE-INFER | Function table and data-flow (built) | Detect precision; VERDICT-MEMORY gets rejected sanitizers |
| 02 PATHWEAVE | Call graph (new), EDGEMAP tags (optional), symbol maps | Risk v2 reach; CONSTELLATE proximity |
| 03 EDGEMAP | Wave 4 parsers (planned); route inventory improves it | Risk v2 exposure; PATHWEAVE entry tags |
| 04 VERDICT-MEMORY | Verdict events (built), AST shapes (built) | Triage suggestions; ml-python labels |
| 05 TWIN-RUN | Build sandbox WP-2.6 | Verified fixes to ZIP / PR |
| 06 QUARANTINE-GATE | Nothing: wraps ai-core today | Triage, explain, summaries, agent |
| 07 ROUTE-PULSE | Telemetry ingest and event store (Phase 3) | Risk v2 actively probed; CONSTELLATE; TIDEWALL intel |
| 08 CONSTELLATE | Entity graph store WP-4.2; alerts from 07 | Incidents, scores, summaries |
| 09 TIDEWALL | Nothing: extends apps/shield-worker today | SEAL for permanent blocks; ROUTE-PULSE identity counts |
| 10 SEAL | Audit chain (built); adapters as they arrive | Every outward action in Phases 5 and 6 |

Thresholds (τ, θ, α, β, weights, half-lives) are proposed starting values; each is a tunable kept in `data/algorithms/<name>.yaml`, and the test suites pin them.

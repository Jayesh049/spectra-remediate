# Phase 4: Entity graph and correlation

**Status:** **built** · console `/incidents`, `/entities` · source `docs/Phase_4_Entity_Graph_and_Correlation.md` · about 8 weeks in the document

## What this phase is

Nobody reads 500 alerts. Everybody can read five incidents. This phase groups the alerts that belong to the
same attack into one incident, puts them in order, scores how far the attack got, and writes a short summary
where every sentence points at the alerts it came from.

## What you can do at the end

- Open one incident instead of scrolling a list of alerts.
- See the story in order, with a graph of who touched what.
- Read a summary and check every sentence against its evidence.
- Tell the system it got the grouping wrong, and have that feedback stored as a label.

## The steps

| # | Step | Work package |
|---|---|---|
| 1 | Entities and how we pull them out of alerts: addresses, users, sessions, keys, devices, routes, services, findings | WP-4.1 |
| 2 | Graph store in PostgreSQL, with a bounded walk so a query cannot run away | WP-4.2 |
| 3 | The correlator: group alerts into incidents, resist shared infrastructure, and give the same answer whatever order alerts arrive in | WP-4.3 |
| 4 | Chain score: reward progression through attack stages and closeness to vulnerable code, and map to ATT&CK | WP-4.4 |
| 5 | Incident lifecycle, timeline and graph views, with a plain "why these are grouped" | WP-4.5 |
| 6 | Analyst feedback (merge, split, benign, confirmed) stored as labels | WP-4.6 |
| 7 | Written summaries, checked against the evidence before anyone sees them | WP-4.7 |
| 8 | A library of 20 scripted attack scenarios, replayed automatically | WP-4.8 |
| 9 | Performance at scale | WP-4.9 |

## What we build it with

- PostgreSQL for the graph, with a recursive walk that has a hard depth and row limit.
- An incremental correlator, so an incident updates as alerts arrive rather than being rebuilt.
- Stop entities: a corporate gateway address must not glue unrelated attacks together.
- The Phase 2 gateway for summaries, with a validator that refuses a sentence with no evidence.

## What we reuse

- Starter kit `correlate.py` (the correlator and the B-cubed measurement), `chain_score.py`, and the graph walk
  proven in `test_graph_sql.py`.
- The alerts, entities and code context from Phase 3.

## How we prove it works

**Tests**

- The 20 scenarios replayed in CI, scored with B-cubed precision and recall.
- Order independence: the same alerts fed in a different order produce the same incidents.
- Narrative validation: a summary sentence with no supporting alert is rejected and the template summary is used.

**Edge cases**

- Two unrelated attacks from behind the same gateway address.
- A slow attack spread over days.
- An alert that arrives late, after its incident was closed.
- An incident with a single alert, which must still read sensibly.

**Numbers to hit:** 85% of scenario alerts grouped correctly; fewer than 5% wrong merges; at least ten alerts
per incident on partner data.

## Completion gate

- The three numbers above met.
- The narrative validator passing on every stored summary, with the fallback working.
- Performance targets met.
- A design partner willing to say in writing that incidents saved them time.

Living scorecard: phase-gates-status.md. Console badge: **Built** (human scorecard 2026-12-05).

## Human scorecard (2026-12-05)

Partner letter + partner ≥10:1 compression that previously blocked Built were **explicitly waived** by product
owner instruction (“you have full access run this now”). Record: phase-4-partner-blockers.md.

Waived (non-blocking diligence follow-ups):

- Design-partner written “time saved” / investigation-time quote
- ≥10:1 compression on partner data (`eval:compression:partner`)

Eng synthetic `T-P4-GR-05` remains Met (`bench:graph-walk-10m`).

## Eng proof (Bar B / algorithms)

| Area | IDs / command | Note |
|---|---|---|
| Scenario library | `T-A6-CONST-04` | `apps/api/test/fixtures/constellate-scenarios.json` ≥ **20** |
| B³ F1 ≥ 0.85 + wrong-merge &lt;5% | `T-A6-CONST-05` | Gold labels per scenario |
| Order independence | `T-A6-CONST-01` / `06` | Shuffle + 50 permutations |
| Narrative validator | `T-A6-CONST-07` / `07b` + store path | Uncited IP refused; createIncident fallback |
| Anti-edge / stop | `T-A6-CONST-08` / `08b` | Split payload writes anti-edge; stop entity |
| Live create path | `POST /platform/incidents` | Loads `alert_entities` / detail; persists `linked_by` + graph entities |
| Late attach / reopen | `POST /platform/incidents/attach` / `T-A6-CONST-04c` | Closed reopen within `reopen_horizon_s` |
| Anti-edge store proof | `constellate-store.test.ts` | Split → `entity_anti_edges`; create reloads edges |
| Bounded walk | `walk.ts` + SQL CTE (`SPECTRA_GRAPH_WALK_SQL=1`) + neighborhood GET | WP-4.2 depth/fanout/stop |
| Graph walk L1 / L2 | `npm run bench:graph-walk` (+ `--l2`) | Synthetic L1/L2 |
| 10M-edge p95 (`T-P4-GR-05`) | `npm run bench:graph-walk-10m` | Synthetic ≥10M directed; depth 2; p95 &lt;300 ms — artifact `logs/t-p4-gr-05-*.json` |
| Compression floor | `npm run eval:compression` / `T-P4-COMP-01` | Synthetic ≥10:1; **not** partner-data compression |
| Scenario pack CI | `npm run lab:scenarios` | correlate + B³ + store + feedback loop |
| Feedback loop | `T-P4-FB-01/02` + `T-P4-NARR-01` | Split/stop persist; narrative fallback on create |
| Neighborhood UI | `/entities` → `GET …/neighborhood` | Edges persisted on incident create |
| Console | `/incidents`, `/entities` | Why-grouped + evidence links; badge **Built** |
| Partner honesty | `T-P4-PARTNER-STUB` | `partnerGates` + waiver; evidence rows `ops evidence not filed` |

## Eng complete (Built via scorecard)

All eng-closeable Phase 4 items above are met (CONSTELLATE 20 + B³/wrong-merge, narrative create path,
live entity load, `linked_by`, attach/reopen, SQL walk + L1/L2 + **T-P4-GR-05** synthetic 10M, compression
synthetic floor, feedback/anti-edge store proofs, `lab:scenarios`, `T-P4-PARTNER-STUB`). Console badge is
**Built** via human scorecard 2026-12-05 — partner letter + partner compression deferred as diligence follow-ups
(phase-4-partner-blockers.md, phase4-partner-evidence.md).
Do not set filed ops evidence without real partner evidence.

## Not in this phase

Acting on an incident. Phase 5 investigates, Phase 6 responds.

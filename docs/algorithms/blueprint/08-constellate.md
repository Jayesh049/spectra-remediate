# 08 · CONSTELLATE

**Order-independent incident correlation and progression score.** Stage: Incidents · Phase 4 · WP-4.3, WP-4.4 · extends: entity graph store (WP-4.2), incident views

Groups alerts into incidents by the entities they share, resists glue entities such as a corporate gateway address, produces the same incidents whatever order the alerts arrive in, and scores each incident by how far the attack has progressed along the kill chain and how close it sits to reachable vulnerable code. Every grouping is explained by the entities that caused it, and an analyst’s split writes an anti-edge so the same wrong merge cannot happen again.

## How it works

![CONSTELLATE working diagram](diagrams/d8.svg)

*CONSTELLATE: entities with specificity weights index candidate incidents; affinity above a threshold merges with union-find in canonical order, then a progression score ranks the incident.*

## Working, step by step

1. Extract entities per alert (address, user, session, key, device, route, service, finding) with a specificity weight: session or key 1.0, user 0.8, address 0.6 divided by log₂(2 + identities behind it), route 0.4, stop entities below 0.1. Stop entities never glue on their own.
2. Look up candidate incidents through the entity index (PostgreSQL, bounded recursive walk), so affinity is computed against candidates only, never all pairs.
3. Affinity between an alert and a candidate = Σ over shared entities of specificity × time decay (τ = 6 h for addresses, 24 h for sessions and users). Merge when affinity ≥ θ and the glue is not only a stop entity; merging two incidents needs affinity between their entity sets and both under the size cap.
4. Union-find with a canonical order (by alert id on ties) makes the merge commutative and associative, so the result is independent of arrival order; late alerts match by their timestamp, and a closed incident reopens within its horizon.
5. Progression score: each detector maps to a stage of a monotone kill-chain DAG (recon → initial access → exploit attempt → foothold → lateral movement → impact, with ATT&CK ids); score = the best monotone path weight × proximity (1.0 when a route maps to a handler with a reachable Act or Attend finding, 0.6 for Track*, 0.3 otherwise) × actor specificity. Stages become the reasons.
6. Feedback: merge, split, benign and confirmed are stored as labels; a split writes an anti-edge between the two entity sets.

## Inputs → outputs

| Inputs | Outputs |
| --- | --- |
| Alerts from ROUTE-PULSE and rule detectors | Incidents with timeline, entity graph and reasons |
| Entity graph store | Progression score with stages and ATT&CK ids |
| Reach and bucket per handler from PATHWEAVE and risk v2 | Labels and anti-edges |

## Plugs into

- `Phase 4 graph store (WP-4.2) and correlator slot (WP-4.3)`
- `chain score slot (WP-4.4)`
- `incident views and feedback (WP-4.5, WP-4.6)`
- `summaries through QUARANTINE-GATE (WP-4.7)`

## Guarantees

- Order independence proven by permutation replay in CI
- Stop entities never glue unrelated attacks
- Bounded candidate search
- Every grouping explained by shared entities

## Proves itself by

- B-cubed precision and recall ≥ 85 % on the 20 scripted scenarios
- Wrong merges below 5 %
- Permutation test passes on every scenario

## What is original here

Specificity-weighted, hub-penalised affinity with a commutative union-find and an anti-edge memory, joined to code reachability in the progression score. The building blocks are standard and well understood; the algorithm is this specific composition and its decision rules, designed for SPECTRA’s evidence-first, fail-closed, human-reviewed pipeline.

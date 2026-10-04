# 07 · ROUTE-PULSE

**Per-route baseline with sequential testing.** Stage: Runtime detect · Phase 3 · WP-3.7 · extends: traffic/ normaliser and exposure map, event store

Detects probing, enumeration, credential stuffing and scanner sweeps per route within a minute, from metadata-only telemetry. Each route keeps a compact behavioural baseline per hour of the week; each actor’s behaviour on a route feeds a sequential probability ratio test that alerts the moment the evidence suffices and stays quiet below a volume floor, so latency adapts to the evidence instead of a fixed window. Its verdict sets *actively probed* in risk v2 and feeds CONSTELLATE.

## How it works

![ROUTE-PULSE working diagram](diagrams/d7.svg)

*ROUTE-PULSE: a per-route baseline feeds per-actor signals into a sequential probability ratio test that alerts as soon as the evidence suffices and stays quiet under a volume floor.*

## Working, step by step

1. Normalise each event to route template, method, status class, hashed actor key, parameter-name set, path entropy, user-agent class and latency. No bodies, no secrets, no personal data.
2. Baseline per route × hour-of-week: Count-Min sketches for rates, reservoir samples for the distributions of status mix, parameter cardinality, path entropy and distinct actors, updated with exponential forgetting (half-life 7 days). A volume floor V₀ must be met before any alert.
3. Signals per actor × route window: 4xx ratio against baseline, distinct paths per actor (enumeration), login-failure runs per actor and per credential (stuffing), parameter-name novelty, inter-arrival regularity (bots), scanner user-agent class.
4. Sequential probability ratio test per signal: H0 is the baseline behaviour, H1 the attack behaviour; the log-likelihood ratio accumulates per event; alert when it crosses log((1 − β) / α) with α = 0.001 and β = 0.05, clear when it falls under log(β / (1 − α)), otherwise keep accumulating.
5. Suppression: stop entities (addresses with many identities behind them, from TIDEWALL’s sketch) raise the threshold, known monitors are allow-listed, and each application has an alert budget. Alerts carry the route, actor, signal, LLR and the evidence window.

## Inputs → outputs

| Inputs | Outputs |
| --- | --- |
| OpenTelemetry traces and gateway logs after ingest limits | Alerts with evidence window |
| Route inventory to join route → handler → finding | activelyProbed = true on the joined findings |
| Identity counts per address from TIDEWALL | Baseline profiles per route |

## Plugs into

- `apps/api/src/traffic (normaliser, exposure map)`
- `event store on ClickHouse (WP-3.5)`
- `apps/api/src/services/risk/inputs.ts (activelyProbed)`
- `attack lab WP-3.9`

## Guarantees

- Metadata only (T-P3-PRV-01)
- Bounded memory through sketches
- Every alert explainable from its evidence window
- Silent under the volume floor

## Proves itself by

- 90 % of lab attacks detected within a minute
- Fewer than one false alert per application per day
- 5,000 events per second sustained on one node for ten minutes

## What is original here

Sequential testing per actor and route on top of a forgetting baseline, with identity-count-aware suppression so shared gateways do not trigger it. The building blocks are standard and well understood; the algorithm is this specific composition and its decision rules, designed for SPECTRA’s evidence-first, fail-closed, human-reviewed pipeline.

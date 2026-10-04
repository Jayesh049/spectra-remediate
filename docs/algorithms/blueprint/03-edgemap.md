# 03 · EDGEMAP

**Exposure inferred from deployment artifacts.** Stage: Risk v2 · exposure input · Phase 2 → 3 · wave 4 parsers · extends: exposure clues in risk inputs, traffic exposure map

Risk v2 currently guesses exposure from code clues: a request handler counts as internet-facing, a test path as not deployed. EDGEMAP reads what the repository actually ships with (Dockerfile, compose, Kubernetes, Terraform, nginx and IIS configuration, OpenAPI servers, gateway definitions), builds a graph from the Internet to each handler, and propagates an exposure class forward along it with a confidence and a file-by-file evidence chain. When Phase 3 traffic arrives it can only raise exposure, and a disagreement becomes a drift event.

## How it works

![EDGEMAP working diagram](diagrams/d3.svg)

*EDGEMAP: deployment artifacts become an exposure graph from the Internet to each handler; exposure propagates forward and runtime traffic can only raise it.*

## Working, step by step

1. Parse artifacts into four element kinds: listeners (process → port), publishers (load balancers, Ingress hosts and paths, security groups open to 0.0.0.0/0, public flags), guards (auth at the gateway, IP allow-lists, VPN-only annotations) and routers (nginx locations, Ingress paths → service).
2. Build the exposure graph: Internet → Ingress or load balancer → Service → Listener → Route prefix → Handler. Each hop carries a confidence: explicit Ingress path match 0.95, prefix inference 0.7, default-port assumption 0.5.
3. Propagate forward: a route is *internet* if a path from the Internet reaches it without a guard, *internal* if only cluster or VPC nodes reach it, *not_deployed* if no artifact deploys its service, *unknown* when artifacts are absent or contradict each other. Confidence is the weakest hop on the strongest path.
4. Reconcile with runtime: observed traffic sets a route to internet with confidence 1.0; a static *internal* that is seen from the internet raises a drift event.
5. Emit exposure per route and per handler with the evidence chain, into risk v2 and into PATHWEAVE’s entry-point tags.

## Inputs → outputs

| Inputs | Outputs |
| --- | --- |
| Deployment and routing artifacts in the repository | exposure ∈ {internet, internal, not_deployed, unknown} + confidence |
| Route inventory (WP-3.1) | Evidence chain of artifact hops |
| Observed traffic per route (Phase 3) | Drift events |

## Plugs into

- `apps/api/src/services/scan (wave 4 misconfiguration parsers)`
- `apps/api/src/services/risk/inputs.ts (exposure input)`
- `apps/api/src/traffic (exposure map, reconciliation)`
- `apps/web finding page → Priority section`

## Guarantees

- Never lowers exposure below what traffic has shown
- Contradictory artifacts give unknown plus an explanation, not a guess
- Every verdict has a file trail

## Proves itself by

- ≥ 90 % of labelled routes classed correctly on the labs and corpora
- A drift report for 100 % of runtime-versus-static disagreements
- Closes the OWASP Benchmark gap noted in Phase 2 slice A (servlets not seen as handlers)

## What is original here

A single exposure graph that joins infrastructure files to code routes, with hop confidences and a monotone rule that runtime evidence can only raise exposure. The building blocks are standard and well understood; the algorithm is this specific composition and its decision rules, designed for SPECTRA’s evidence-first, fail-closed, human-reviewed pipeline.

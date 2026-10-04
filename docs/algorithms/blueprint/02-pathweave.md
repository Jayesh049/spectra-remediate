# 02 · PATHWEAVE

**Evidence-decayed reachability with a proof trail.** Stage: Risk v2 · reach input · Phase 2 slice B · WP-2.2 · extends: services/risk/inputs.ts, spectra_analysis call graphs

Answers the question risk v2 cannot answer yet: can attacker-controlled input actually reach this vulnerable function? It walks a typed call graph backwards from the target to the entry points and returns one of three verdicts with a confidence and the path as proof. It is deliberately conservative: a missing symbol map or an unresolved dynamic call gives *unknown*, never *not reachable*, which is the mistake the Phase 2 gate treats as a serious bug.

## How it works

![PATHWEAVE working diagram](diagrams/d2.svg)

*PATHWEAVE: a typed call graph is walked backwards from the target; the verdict is reachable, not reachable only when the graph is closed, otherwise unknown.*

## Working, step by step

1. Entry points are route handlers, message consumers, jobs and CLI mains, each tagged with its exposure class by EDGEMAP. Targets are the sink’s enclosing function (first-party) or an advisory’s vulnerable symbols (library), the latter from the curated symbol files plus PATCHLENS, a fix-diff miner that collects the functions a fix commit changed.
2. Build the interprocedural call graph per language with typed edges: direct call 1.0, method on a typed receiver 0.9, dynamic dispatch 0.6, reflection or string dispatch 0.3, external unresolved 0 (recorded as a gap).
3. Walk backwards from the target with a reverse Dijkstra that maximises the product of edge weights, depth ≤ 12, with a node budget. Backwards because targets are few and entry points are many.
4. Verdict: a path with confidence ≥ 0.5 is *reachable* with its hops as the proof trail. No path and a closed graph (every call into the target’s module resolved, symbol map present) is *not reachable*. Anything else is *unknown*, with the reason named.
5. Incremental: results are cached by function fingerprint and only functions changed since the last scan are re-walked, so pull-request checks stay fast.

## Inputs → outputs

| Inputs | Outputs |
| --- | --- |
| Function and call tables from tree-sitter | reach ∈ {reachable, unknown, not_reachable} + confidence |
| Route inventory and EDGEMAP tags | Proof trail with file:line per hop |
| Advisory symbol maps (data/advisories, PATCHLENS) | Gaps list: which edges could not be resolved |

## Plugs into

- `apps/ml-python/spectra_analysis (new: callgraph, reach)`
- `apps/api/src/services/risk/inputs.ts (reach input)`
- `apps/web finding page (path section)`
- `data/advisories (symbol maps)`

## Guarantees

- “Not reachable” only when the graph is closed
- Every unresolved edge is recorded, never assumed safe
- Bounded compute per finding
- Path reproducible from the stored trail

## Proves itself by

- ≥ 95 % of “not reachable” verdicts correct on the labelled set (Phase 2 gate)
- ≥ 60 % fewer findings to look at (with risk v2)
- Median incremental walk under 2 s per finding

## What is original here

Backward, sink-anchored search with per-edge resolution confidence that decays along the path, and a three-way verdict whose “safe” answer requires a closed graph. The building blocks are standard and well understood; the algorithm is this specific composition and its decision rules, designed for SPECTRA’s evidence-first, fail-closed, human-reviewed pipeline.

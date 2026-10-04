# 01 · CLEANSE-INFER

**Project-specific sanitizer inference.** Stage: Detect · Phase 1–2 · scanner precision · extends: taint rules in services/scan, confidence.ts

Learns which of the customer’s own functions act as sanitizers or validators, so taint rules stop reporting flows that pass through them, without anyone writing a rule. Today a project’s `escapeHtml()` or `assertId()` is invisible to the scanner, and every flow through it becomes a finding an analyst has to dismiss by hand. CLEANSE-INFER builds a per-project sanitizer ledger with a score and the evidence for each entry; a finding whose only path to a sink crosses a high-score entry is kept at reduced confidence with the reason shown, never silently dropped.

## How it works

![CLEANSE-INFER working diagram](diagrams/d1.svg)

*CLEANSE-INFER: candidates are harvested, scored per sink class, written to a ledger that taint rules consult.*

## Working, step by step

1. Harvest candidates from the tree-sitter function table: functions with string-typed parameters whose return value derives from a parameter.
2. Extract five signal families per candidate: known sanitizer calls in the body (encoders, parameterised builders, anchored regex tests, allow-list lookups, type coercion), validation shape, naming, consistent use right before sinks of one class, and negative signals (a branch that returns the input raw, concatenation into SQL or HTML).
3. Branch-completeness is a hard gate: every return path must transform or reject the input. A function with one raw pass-through is marked leaky and can never qualify.
4. Score per sink class (SQL, HTML, path, command, URL) as an evidence sum; an entry needs τ = 0.8 for that class. An HTML escaper never cleanses SQL.
5. Write the ledger: function fingerprint (AST shape hash, stable across renames and moves), sink classes, score, evidence, examples. Tenant and project scoped.
6. Taint propagation marks a flow *cleansed(sinkClass, fn, score)* when it crosses a ledger entry; the finding gets a contradicting data-flow evidence item and drops a confidence band. Analysts confirm or reject entries on the Security page; a rejection is negative evidence.

## Inputs → outputs

| Inputs | Outputs |
| --- | --- |
| Function table and intraprocedural data-flow (spectra_analysis) | Sanitizer ledger per project |
| Sink catalogue of the rule packs | Contradicting evidence on findings (confidence.ts) |
| Analyst confirm / reject events | “What we treat as sanitizers” panel |

## Plugs into

- `apps/ml-python/spectra_analysis (new: sanitizer_infer)`
- `apps/api/src/services/scan (taint propagation hook)`
- `apps/api/src/security-core/confidence.ts`
- `apps/web Security page → What we check`

## Guarantees

- No finding is ever dropped, only re-weighted with the reason attached
- Leaky functions never qualify; sink classes never cross
- Deterministic: same code, same ledger
- Tenant isolated, reviewable, reversible

## Proves itself by

- ≥ 25 % fewer false positives on taint rules across the nine corpora
- Zero new false negatives on the labelled fixtures (any miss is a serious bug)
- Ledger precision ≥ 95 % against hand-labelled sanitizers in the samples

## What is original here

Sink-class-specific scoring with branch completeness as a hard gate, learned from the project itself and kept as evidence rather than as a rule. The building blocks are standard and well understood; the algorithm is this specific composition and its decision rules, designed for SPECTRA’s evidence-first, fail-closed, human-reviewed pipeline.

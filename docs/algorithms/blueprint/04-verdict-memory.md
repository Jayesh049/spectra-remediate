# 04 · VERDICT-MEMORY

**Structural verdict propagation.** Stage: Triage · Phase 2 · noise reduction · extends: findingState.ts, ai-triage suggestions, ml-python labels

Every analyst decision becomes reusable. When someone marks a finding confirmed, not a problem with a reason, or accepted until a date, VERDICT-MEMORY turns the finding into a structural signature and propagates that decision to findings with the same signature in the same tenant, with decay and strict rails. It never dismisses anything on its own: it lowers the priority, pre-fills the reason, shows “matches your decision of 12 September” and offers one click to apply the same verdict. The accepted and rejected suggestions become the labels the Python model has been missing.

## How it works

![VERDICT-MEMORY working diagram](diagrams/d4.svg)

*VERDICT-MEMORY: each analyst verdict becomes a structural signature; new findings that match get a weighted suggestion, never an automatic dismissal.*

## Working, step by step

1. Signature S on every verdict: rule id, sink class, the normalised sink statement shape (identifiers → roles, literals → types), the sanitizer set on the path, the file’s role (test, sample, handler, model) and the call context to depth 2, hashed.
2. Store S with the verdict, a reason class (false positive, mitigated elsewhere, accepted risk, test code), author, date and count, tenant-scoped, with a MinHash index for near matches.
3. At triage, compute S for the new finding. Exact match or near match (Jaccard ≥ 0.85) yields a suggestion with weight w = base(reason) × decay(age, 90-day half-life) × min(1, count / 3); near matches are scaled by 0.6.
4. w ≥ 0.7 adjusts the finding: a false-positive class lowers the confidence input of risk v2, an accepted-risk class caps the bucket until the date; below 0.7 the match is only a note. Confirmed verdicts propagate upwards as a confidence boost.
5. Rails: never across tenants, never over a finding with runtime probing or a KEV entry, expiry with the accepted-until date, every suggestion audited and reversible. A disagreement writes a counter-signature that stops further propagation.

## Inputs → outputs

| Inputs | Outputs |
| --- | --- |
| Verdict events from the finding state machine | Suggested verdict with weight and the matching decision |
| AST shape of the sink statement | Confidence or bucket adjustment in risk v2 |
| KEV and probing flags from risk inputs | Labels for ml-python /v1/train |

## Plugs into

- `apps/api/src/security-core/findingState.ts, stateMachine.ts`
- `packages/ai-triage (suggestion)`
- `apps/api/src/services/risk/inputs.ts`
- `apps/web finding drawer`

## Guarantees

- No automatic dismissal, ever
- Tenant isolation proven by test
- Suggestions decay, expire and can be reversed in one click
- Every match is explained by the decision it came from

## Proves itself by

- Re-triage rate (same signature decided twice) below 5 %
- Suggestion acceptance ≥ 80 % on partner data
- Zero cross-tenant propagation in the tenancy suite

## What is original here

AST-shape signatures with role normalisation, a reason-class weight that decays, and a counter-signature mechanism so a human disagreement is as durable as the original verdict. The building blocks are standard and well understood; the algorithm is this specific composition and its decision rules, designed for SPECTRA’s evidence-first, fail-closed, human-reviewed pipeline.

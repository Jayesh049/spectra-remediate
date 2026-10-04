# 05 · TWIN-RUN

**Differential fix verification.** Stage: Verify · Phase 2 · WP-2.6 / WP-2.7 · extends: verification/, fix-adapters, SECURITY_CHANGES.md

Build, tests and rescan prove a fix compiles and no longer trips the rule. They do not prove it behaves the same for every legitimate input, or that the attack is actually neutralised. TWIN-RUN runs the original and the fixed function as twins in the build sandbox against two corpora: benign inputs, where both twins must behave identically, and attack inputs, where the payload must reach the original’s sink and be neutralised in the fixed one. Only then does a fix become a verified fix in a ZIP or pull request, with the evidence pack attached.

## How it works

![TWIN-RUN working diagram](diagrams/d5.svg)

*TWIN-RUN: the original and fixed code run as twins in a sandbox on benign and attack inputs; only identical benign behaviour plus neutralised attacks, with the existing gates, makes a verified fix.*

## Working, step by step

1. From the fix diff, identify the changed functions and their signatures with tree-sitter, and synthesise a harness that loads the pre-fix and post-fix versions in two isolated scopes with the sinks mocked (database calls captured as query plus parameters, HTML output, file paths).
2. Benign corpus: arguments recorded at the changed function during the project’s own test run, type-directed generated values per signature, and the project’s fixtures. Attack corpus: SPECTRA’s payload bank for the weakness class, injected into string parameters.
3. Run both twins on both corpora inside the sandbox (no network, no secrets, CPU and memory limits, package cache).
4. Compare: equivalence = share of benign cases with identical normalised outputs and sink calls (target 100 %, every difference listed); neutralisation = for each payload class, the original twin shows the payload in its sink and the fixed twin shows it parameterised or encoded.
5. Decide: verified only if equivalence is 100 % (or every difference is the fix’s intended effect, such as encoding), neutralisation holds for every class, and the existing gates pass. Otherwise the fix is a proposal with the failing cases attached. The twin report goes into the finding’s verification section and SECURITY_CHANGES.md.

## Inputs → outputs

| Inputs | Outputs |
| --- | --- |
| Fix diff and metadata from the adapter | verified_fixed or proposal, with the twin report |
| The project’s tests and fixtures | Evidence pack (inputs, sink captures, differences) |
| Payload bank per weakness class | Counts in SECURITY_CHANGES.md and the PR body |

## Plugs into

- `apps/api/src/verification (new: twinRun.ts beside dotnetBuildVerify.ts)`
- `packages/fix-adapters (diff + changed-symbol metadata)`
- `build sandbox WP-2.6`
- `apps/web finding page → Verification`

## Guarantees

- No fix is published on build and rescan alone
- Every verdict reproducible from the evidence pack
- Sandbox: no network, no secrets, bounded time and memory

## Proves itself by

- ≥ 50 % of attempted fixes verified (Phase 2 gate)
- Zero deliberately broken fixes reach a pull request in the suite
- ≥ 80 % of verified fixes judged mergeable in a blind review

## What is original here

A two-corpus differential oracle: identical behaviour on benign inputs and divergent behaviour on attack inputs, measured at the sink rather than at the output alone. The building blocks are standard and well understood; the algorithm is this specific composition and its decision rules, designed for SPECTRA’s evidence-first, fail-closed, human-reviewed pipeline.

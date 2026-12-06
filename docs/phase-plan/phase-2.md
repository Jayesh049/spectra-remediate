# Phase 2: Noise reduction and verified fixes

**Source:** `docs/Phase_2_Noise_Reduction_and_Verified_Fixes.md` · about 6 to 8 weeks in the document

## What this phase is

Phase 1 proves we find real problems. This phase makes the product worth paying for. Nobody pays to be told
they have 900 findings. They pay to be told which ten to fix this week, and to get most of those fixes as pull
requests that already build and pass their tests.

## What you can do at the end

- See a short list: the findings that are reachable, ranked by how likely they are to be attacked.
- Read why a finding was ranked that way, in one sentence, with the evidence.
- Receive fixes as pull requests that we have already built and tested before opening them.
- Ask the assistant about a finding and get an explanation, while the finding's status stays in human hands.
- Send findings to Jira and Slack, with an owner from CODEOWNERS and a clock against an agreed deadline.

## The steps

| # | Step | Work package |
|---|---|---|
| 1 | Advisory store: OSV data, plus a map of which functions in a package are actually the vulnerable ones | WP-2.1 |
| 2 | Reachability: does our code have a path to that function? With the evidence trail | WP-2.2 |
| 3 | Risk engine: exploit intelligence (EPSS, CISA KEV) plus reachability and exposure, giving a bucket and a score | WP-2.3 |
| 4 | LLM gateway: every model call goes through one place, with redaction, versioned prompts, schema checks and cost accounting | WP-2.4 |
| 5 | Triage assistant: explains and advises, never changes a status | WP-2.5 |
| 6 | Build and test sandbox: run the customer's build and tests safely | WP-2.6 |
| 7 | Verified fix pipeline: write a fix, build it, test it, and only then open a pull request | WP-2.7 |
| 8 | Ownership, deadlines, Jira and Slack | WP-2.8 |
| 9 | Billing and a free tier | WP-2.9 |

## What we build it with

- Reachability on top of the call graphs and control-flow work already in `apps/ml-python`.
- The exploit feeds: EPSS scores and the CISA known-exploited list, refreshed daily.
- A gateway in front of the model provider, so redaction and cost limits cannot be bypassed.
- The build sandbox: same isolation as the scan sandbox, plus a package cache and no secrets.

## What we reuse

- Starter kit `reach.py` (a conservative reachability prototype for Python), `feeds.py` and `risk.py` (the
  buckets and score), and `llm_gateway.py` (redaction, untrusted-input wrapping, strict output schemas).
- Our own fix adapters in `packages/fix-adapters` as the starting point for generated fixes.
- The Phase 1 benchmark and fingerprints, so a fix can be tied to the finding it closes.

## How we prove it works

**Tests**

- Reachability: a labelled set where the answer is known. Every "not reachable" verdict that turns out wrong is
  treated as a serious bug, with a fixture added.
- Fix pipeline: a fix is only published when the build passes and the tests pass; a deliberately broken fix must
  never reach a pull request.
- Prompt injection: a suite of hostile inputs hidden in code comments, dependency names and issue text. It must
  pass completely.
- `T-P2-SBX-01` to `T-P2-SBX-06`: the build sandbox contains hostile projects (a malicious build script, a test
  that tries to reach the network).

**Edge cases**

- A package with no symbol map, where the honest answer is "unknown" rather than "safe".
- A repository whose tests already fail before our change.
- A fix that conflicts with a change made while we were building it.
- A model that returns something that does not match the schema.

**Numbers to hit:** at least 60% fewer findings that must be looked at; at least 95% of "not reachable" verdicts
correct; at least half of attempted fixes verified.

## Completion gate

- The three numbers above met.
- Prompt-injection suite passing completely; build sandbox hostile tests passing.
- At least 80% of verified fixes judged mergeable without changes in a blind review.
- At least three paying customers, at any price.

## Eng proof (Bar B / Slice D)

| Area | IDs / command | Note |
|---|---|---|
| Risk / feeds | `npm run test:risk`, `bench:risk` | Slice A measured; noise cut proxy |
| Reachability | `T-P2-REA-20`, `test:algorithms` | Synthetic dual-label |
| Human dual-reach | `eval:dual-reach:worksheets` → `eval:dual-reach:import` → `eval:dual-reach` | **Packets + harness + import ready** (no engExpected in packets); 20 dual labels still pending — [dual-reach-howto.md](../ops/dual-reach-howto.md) |
| Dual-reach packets | `T-P2-DUAL-PKT-*` / `eval:dual-reach:validate` | 20 on-disk packets under `evals/dual-reach/packets/` |
| LLM / triage / twin | `test:phase2`, `eval:wp210` | Gate + fix smoke |
| Prompt injection | `T-P2-INJ-01…50` via `npm run eval:injection` | ASR must be 0 |
| Hostile sandbox | `T-P2-SBX-01…06` | FakeSandbox path; live OCI open |
| Blind ≥80% mergeable | `eval:blind:worksheets` → `eval:blind:import` → `eval:blind` (WP-A4.6) | **Packets + harness + import ready**; 20 dual reviews still pending — [blind-review-howto.md](../ops/blind-review-howto.md) |
| Blind packets | `T-P2-BLIND-PKT-*` / `eval:blind:validate` | 20 on-disk packets under `evals/blind-review/packets/` |
| Partner honesty | `T-P2-PARTNER-STUB` | `GET /platform/phase-gates` `partnerGateStubs[2]` + `/security` panel; **never** Built |

Living scorecard: phase-gates-status.md. Console badge: **Built** (human scorecard 2026-12-06). See phase-2-partner-blockers.md. Handoff: partner-handoffs/02-noise-reduction.md.

## Still open (follow-up evidence recommended)

- Fill worksheets / import judgments (`npm run eval:blind:import` then `npm run eval:blind`) until `exitClaim: true` — [blind-review-howto.md](../ops/blind-review-howto.md); evidence phase2-partner-evidence.md
- Fill dual-reach worksheets / import (`npm run eval:dual-reach:import` then `npm run eval:dual-reach`) until `exitClaim: true` — [dual-reach-howto.md](../ops/dual-reach-howto.md)
- ≥3 paying customers (commercial)
- Live OCI prepare/verify soak (ops; FakeSandbox proves hostile path in CI) — eng stub: [oci-sandbox-soak-runbook.md](../ops/oci-sandbox-soak-runbook.md)

## Built (human scorecard 2026-12-06)

All eng-closeable Phase 2 items above are met (SBX, INJ-50, twin/fix/REA-20, blind + dual-reach packets/harnesses/import, OCI runbook stub, `T-P2-PARTNER-STUB`). **Badge is Built** via explicit human scorecard on the scorecard; blind/dual `exitClaim`, ≥3 customers, and live OCI remain follow-up evidence recommended — see phase-2-partner-blockers.md. Do not set filed ops evidence without real evidence.

## Not in this phase

Anything about live traffic. Exposure is still inferred from the code until Phase 3 brings real endpoints.

## Progress

The source document has ten work packages, not nine: WP-2.10 is the evaluation harness. Phase 2 is
built in slices, each one tested and tried before the next.

### Slice A: advisory store and risk v2 (WP-2.1 and WP-2.3), built 1 to 2 October 2026

**What you can do now**

- Open **Security**: the list is sorted by priority. Each finding has a bucket (Act, Attend, Track*,
  Track), a score that orders it inside the bucket, and the reasons in one line. Filter by bucket with
  the Priority chips.
- Open a finding: the drawer shows its priority; the full page has a Priority section with every input
  (CVSS, EPSS, KEV, how easy the weakness is to exploit, reach, exposure, criticality), where each came
  from, and every change of bucket.
- Set a project's **criticality** (Low, Normal, Crown jewel) next to the project picker. It changes the
  scores, never the buckets.
- Run `npm run feeds:import` to bring the advisories, EPSS and CISA KEV up to date and re-score every
  finding. `-- --sizes` shows what a download costs; nothing is downloaded without `--download`.

**What was built**

| Piece | Where |
|---|---|
| Advisory store, exploit feeds, risk tables, project criticality | migration `0010_advisory_store_and_risk_v2.sql` |
| OSV import (all 8 ecosystems, raw records, withdrawn flag, CWE ids, Go and RustSec symbols), EPSS and KEV parsers, curated symbol files, import names, the command | `apps/api/src/services/feeds/` |
| Curated vulnerable functions and import names | `data/advisories/` |
| Risk engine v2 (a line-for-line port of the tested starter-kit engine), the input mapping, the scoring service | `apps/api/src/services/risk/` |
| The readily-exploitable weakness list, editable | `data/risk/risk-v2.yaml` |
| Bucket filter and sort on `GET /security/findings`, `GET /security/findings/:id/risk`, `PUT /projects/:id/criticality` | `routes/security.ts`, `routes/index.ts` |
| Priority in the console | `components/security/RiskPanel.tsx`, the Security page, the drawer, the finding page |

**Decisions (taken with you on 1 October 2026)**

- Exposure comes from code clues until Phase 3: request-handler paths and .NET routes count as
  internet-facing, test and sample paths as not deployed.
- The Security page sorts by bucket; pull-request blocking and the Phase 1 score are unchanged.
- A live, high-confidence credential is easy to exploit (Attend); one only in the history is Track*.
- The readily-exploitable list is the document's eleven CWEs plus NoSQL, LDAP, XPath, template
  injection and unsafe reflection. Cross-site scripting stays out, as the document intends.
- Withdrawn OSV advisories are left out, by the store and by `osv:refresh` alike.

**What was measured**

| Check | Result |
|---|---|
| New tests (`npm run test:risk`) | 88 pass, including RSK-01 to RSK-06 at 500 generated inputs each, FED-01 and FED-02, ADV-01, 02, 03 and 05 |
| The port against the original engine | 1,000 seeded cases, same bucket, score and reasons for every one |
| The store against `osv:refresh` | all 289,072 cached OSV records: the same 318,241 advisories for the scanner, the only difference the 1,913 withdrawn records |
| Existing suites | `npm test` 501 (was 406), `test:core` 125, `test:slice` 15, `test:remediation` 78, `test:tenancy` 54, typecheck clean |
| Before and after (`npm run bench:risk -- --feeds real`, EPSS and KEV of 1 Oct 2026) | 1,006 findings critical or high under v1, 107 in Act or Attend under v2 (89% fewer), across 10 corpora and 4 samples (`benchmarks/out/risk-before-after.md`). With fixture feeds it was 56. |

The before and after figure is a proxy, not the exit gate. The corpora are deliberately vulnerable
applications, and reachability is not built, so library reach is "unknown". It also showed a gap:
OWASP Benchmark's servlets are not recognised as request handlers from their paths, so its injections
sit in Track* rather than Attend. Endpoint discovery (Phase 3) or reachability's entry points close that.

The real EPSS (2.6 MB, 381,682 scores) and KEV (1.7 MB, 1,731 entries) files were downloaded with your
OK on 2 October 2026 into `%LOCALAPPDATA%\spectra\feeds`. Measured on a sample, the full advisory store
takes about 256 MB in PostgreSQL without the raw OSV records and about 407 MB with them for real
vulnerabilities; most of it is npm's 238,000 malicious-package entries.

On 2 October 2026, with your OK, migration 0010 was applied to the main database and
`npm run feeds:import -- --raw none` filled it: all 289,072 OSV records, 32,560 EPSS scores, 1,731 KEV
entries, in 175 MB (the whole database is 187 MB). The scanner's snapshot was rebuilt from it (318,241
advisories, the previous file kept as `osv-snapshot.json.bak`) and every finding was scored: 6 Attend,
18 Track*, 24 Track.

**Not done in this slice**

- The fix-diff miner (ADV-04) and wheel metadata for import names: with reachability.
- A daily scheduler, and notifying an owner when a finding moves up: with WP-2.8.

**Next:** slice B, WP-2.2 reachability, which needs a decision about the frozen Python engine.

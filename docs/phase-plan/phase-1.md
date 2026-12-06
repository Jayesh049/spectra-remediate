# Phase 1: MVP scanner

**Source:** `docs/Phase_1_MVP_Scanner.md` · about 6 to 8 weeks in the document

## What this phase is

The first thing a customer touches. It has to be trustworthy more than complete: fewer findings, nearly all of
them real, delivered where developers already are, which is the pull request.

## What you can do at the end

- Connect a repository and see findings within ten minutes.
- Trust that scanning cannot harm us: the code is analysed in a sandbox with no network.
- See secrets and vulnerable dependencies alongside code findings, with a bill of materials.
- Get a pull request comment only about problems the change introduces, not the whole backlog.
- Watch a finding keep its identity as the file moves and the code around it changes.

## The steps

| # | Step | Work package |
|---|---|---|
| 1 | Scan runner and sandbox: fetch a repository at an exact commit, analyse it with no network and hard limits | WP-1.1 |
| 2 | Our own rules for the damaging weakness classes in Python and JavaScript or TypeScript, each with a vulnerable and a safe fixture | WP-1.2 |
| 3 | Secrets scanning across current files and git history, storing only hashes | WP-1.3 |
| 4 | Dependencies: a bill of materials and matching against known vulnerabilities | WP-1.4 |
| 5 | One finding format, and stable fingerprints so a finding survives edits and moves | WP-1.5 |
| 6 | Findings store and lifecycle: open, triaged, fixed, accepted, reopened | WP-1.6 |
| 7 | GitHub App and webhooks: scan on push and on pull request | WP-1.7 |
| 8 | Pull request checks and comments about new findings only | WP-1.8 |
| 9 | A first risk score, so the list has an order | WP-1.9 |
| 10 | The findings screen: review, filter, triage | WP-1.10 |

## What we build it with

- The sandbox: a container with no network, a read-only file system, a memory and time limit, and no secrets.
- Rules in a Semgrep-compatible format, run by an open engine, with fixture tests in the same file.
- Secrets: entropy and pattern rules over the working tree and history; only hashes and locations are stored.
- Dependencies: a bill of materials per ecosystem, matched against the OSV advisory feed.
- Fingerprints from the starter kit: tree-sitter structure, not line numbers.

## What we reuse

- Starter kit `safe_extract.py` (unpacking a repository archive that we do not trust), `fingerprint.py`,
  `github_utils.py` (webhook signature check and app tokens), and the `rules/` pack as the seed for our own.
- Our `packages/scan-rules` and `packages/finding-schema`, and the existing scan path in `apps/api`.
- The Phase 0 benchmark to prove every rule change makes things better, not worse.

## How we prove it works

**Tests**

- Rule fixtures: every rule has a vulnerable example it must flag and a safe look-alike it must not.
- `T-P1-SBX-01` to `T-P1-SBX-12`: hostile repositories (zip bombs, symlink escapes, huge files, a repository that
  tries to reach the network) are contained.
- `T-P1-SEC-05`: no raw secret value is ever stored.
- Fingerprints: a finding keeps its identity when the file moves, when lines are added above it, and when the
  surrounding function is renamed.
- Pull request behaviour: only new findings are commented on; an unchanged file produces no comment.

**Edge cases**

- An empty repository, a repository with no supported languages, and a 100k-line monorepo.
- A pull request that reverts a fix, so a finding reopens.
- A scan that times out, and a webhook delivered twice.

**Numbers to hit:** precision 80% or better and recall 60% or better on the benchmark for the top weakness
types; a 100k-line repository scanned in under ten minutes; pull request scans under three minutes.

## Completion gate

- The numbers above met on the benchmark.
- Every hostile fixture contained, and no raw secrets in the database.
- Three design partners connected a real repository and each confirmed at least five findings as real.
- Every new route covered by the cross-tenant walk from Phase 0.

## Not in this phase

Reachability, fix generation, runtime signals. Phase 1 is about finding real problems and showing them where
the work happens.

---

## What was built, and where it lives

| Step | Where |
|---|---|
| Safe unpacking of an untrusted repository, with hard limits | `apps/api/src/services/scan/tarReader.ts`, `safeExtract.ts`, `limits.ts` |
| Our own rules for Python and JavaScript or TypeScript | `scan/rules/catalog.ts`, the taint engine in `scan/taint.ts`, the runner in `scan/sast.ts` |
| Rule fixtures, vulnerable and safe cases side by side | `apps/api/test/fixtures/rules/` |
| Secrets, in the current files and in the history | `scan/secrets.ts`, `scan/gitHistory.ts` |
| Dependencies, bill of materials, advisory matching | `scan/dependencies.ts`, `scan/osv.ts`, snapshot in `data/osv/snapshot.json` |
| Fingerprints that survive editing | `scan/fingerprint.ts`, `scan/tokenize.ts` |
| Findings store and lifecycle | `db/migrations/0005_findings.sql`, `scan/store.ts` |
| Risk score v1 | `scan/risk.ts` |
| One scan, end to end, and the queued-job loop | `scan/pipeline.ts`, `scan/jobRunner.ts` |
| GitHub App, webhooks, pull request checks | `services/github/app.ts`, `webhook.ts`, `checks.ts` |
| API surface | `apps/api/src/routes/security.ts` |
| Findings screen | `apps/web/src/app/security/page.tsx` |

## What is different here from the source document, and why

The document's stack assumes Linux with Docker, gVisor and four third-party binaries. This machine has no
Docker and no room for them, so each was replaced by something we own and can test, and the container
arrangement is written down for the day it is deployed.

| Document | Here | Consequence |
|---|---|---|
| Opengrep with Semgrep-format rules | Our own rule engine, with taint tracking inside a function | No licence question at all; rules carry the metadata the document requires |
| Gitleaks | Our own detectors: shape, randomness and context | The same three signals; history is read with `git log -p` in the trusted runner |
| Syft and OSV-Scanner | Our own lockfile parsers, CycloneDX output, an offline advisory snapshot | Matching is reproducible and needs no network inside the scan |
| tree-sitter for fingerprints | A tokeniser written for the purpose | No native dependency, and the document's fingerprint examples reproduce exactly |
| Docker with gVisor, `--network none` | Hard limits, a scrubbed environment, and analysers that are pure functions with no network code | The kernel boundary is the one thing missing; it needs Linux plus Docker |

The fetch step is the one part that cannot be exercised here: downloading a repository tarball needs a GitHub
App installation token. The code that builds that request is written and tested, and a queued scan with no
local snapshot fails with a message that says exactly that.

## The numbers, as measured

**Tests: 190 passing, 0 failing, across 23 suites (`npm test`, about 6.5 seconds).**

| Suite | Tests | What it covers |
|---|---|---|
| T-P1-SBX | 18 | Symlink escapes, absolute and `..` paths, a gzip bomb, members that add up past the limit, too many files, 100-deep nesting, a 2 MB minified line, awkward names, devices, a corrupt header, a truncated archive, the unpacking deadline |
| T-P1-RUL | 11 | Every rule has fixtures and metadata; every `ruleid` line fires exactly once; every `ok` line fires none; flipping an annotation fails the run |
| T-P1-FP | 14 | A finding survives moving, renaming and reformatting; changes when the sink changes; two copies stay two findings; an Express callback is named by its route |
| T-P1-SEC | 9 | Six key formats plus generic credentials; placeholders ignored; one key in five files is one finding; a key only in history; no raw secret anywhere in the output |
| T-P1-SCA | 8 | Five lockfile formats; a known vulnerable version with its fix; a malicious package; a manifest with no lockfile; CycloneDX output |
| T-P1-LC | 11 | Ingest, regression, fixed on the main branch, false positives that stick, acceptances that expire, and a pull request scan that marks nothing fixed |
| T-P1-GH and T-P1-PR | 16 | Signature accepted, tampered and SHA-1 refused; redelivery handled once; App assertion claims; token scoped to one repository; rate-limit back-off; installation lookup before the tenant is known; and what a pull request is told |
| Webhook to findings | 6 | A signed push becomes one queued scan, the scan runs, its findings belong to that tenant, and a job with nothing to scan fails with a reason |
| T-P1-PERF | 3 | A hundred thousand lines, a pull-request sized change, an empty repository |
| Phase 0 suites | 94 | Tenant isolation, audit chain, migrations and the six-stage remediation workflow, all still green |

**Benchmark (corpus v0, now 21 labelled lines across seven weakness classes, in JavaScript and Python):**

| Scanner | Precision | Recall |
|---|---|---|
| `rules` (the Phase 1 pack) | **100%** | **100%** |
| `detector` (remediation path) | 100% | 100% |
| `sast` (the old scan route, kept for comparison) | 75% | 85.7% |

The Phase 1 gate is precision 80% and recall 60% on the top weakness types. The floors in
`benchmarks/thresholds.json` are set there, and the measured numbers are above them. The safe half of the
corpus, three files of look-alikes, produces no findings at all.

**Speed:** 107,662 lines in 1.65 seconds, about 65,000 lines a second, against a gate of ten minutes for a
hundred thousand lines. A pull-request sized change takes 41 ms against a gate of three minutes.

## Still open from this phase

- **The fetch step** needs a real GitHub App: credentials, the tarball download, and the calls that post the
  check run and the review comments. Everything they would send is built and tested.
- **The kernel boundary** (gVisor, `--network none`, a read-only mount) needs Linux with Docker.
- **WP-1.11**, partner onboarding and the exit-gate requirement that three design partners each confirm five
  real findings, is yours rather than build work.

# Evidence: what was built and how it is checked

This page backs each row of the [Proof in 60 seconds](../README.md#proof-in-60-seconds) table. Every claim links to the code that does it and to the test or command that checks it. Each section ends with what the work does not do yet.

All eight pieces were merged in [pull request #1](https://github.com/Jayesh049/spectra-remediate/pull/1). [CI](../.github/workflows/ci.yml) runs the type checks, the test suites and a detection benchmark on pushes to `main` and on pull requests. The full fix-acceptance results below come from a separate recorded run.

| # | Piece | Main code | Checked by |
| --- | --- | --- | --- |
| 1 | [Real pull requests](#1-real-pull-requests-on-github) | [`remediation/pullRequests.ts`](../apps/api/src/services/remediation/pullRequests.ts) | [spectra-demo#1](https://github.com/Jayesh049/spectra-demo/pull/1), webhook tests |
| 2 | [Fix-acceptance evaluation](#2-fix-acceptance-evaluation) | [`benchmarks/fix-accuracy.mjs`](../benchmarks/fix-accuracy.mjs) | `npm run bench:fix-accuracy` |
| 3 | [CWE Top 25 (2025) coverage](#3-cwe-top-25-2025-coverage) | [`rules/targets.ts`](../apps/api/src/services/scan/rules/targets.ts) | [`catalogue.test.ts`](../apps/api/test/catalogue.test.ts) |
| 4 | [LLM and AI-agent rules](#4-rules-for-llm-and-ai-agent-code) | [`rules/aiSecurity.ts`](../apps/api/src/services/scan/rules/aiSecurity.ts) | [`ai-security-rules.test.ts`](../apps/api/test/ai-security-rules.test.ts) |
| 5 | [Threat model of SPECTRA](#5-threat-model-of-spectra-itself) | [`agent-threat-model.md`](security/agent-threat-model.md) | Commands in its section 5 |
| 6 | [CycloneDX SBOM export](#6-cyclonedx-sbom-export) | [`routes/security.ts`](../apps/api/src/routes/security.ts) | [`sbom-export.test.ts`](../apps/api/test/sbom-export.test.ts) |
| 7 | [Machine time to a pull request](#7-machine-time-from-detection-to-pull-request) | [`benchmarks/time-to-fix.mjs`](../benchmarks/time-to-fix.mjs) | `npm run bench:time-to-fix` |
| 8 | [SOC 2 / ISO 27001 mapping](#8-soc-2-and-iso-27001-evidence-mapping) | [`soc2-iso27001-mapping.md`](compliance/soc2-iso27001-mapping.md) | [`compliance-summary.test.ts`](../apps/api/test/compliance-summary.test.ts) |

## 1. Real pull requests on GitHub

**What it does.** SPECTRA’s GitHub App can open PRs for approved console sessions or, when configured, in response to a push to the default branch. To open a pull request it asks GitHub for a token limited to that one repository, with write access to contents and pull requests only. The application leaves the merge decision to a maintainer.

**Where.** Pull requests for an approved session: [`pullRequests.ts`](../apps/api/src/services/remediation/pullRequests.ts). Pull requests for one finding, and automatic ones after a push to the default branch: [`remediate.ts`](../apps/api/src/services/remediate.ts). Signed GitHub webhooks: [`rawWebhooks.ts`](../apps/api/src/routes/rawWebhooks.ts).

**Proof.** [Jayesh049/spectra-demo#1](https://github.com/Jayesh049/spectra-demo/pull/1) was opened by the App on a deliberately vulnerable demo repository. It fixes 4 findings in 2 files (2 critical NoSQL injections, CWE-943; 2 XSS, CWE-79) and carries a security change-log. [CI passed](https://github.com/Jayesh049/spectra-demo/actions/runs/46665047799) and the PR merged on 2 December 2026. The public PR shows delivery, while the acceptance-tracking test below exercises how the system distinguishes edited and unedited merges. The PR alone cannot establish an independent review.

**Tests.** [`github-app.test.ts`](../apps/api/test/github-app.test.ts), [`webhook-flow.test.ts`](../apps/api/test/webhook-flow.test.ts), [`auto-pull-requests.test.ts`](../apps/api/test/auto-pull-requests.test.ts), [`pr-acceptance-tracking.test.ts`](../apps/api/test/pr-acceptance-tracking.test.ts).

**Not yet.** One demo repository so far, so the merge rates rest on very few pull requests.

## 2. Fix-acceptance evaluation

**What it measures.** The team hand-labelled a small set of fixtures. The [1 December 2026 run](../benchmarks/out/fix-accuracy.json) measures detection, adapter availability, static checks and selected runtime suites. A passing check is separate from maintainer acceptance. The full report is [`benchmarks/out/fix-accuracy.md`](../benchmarks/out/fix-accuracy.md).

| Stage | Result |
| --- | --- |
| Labelled vulnerabilities found | 21 of 21, with 0 false positives on fully labelled files |
| Adapter available | 14 eligible for an edit, 7 unsupported |
| Static checks passed (`proveStatically`) | 12 of 14 eligible cases passed. Two remained open because the database dialect was uncertain. |
| Real test suites on the fixed code | `node --check` 5 of 5; `vulnerable-mern` functional and NoSQL attack tests 5 of 5; `DotNetSecurityLab` xUnit tests 36 of 36 |
| Fake fixes (comment only) rejected | 14 of 14 |

**Where.** The funnel: [`benchmarks/fix-accuracy.mjs`](../benchmarks/fix-accuracy.mjs). Labels: [`benchmarks/corpus/manifest.json`](../benchmarks/corpus/manifest.json). The proof step: [`fixProof.ts`](../apps/api/src/services/remediation/fixProof.ts). The .NET lab: [`labs/DotNetSecurityLab`](../labs/DotNetSecurityLab).

**Reproduce.** `npm run bench:fix-accuracy`.

**Not yet.** Seven Python rules have no automatic fix yet. The labelled sets are small; they show the method, not industry-wide accuracy.

## 3. CWE Top 25 (2025) coverage

**What it does.** Marks each entry of the [MITRE CWE Top 25 (2025)](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html) as covered, partly covered, handled elsewhere or not applicable, and says why. The counts are read from the rules themselves, not typed in. Today: 6 covered, 5 partly covered (with the planned language waves named), 8 handled elsewhere (mostly authorization, which is decided at run time) and 6 not applicable (memory-safety bugs in languages that manage memory).

**Where.** Targets: [`targets.ts`](../apps/api/src/services/scan/rules/targets.ts). Table generator: [`scripts/cwe-coverage.mjs`](../scripts/cwe-coverage.mjs). The table is in the [README](../README.md#cwe-top-25-2025-coverage), and the console's Checks panel shows the same data.

**Tests.** [`catalogue.test.ts`](../apps/api/test/catalogue.test.ts): every CWE a rule reports belongs to an OWASP Top 10:2025 category; a target marked covered has a check behind it; both lists are complete (10 OWASP categories, 25 CWEs).

**Not yet.** Partly covered entries miss some languages, listed per row in the README table. NoSQL injection is mapped to CWE-943 rather than counted as SQL injection (CWE-89), so coverage is not inflated.

## 4. Rules for LLM and AI-agent code

**What it does.** Four static rules cover selected patterns in applications that call language models or run agents. The mapping uses the [OWASP LLM 2026](https://genai.owasp.org/top-10-for-llm-applications-2026/), [Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) and [MCP](https://owasp.org/projects/mcp-top-10) lists. Identifiers differ by edition. Four rules represent partial coverage.

| Rule | Finds | Mapped to |
| --- | --- | --- |
| `aise.generic.prompt.tainted-system-prompt` | Untrusted input reaching a system or developer prompt | OWASP LLM01:2026 Prompt Injection; Agentic ASI01 |
| `aise.generic.llm.improper-output-handling` | Model output flowing into code execution, HTML or SQL without checks | OWASP LLM10:2026 Improper Output Handling; Agentic ASI05 |
| `aise.generic.agent.excessive-agency-tool` | Agent tools that can run commands or write files with no approval step or allowlist | OWASP LLM03:2026 Excessive Agency; Agentic ASI02 |
| `aise.generic.mcp.unpinned-or-poisoned-server` | MCP servers that are unpinned, use plain `http://`, or carry poisoned tool descriptions | OWASP MCP03:2025 Tool Poisoning; LLM04:2026; Agentic ASI04 |

**Where.** [`aiSecurity.ts`](../apps/api/src/services/scan/rules/aiSecurity.ts), with a deliberately vulnerable sample in [`samples/vulnerable-ai-agent`](../samples/vulnerable-ai-agent).

**Tests.** [`ai-security-rules.test.ts`](../apps/api/test/ai-security-rules.test.ts) checks each rule fires on unsafe code and stays quiet on safe code (static prompts, sanitised output, pinned MCP configs), and that the sample triggers all four.

**Not yet.** These are static rules: they flag risky code; they do not run the model or test it with attacks.

## 5. Threat model of SPECTRA itself

**What it does.** SPECTRA reads untrusted code, may send some of it to a model, and writes to GitHub, so it is a target itself. The [threat model](security/agent-threat-model.md) lists the assets and trust boundaries, then 8 threats with the control in the code for each:

| Threat | Control (examples) |
| --- | --- |
| T1 Prompt injection hidden in scanned code | When the gate is on, a Python service scores the text of each model call and neutralises hostile parts first ([`spectra_analysis/gate`](../apps/ml-python/spectra_analysis/gate)) |
| T2 Secrets sent to a model provider | The same gate replaces secrets with placeholders before the call, and replies are stored still redacted |
| T3 Unsafe or over-broad AI edits | Deterministic adapters generate fixes. Edits use scope and syntax guards. Console sessions require approval. Connected workflows may open PRs automatically, with merge left to maintainers |
| T4 Abuse of GitHub branches and pull requests | Fix branches must be named `aise/fix/…` and can never be the base branch; unsafe file paths are refused; least-privilege tokens; no auto-merge |
| T5 One tenant reading another's data | Every request runs inside its tenant; PostgreSQL forces row-level security on tenant tables |
| T6 Malicious archives (zip slip, zip bombs) | Safe extraction with size and path limits ([`safeExtract.ts`](../apps/api/src/services/scan/safeExtract.ts)) |
| T7 SSRF from probes and the API client | Requests go only to verified hosts; internal and cloud-metadata addresses are rejected |
| T8 Escape during runtime verification | Checks run in a throwaway container with no network, dropped capabilities, resource limits and no host secrets (when Docker or Podman is present) |

**Proof.** Section 5 of the threat model lists the commands that test each control.

**Not yet.** Section 4 lists the remaining risks honestly. For example, the model-call gate is behind a flag that is off by default, so a deployment that uses LLM features has to turn it on; and without Docker or Podman, container checks report "not run" and the proof falls back to static checks.

## 6. CycloneDX SBOM export

**What it does.** Exports a software bill of materials (CycloneDX 1.5 JSON) for a scan or for a project's latest scan. Each dependency has a package URL; each known vulnerability is linked to the dependency it affects, with its CWE numbers, ratings and the team's triage decision.

**Where.** `GET /security/scans/:id/sbom` and `GET /security/projects/:id/sbom` in [`routes/security.ts`](../apps/api/src/routes/security.ts); the BOM is built in [`dependencies.ts`](../apps/api/src/services/scan/dependencies.ts). Download buttons are on the console's Security and Downloads pages.

**Tests.** [`sbom-export.test.ts`](../apps/api/test/sbom-export.test.ts): the file is valid CycloneDX 1.5, vulnerabilities point at real components, another tenant gets 404, and a project with no scan gets 404.

**Not yet.** CycloneDX 1.5 only; no SPDX export.

## 7. Machine time from detection to pull request

**What it does.** Times the whole path from upload to an open pull request, on the `vulnerable-mern` sample, 5 consecutive local runs with simulated GitHub ([`time-to-fix.md`](../benchmarks/out/time-to-fix.md)):

| Stage | Median |
| --- | --- |
| Upload | 21 ms |
| Scan and analyse | 48 ms |
| Approve | 15 ms |
| Generate fixes | 48 ms |
| Static proof | 10 ms |
| Deliver | 41 ms |
| Open pull request | 13 ms |
| **End to end** | **193 ms** (p90: 815 ms); 4 findings found and 4 fixed per run |

The live product reports the same idea from real data: `GET /remediation/metrics/pull-requests` returns the median time from detection to pull request and the median time to merge, and the console shows them.

**Where.** [`benchmarks/time-to-fix.mjs`](../benchmarks/time-to-fix.mjs); the metric is computed in [`pullRequests.ts`](../apps/api/src/services/remediation/pullRequests.ts).

**Measurement boundary.** The benchmark uses a simulated GitHub transport. It excludes network delays, remote CI and human review. The numbers cannot estimate time saved by developers.

## 8. SOC 2 and ISO 27001 evidence mapping

**What it does.** Maps controls to the tables, code and commands that give evidence for them: SOC 2 CC6.1, CC6.2, CC6.3, CC7.2 and CC8.1; ISO/IEC 27001:2022 A.5.15, A.8.9, A.8.25, A.8.28 and A.8.32. The evidence includes the hash-chained audit log, role-based access (5 roles), the approval step for console sessions, the reason recorded for every finding decision, and pull requests that a person must merge.

**Where.** The mapping: [`soc2-iso27001-mapping.md`](compliance/soc2-iso27001-mapping.md). `GET /audit/compliance-summary` (needs the `audit.read` permission) returns live counts for the signed-in tenant: whether the audit chain verifies, approved sessions, pull requests opened without auto-merge, and reasoned decisions.

**Tests.** [`compliance-summary.test.ts`](../apps/api/test/compliance-summary.test.ts): the permission is enforced, the audit chain is verified, counts stay inside one tenant, and the document opens with its non-certification notice.

**Not yet.** This is an evidence map for review. SPECTRA is not certified or audited.

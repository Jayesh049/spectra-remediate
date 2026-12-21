# SPECTRA Remediate

**A code review workflow for application security teams.** SPECTRA proposes a patch when it has a supported fix, runs static checks on the change and leaves the merge to a maintainer. Unsupported findings stay open with a reason.

[Demo pull request](https://github.com/Jayesh049/spectra-demo/pull/1) · [Recorded walkthrough](https://youtu.be/y8e8Ws2NfEU) · [Project site](https://spectra-remediate-site.onrender.com) · [Local setup](#run-it-locally) · [Documentation](docs/README.md) · [CI](https://github.com/Jayesh049/spectra-remediate/actions/workflows/ci.yml)

## What it does

A reviewer needs to know **what changed, what was checked and what still needs judgement**. The console puts the original and proposed code side by side. A deterministic adapter generates the edit. Optional language models help with triage and explanations.

In a [demonstration repository](https://github.com/Jayesh049/spectra-demo/pull/1), the GitHub App opened a pull request for four findings across two files. [CI passed](https://github.com/Jayesh049/spectra-demo/actions/runs/46665047799) and the PR merged. This is one example of delivery. It cannot establish a production acceptance rate.

<details>
<summary>See the review screen and the proposed change</summary>

![The review screen shows a side-by-side diff in server.js, the reason for the change and a regenerate button.](docs/assets/remediate-before-after.png)

[![Open the recorded SPECTRA walkthrough](docs/assets/demo-video-thumbnail.jpg)](https://youtu.be/y8e8Ws2NfEU)

</details>

## Proof in 60 seconds

The project team labelled its own fixtures. The [recorded results](benchmarks/out/fix-accuracy.json) below describe the **2026-12-01** run. They measure different stages of the same workflow.

| Stage | Result | Interpretation |
| --- | --- | --- |
| Labelled findings detected | 21/21 | Recall on this small fixture set only. |
| Findings with a supported adapter | 14/21 | Seven findings stayed open without an adapter. |
| Eligible changes that passed static checks | 12/14 | Two cases stayed open because the database dialect was ambiguous. |
| Comment-only controls rejected | 14/14 | These controls changed comments while leaving the underlying problem in place. |

A static pass cannot establish runtime correctness. The [evaluation report](benchmarks/out/fix-accuracy.md) separates static checks from the JavaScript and .NET test suites. The project has no independent accuracy estimate here.

| Review question | Evidence |
| --- | --- |
| Where did a patch land? | [Example PR](https://github.com/Jayesh049/spectra-demo/pull/1) and [PR tracking](apps/api/src/services/remediation/pullRequests.ts) |
| What happens when a fix is uncertain? | [Recorded refusals](benchmarks/out/fix-accuracy.json) |
| How much of the catalogue is covered? | [CWE Top 25 mapping](#cwe-top-25-2025-coverage) and [catalogue test](apps/api/test/catalogue.test.ts) |
| What does the AI component do? | [AI architecture](docs/architecture/ai-ml-plane.md) and [read-only MCP contracts](apps/ml-python/tests/test_mcp_contracts.py) |
| Which assumptions matter at deployment? | [Threat model and residual risks](docs/security/agent-threat-model.md) |
| What can a reviewer export? | [CycloneDX SBOM checks](apps/api/test/sbom-export.test.ts) |
| What did the timing include? | [Local test with simulated GitHub](benchmarks/out/time-to-fix.md) |
| How do controls map to evidence? | [SOC 2 and ISO 27001 mapping](docs/compliance/soc2-iso27001-mapping.md) for review only. No certification is claimed. |

[Follow each claim to its implementation, tests and limitations.](docs/evidence.md)

## How it works

```mermaid
flowchart TD
  Input["Authorised code or sample"] --> Review["Fastify API and review workflow"]
  Review --> Adapter{"Supported edit?"}
  Adapter -- No --> Open["Leave open with a reason"]
  Adapter -- Yes --> Check{"Static checks pass?"}
  Check -- No --> Open
  Check -- Yes --> Output["Proposed diff"]
  Output --> Download["Download a revised copy"]
  Output --> PR["GitHub pull request"]
  PR --> Human["Maintainer decides whether to merge"]
```

### Delivery modes

- **Console.** An operator reviews a session and approves findings before generation. The console can deliver a revised copy with a change log or open a PR.
- **Connected repository.** A configured default-branch workflow can open PRs automatically. [Tests](apps/api/test/auto-pull-requests.test.ts) cover duplicate suppression. Opening a PR and merging it are separate decisions.

### Repository map

| Component | Responsibility |
| --- | --- |
| Next.js and React in `apps/web` | Review sessions, diffs, decisions and downloads |
| TypeScript and Fastify in `apps/api` | Tenant context, workflow, GitHub integration and audit events |
| PostgreSQL in `apps/api/src/db` | Tenant row-level security and a hash-chained audit log |
| `packages/` and `apps/worker` | Shared schemas, deterministic adapters and background work |
| Python in `apps/ml-python` | Optional model-call checks and read-only MCP tools |
| `site/` | Static marketing site, built separately from the console |

**Model policy matters.** The Python quarantine gate is opt-in. When the flag is off, permitted model calls can bypass the gate. Before using model features with sensitive material, review the [tenant policy and gateway](apps/api/src/services/ai/gateway.ts), configure the sidecar and verify `ALG_QUARANTINE_GATE_ENABLED=true`. The [flag implementation](apps/api/src/services/algorithms/settings.ts) and [threat model](docs/security/agent-threat-model.md) spell out the assumptions. Distinguish a skipped runtime check from a passing one.

## Try it

Start with the [recorded walkthrough](https://youtu.be/y8e8Ws2NfEU) and the [demo PR](https://github.com/Jayesh049/spectra-demo/pull/1). Use synthetic sample code only in a shared demo. Keep private repositories, credentials and customer data out of it.

## Run it locally

For authorised development, use Node.js 20 or newer (CI uses 22), npm and an isolated local PostgreSQL database. CI uses Python 3.12 for Python components. The .NET lab has a separate .NET 10 SDK requirement. Check the [licence](LICENSE) before using the source.

**1. Prepare the workspace.** Run these commands from the repository root. Copy the example only on a fresh checkout. Set local values in the untracked file before starting the services.

```bash
npm ci
npm run build:packages
cp -n .env.example .env
```

**2. Start the local database.** Leave this terminal running. The embedded server uses port 5433 by default. Confirm that the database settings refer to your disposable local database before you migrate or seed.

```bash
npm run db:pg
```

**3. Prepare fixtures and start the API in another terminal.**

```bash
npm run db:migrate
npm run seed
npm run pack:samples
npm run dev:api
```

**4. Start the console in a third terminal.**

```bash
npm run dev:web
```

Open `http://localhost:3000` with the local account defined by the [seed script](apps/api/src/db/seed.ts). The API listens on port 4000. Use the [sample index](samples/README.md) and [console guide](docs/ops/console-operator-guide.md) for a local review. To preview the separate marketing site, run `npm run site` in another terminal and open `http://localhost:8080`. Stop each foreground process with Ctrl+C.

## Tests (selected)

The first command needs only Node.js and the checked-in files. It compares the displayed results with the recorded JSON and checks the documented npm commands. It does not run the benchmark.

```bash
node --test docs/check-evidence.test.mjs
npm run typecheck
npm run test:core
npm run test:api-client -w @aisecurity/api
npm run site:check
```

For the application tests, follow the database, dependency and fixture preparation in [CI](.github/workflows/ci.yml). Keep a dedicated test database. See [contribution notes](CONTRIBUTING.md) for documentation changes.

## Evaluation & Benchmarks

The [local timing report](benchmarks/out/time-to-fix.json) recorded **193.35 ms median** and **815 ms p90** across **5 runs** on one sample. The GitHub transport was simulated. These figures exclude real network latency, remote CI and human review. The [PR metrics implementation](apps/api/src/services/remediation/pullRequests.ts) separately tracks elapsed time and merge outcomes from repository events.

## Deploy on Render

The [blueprint](render.yaml) separates the marketing site, console and API. See the [deployment guide](docs/deploy/render.md) or [manual setup](docs/deploy/render-manual.md) for configuration. Use unique secrets and a dedicated database per environment. Never reuse the demo account on a production service.

## Security

Report sensitive issues privately using [SECURITY.md](SECURITY.md). Review the [threat model](docs/security/agent-threat-model.md) before connecting repositories or enabling providers.

## Author

Built by [Jayesh Kumar Singh](https://github.com/Jayesh049).

## License

Copyright (c) 2026 AI Security / SPECTRA Remediate. All rights reserved. See [LICENSE](LICENSE) for the proprietary terms. Public visibility does not grant permission to copy, modify or redistribute the software.

## CWE Top 25 (2025) coverage

<details>
<summary>Expand the generated rule catalogue and known coverage gaps</summary>

Source: [MITRE 2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html) (checked `2026-12-01`).
Reproduce this table directly from `buildCatalogue()` via:

```bash
node --import tsx scripts/cwe-coverage.mjs
```

| Rank | CWE | Weakness | Status | Evidence / Notes |
|---:|---|---|---|---|
| 1 | CWE-79 | Cross-site scripting | Covered | 16 code/template/SQL rule(s); stacks: C# / .NET, Go, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby |
| 2 | CWE-89 | SQL injection | Covered | 9 code/template/SQL rule(s); stacks: C# / .NET, Go, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby, SQL |
| 3 | CWE-352 | Cross-site request forgery | Partly covered | 1 code/template/SQL rule(s); stacks: C# / .NET, Java / Kotlin, Python; planned gaps: JavaScript / TypeScript (wave 5), PHP (wave 3), Go (wave 3), Ruby (wave 3) |
| 4 | CWE-862 | Missing authorization | Handled elsewhere | Who may do what is decided at run time: Phase 2 maps which routes reach which data, Phase 3 watches real requests. |
| 5 | CWE-787 | Out-of-bounds write | N/A (managed memory) | A memory-safety bug: JavaScript, Python, Java, Kotlin, C#, PHP, Go and Ruby manage memory themselves. |
| 6 | CWE-22 | Path traversal | Covered | 10 code/template/SQL rule(s); stacks: C# / .NET, Go, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby |
| 7 | CWE-416 | Use after free | N/A (managed memory) | A memory-safety bug: JavaScript, Python, Java, Kotlin, C#, PHP, Go and Ruby manage memory themselves. |
| 8 | CWE-125 | Out-of-bounds read | N/A (managed memory) | A memory-safety bug: JavaScript, Python, Java, Kotlin, C#, PHP, Go and Ruby manage memory themselves. |
| 9 | CWE-78 | OS command injection | Covered | 7 code/template/SQL rule(s); stacks: C# / .NET, Go, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby |
| 10 | CWE-94 | Code injection | Partly covered | 11 code/template/SQL rule(s); stacks: C# / .NET, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby; planned gaps: PHP (wave 3), Go (wave 3), Ruby (wave 3) |
| 11 | CWE-120 | Classic buffer overflow | N/A (managed memory) | A memory-safety bug: JavaScript, Python, Java, Kotlin, C#, PHP, Go and Ruby manage memory themselves. |
| 12 | CWE-434 | Unrestricted file upload | Partly covered | 1 code/template/SQL rule(s); stacks: C# / .NET, Java / Kotlin, JavaScript / TypeScript, Python; planned gaps: PHP (wave 3), Go (wave 3), Ruby (wave 3) |
| 13 | CWE-476 | NULL pointer dereference | Handled elsewhere | In these languages it is a crash (NullReferenceException, TypeError), found by tests rather than a security rule. |
| 14 | CWE-121 | Stack-based buffer overflow | N/A (managed memory) | A memory-safety bug: JavaScript, Python, Java, Kotlin, C#, PHP, Go and Ruby manage memory themselves. |
| 15 | CWE-502 | Deserialization of untrusted data | Partly covered | 7 code/template/SQL rule(s); stacks: C# / .NET, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby; planned gaps: Go (wave 3) |
| 16 | CWE-122 | Heap-based buffer overflow | N/A (managed memory) | A memory-safety bug: JavaScript, Python, Java, Kotlin, C#, PHP, Go and Ruby manage memory themselves. |
| 17 | CWE-863 | Incorrect authorization | Handled elsewhere | Who may do what is decided at run time: Phase 2 maps which routes reach which data, Phase 3 watches real requests. |
| 18 | CWE-20 | Improper input validation | Handled elsewhere | Too general to report on its own: each injection rule reports the specific place missing validation leads to. |
| 19 | CWE-284 | Improper access control | Handled elsewhere | Who may do what is decided at run time: Phase 2 maps which routes reach which data, Phase 3 watches real requests. |
| 20 | CWE-200 | Exposure of sensitive information | Partly covered | 2 code/template/SQL rule(s); stacks: C# / .NET, Java / Kotlin, JavaScript / TypeScript, Python; planned gaps: PHP (wave 3), Go (wave 3), Ruby (wave 3) |
| 21 | CWE-306 | Missing authentication for critical function | Handled elsewhere | Who may do what is decided at run time: Phase 2 maps which routes reach which data, Phase 3 watches real requests. |
| 22 | CWE-918 | Server-side request forgery | Covered | 7 code/template/SQL rule(s); stacks: C# / .NET, Go, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby |
| 23 | CWE-77 | Command injection | Covered | 7 code/template/SQL rule(s); stacks: C# / .NET, Go, Java / Kotlin, JavaScript / TypeScript, PHP, Python, Ruby |
| 24 | CWE-639 | Authorization bypass through user-controlled key | Handled elsewhere | Who may do what is decided at run time: Phase 2 maps which routes reach which data, Phase 3 watches real requests. |
| 25 | CWE-770 | Allocation of resources without limits or throttling | Handled elsewhere | Rate limiting and quota throttling depend on runtime gateway policy; algorithmic ReDoS consumption is covered under CWE-1333/400 and uploads enforce byte/member limits. |

The catalogue maps NoSQL findings to [CWE-943](https://cwe.mitre.org/data/definitions/943.html) separately from SQL injection. This table records rule availability. It cannot establish detection accuracy across projects.

</details>

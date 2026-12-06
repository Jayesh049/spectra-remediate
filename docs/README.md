# Documentation

Start with the [project README](../README.md) or [HOW_TO_USE.md](../HOW_TO_USE.md). This page lists everything else, in the order a reviewer is likely to need it.

## Proof and security

| Document | What it covers |
| --- | --- |
| [Evidence](evidence.md) | The eight engineering claims in the README, each with its code, tests and limits |
| [Threat model](security/agent-threat-model.md) | How SPECTRA itself could be attacked (prompt injection, secret leaks, unsafe edits, GitHub abuse, tenant leaks, malicious archives, SSRF, container escape) and the controls in the code |
| [SOC 2 and ISO 27001 mapping](compliance/soc2-iso27001-mapping.md) | Which tables, code paths and commands give evidence for each control (an evidence map, not a certification) |
| [Security policy](../SECURITY.md) | How to report a vulnerability |

## Architecture

| Document | What it covers |
| --- | --- |
| [Engine deliverables](architecture/engine-deliverables.md) | The scan and fix engine, part by part, recorded from executed results |
| [AI/ML plane](architecture/ai-ml-plane.md) | Where models help (triage, ranking, explanations) and why deterministic rules and fix adapters stay in charge |
| [Multi-variant fixes and local verify](architecture/variant-verify.md) | Several fix variants per project, and checking them locally with free tools |
| [Uploads up to 10 GB](architecture/uploads.md) | How large uploads were made to work after a 497 MB project was refused |
| [API client](architecture/api-client.md) | The request workspace inside the console (collections, environments, Postman import, history) |
| [Real-time defensive engine](architecture/realtime-engine.md) | Observing a running application through SPECTRA's own proxy and .NET observer |

## Algorithms

| Document | What it covers |
| --- | --- |
| [Algorithms overview](algorithms/README.md) | The ten algorithms designed for SPECTRA and where they plug in |
| [Blueprint](algorithms/blueprint/README.md) | One page per algorithm (CLEANSE-INFER, PATHWEAVE, EDGEMAP, VERDICT-MEMORY, TWIN-RUN, QUARANTINE-GATE, ROUTE-PULSE, CONSTELLATE, TIDEWALL, SEAL) with diagrams |
| [Implementation plan](algorithms/plan/README.md) | The order they are built in (P1 to P6) |

## Roadmap

| Document | What it covers |
| --- | --- |
| [Phase plan](phase-plan/README.md) | The product in phases, from foundations (Phase 0) to approved response (Phase 6) |
| [Coverage waves](phase-plan/coverage-waves.md) | Which languages get which checks, and when |

## Console operators

| Document | What it covers |
| --- | --- |
| [How to use (fast path)](ops/HOW_TO_USE.md) | One-page operator path into the Built consoles |
| [Console operator guide](ops/console-operator-guide.md) | Index of how-tos for every Built console route |
| [Synthetic training fixtures](ops/synthetic-training-fixtures.md) | Demo-only partner measurement examples (never real exit claims) |
| [Sample repositories](../samples/README.md) | Vulnerable demos + MCP + Newman packs |

## Running it

| Document | What it covers |
| --- | --- |
| [Deploy on Render](deploy/render.md) | Blueprint deploy of the site, console and API |
| [Manual Render setup](deploy/render-manual.md) | The same, step by step without the Blueprint |
| [Marketing site](marketing-site.md) | Why the site is separate from the console, and how they link |

## QA records

Screenshots from manual QA passes, kept as evidence of what was checked:

- [`qa-remediation/`](qa-remediation): the Remediate flow end to end (analyse, review, proposed changes, deliver, phone width).
- [`qa-bugs/`](qa-bugs): bugs found in QA, with before and after screenshots.

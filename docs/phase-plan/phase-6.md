# Phase 6: Approved response

**Source:** `docs/Phase_6_Approved_Response_Workflows.md` · about 6 weeks in the document

## What this phase is

Detection without response leaves the customer to do the last and most urgent step by hand. Automation without
control is worse: one false positive that blocks their biggest client loses the account. This phase builds the
middle path: actions proposed automatically, approved by a person, applied with a timer, and undone
automatically or with one click.

## What you can do at the end

- Turn an incident into a proposed action, see exactly what it would do, and approve it.
- Know that every block expires on its own, and can be undone at once.
- Show an auditor who changed what, when, why and on whose approval.
- Stop everything with one switch.

## The steps

| # | Step | Work package |
|---|---|---|
| 1 | Playbooks stored as data, with a schema that refuses unsafe designs | WP-6.1 |
| 2 | The engine: plan as a dry run, collect approvals, apply in order, undo if a later step fails, expire on time, detect drift | WP-6.2 |
| 3 | Safety controls: targets that can never be blocked, rate limits per playbook, and paging a human when a limit is hit | WP-6.3 |
| 4 | Adapters: web firewall, identity provider, ticketing, paging, chat and code hosting | WP-6.4 |
| 5 | Customer-side permissions, least privilege, protected against being tricked into acting for someone else | WP-6.5 |
| 6 | Change records and evidence export | WP-6.6 |
| 7 | Playbook editor, dry-run reports and the approvals screen | WP-6.7 |
| 8 | Two weeks of dry run with a design partner, then a game day | WP-6.8 |

## What we build it with

- Playbooks as validated data, never free-text expressions: a schema refuses a block without an expiry, and an
  irreversible action without an admin approval.
- Every action has a matching undo, and the engine runs the undo when a later step fails.
- Adapters kept behind a contract test each, recorded from the real provider.

## What we reuse

- Starter kit `playbook_schema.py` and `playbooks.py` (dry run, approvals, expiry, compensation, limits).
- The Phase 5 approval service and its two-person rule, unchanged.
- Phase 0's audit log as the base for change records.

## How we prove it works

**Tests**

- Every playbook runs as a dry run first, and the dry run matches what the real run does.
- Rollback and expiry succeed in every test, including when the provider is slow or returns an error.
- `T-P6-SEC-03`: no adapter credential appears in any log or model call.
- The kill switch, the rate limits and the protected targets all proven under game-day conditions.

**Edge cases**

- A provider that reports success but did nothing, caught by drift detection.
- An approval granted after the action's window has closed.
- Two playbooks trying to act on the same target at once.
- A block whose expiry passes while the platform was down, which must still be undone on restart.

## Completion gate

- Two weeks of dry run with a design partner and no disputed actions in the final week.
- Rollback and expiry at 100% in tests and on game day.
- Every live action traceable from alert to approver to change record to the provider's own reference.
- No adapter credential in any log or model call.

Living scorecard: phase-gates-status.md. Console badge: **Built** (human scorecard 2026-12-05).

## Eng proof (Bar B)

| Area | IDs / command | Note |
|---|---|---|
| Schema / dry-plan | `T-P6-SCH-*`, `T-P6-SEC-01…03` | `test:response` / `response-schema.test.ts` |
| Credential scrub | `T-P6-SEC-03b` | dry-plan + apply + executions + change records |
| Protect / kill / parity | `T-P6-PROT-*`, `T-P6-KILL-*`, `T-P6-PARITY-*` | Same |
| Game-day API | `T-P6-GAME-*` | `game-day-log.test.ts` + console write path; apply auto-record is **not** rollback (`rollbackOk: false` until kill/undo/explicit exercise) |
| Dry-run ledger stub | `T-P6-DR-LEDGER-*` | `dry-run-ledger.test.ts` + `/platform/response/dry-run-ledger` + `/export` CSV/JSON + console panel; `opsEvidenceFiled` always false |
| Rate limits / page | `T-P6-RATE-*` | `rate-limits.test.ts` + live apply gate + `/platform/response/pages`; partner GD rate exercise still open |
| Trace chain | `T-P6-TRACE-01` | optional `alertId` on plan → approval provenance → change `detail` (`alertId`/`approvalId`/`providerRef`) |
| Mid-apply compensate | `T-P6-COMP-01` | `applyExecution` undoes earlier steps via `compensateInReverseOrder` when a later step fails |
| Expiry / drift sweep | `T-P6-EXP-01`, `T-P6-DRIFT-01` | `response-sweep.test.ts` + POST `/platform/response/sweep`; step `ttlSeconds` wired into FakeWaf plan |
| Partner honesty | `T-P6-PARTNER-STUB` | `GET /platform/response/game-day` `partnerGates` + `/response` panel; Built via scorecard; evidence `ops evidence not filed` |

## Human scorecard (2026-12-05)

Product owner unblocked Phase 6 → **built**. Partner dry run (`T-P6-DR-01`) and staging game day (`T-P6-GD-01`) are **waived for Built** and remain recommended diligence. See phase-6-partner-blockers.md.

Partner runbook stub: ../ops/phase6-partner-dry-run-gameday-runbook.md. Handoff: partner-handoffs/06-response.md.

## Eng complete (built via scorecard)

All eng-closeable Phase 6 items above are met (SCH/SEC/PROT/KILL/PARITY, SEC-03b, game-day API, dry-run ledger + export, RATE/TRACE/COMP/EXP/DRIFT, `T-P6-PARTNER-STUB`). **Badge is Built** via human scorecard; do not reopen without reversing the scorecard waiver. Do not set filed ops evidence without real partner evidence.

## Not in this phase

Enterprise sign-on, compliance evidence and deployment options. Those are Phase 7, which starts in parallel
when the first large customer asks.

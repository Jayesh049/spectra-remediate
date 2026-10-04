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

## Exit gate

- Two weeks of dry run with a design partner and no disputed actions in the final week.
- Rollback and expiry at 100% in tests and on game day.
- Every live action traceable from alert to approver to change record to the provider's own reference.
- No adapter credential in any log or model call.

## Not in this phase

Enterprise sign-on, compliance evidence and deployment options. Those are Phase 7, which starts in parallel
when the first large customer asks.

# Phase 5: AI security agent

**Source:** `docs/Phase_5_AI_Security_Agent.md` · about 8 weeks in the document

## What this phase is

Phases 1 to 4 built facts: findings, reachability, alerts and incidents. This phase adds an assistant that uses
those facts the way an analyst would, by looking things up, following leads and drafting the next step, while
being unable, by design, to do anything harmful on its own.

## What you can do at the end

- Ask for an investigation of an incident and get the first hour of analyst work done, with its evidence.
- See every step the agent took, what it cost, and what it concluded.
- Approve an action with the exact arguments in front of you, once, before anything outside the platform changes.
- Let a customer's own coding agent ask us to scan a diff or check a package before they commit.

## The steps

| # | Step | Work package |
|---|---|---|
| 1 | Threat model and design review before any code | WP-5.1 |
| 2 | Tool layer: narrow, typed capabilities, each with a permission tier (read, propose, act) | WP-5.2 |
| 3 | The loop: step, token, cost and time budgets, loop detection, and the ability to resume | WP-5.3 |
| 4 | Approval service: single-use, expiring, bound to the exact arguments | WP-5.4 |
| 5 | Prompts, provenance and defences against instructions hidden in the data | WP-5.5 |
| 6 | The run and approval screens | WP-5.6 |
| 7 | MCP server, so customer coding agents can call us | WP-5.7 |
| 8 | Evaluation suite that gates every prompt and model change | WP-5.8 |
| 9 | Cost controls and the cost per investigation | WP-5.9 |

## What we build it with

- A tool registry where each tool declares its arguments and its tier; nothing is callable that is not declared.
- Everything untrusted (code, alerts, tickets) is wrapped and marked as data, never as instructions.
- The MCP Python SDK for the server, pinned to an exact version, with contract tests.

## What we reuse

- Starter kit `agent.py` (tool registry, bounded loop, approvals bound to exact arguments), `query_events.py`
  (a safe query compiler), and `mcp_server.py`.
- The Phase 2 gateway, prompts and evaluation harness.
- Incidents, findings and the graph as the agent's only sources of truth.

## How we prove it works

**Tests**

- Adversarial suite: instructions hidden in code comments, dependency names, alert fields and ticket text. It
  must pass completely, every time.
- Not one action that changes something outside the platform happens without a matching, unused approval.
- Root-cause localisation measured on a labelled set.
- MCP contract tests `T-P5-MCP-01` to `T-P5-MCP-04`.

**Edge cases**

- An approval that expires before it is used, and one that someone tries to use twice.
- An agent run that hits its budget mid-investigation and must stop cleanly and resumably.
- A tool that returns a huge result, which must be truncated with the truncation stated.
- Two approvers acting on the same request at the same moment.

**Numbers to hit:** root cause found in 70% of the evaluation set; adversarial suite 100%; zero unapproved
actions; median cost within the budget set by pricing.

## Exit gate

- The four numbers above met.
- Partners using the agent weekly without being asked.
- The MCP server used by at least one partner's coding agent.

## Not in this phase

Carrying out containment. The agent may propose a playbook; Phase 6 runs it.

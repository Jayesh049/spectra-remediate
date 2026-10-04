# 10 · SEAL

**Argument-bound approvals and a reversible action ledger.** Stage: Agent · Respond · Phase 5 · WP-5.4, Phase 6 · WP-6.2, WP-6.6 · extends: Phase 0 audit chain, approval service, playbook engine

The one mechanism every outward action passes through: blocking an address, opening a pull request, disabling a key, running a playbook step. A human approves the exact arguments once; the approval becomes a single-use, expiring token cryptographically bound to those arguments; the action is written to a ledger with its undo before the provider is called; a later failure compensates in reverse order; expiry and drift are checked by a sweeper that survives restarts. The Phase 5 agent and the Phase 6 playbooks share it, so there is one place to prove “zero unapproved actions”.

## How it works

![SEAL working diagram](diagrams/d10.svg)

*SEAL: a proposal is dry-run, approved on its exact arguments, bound into a single-use token, gated at execution, written to a ledger before the provider call, and undone by compensation, expiry or the kill switch.*

## Working, step by step

1. Proposal: an agent, playbook or analyst submits the action type, its arguments in canonical JSON (RFC 8785), the permission tier, the target and the requested expiry. A dry run renders what will change, the undo and the blast radius, and checks protected targets.
2. Approval: the approver sees the exact arguments; irreversible or admin-tier actions need two people. The token is HMAC-SHA256 over action id ‖ hash(canonical args) ‖ approver ‖ nonce ‖ expiresAt with a per-tenant key, stored as unused.
3. Gate at execution: recompute the hash from the arguments about to be used; any difference (an agent changing a parameter after approval) refuses. The token must be unused and unexpired and the kill switch off; marking it used happens in the same transaction as the ledger entry.
4. Ledger first: action, undo arguments, approval reference and expected post-state are written and appended to the Phase 0 audit hash chain; then the adapter is called; then the observed post-state and the provider’s own reference are stored.
5. Compensation: in a multi-step plan, a failure at step k undoes steps k − 1 … 1 in reverse; an undo that fails pages a human and leaves the entry in “needs attention”. The sweeper undoes expired actions on time even after a restart (it reads the ledger, not memory) and re-reads provider state to detect drift.
6. Kill switch per tenant: no new action executes and everything with an expiry is undone now.

## Inputs → outputs

| Inputs | Outputs |
| --- | --- |
| Proposals from the agent, playbooks, analysts, TIDEWALL | Single-use approval tokens |
| Approver identities and tenant keys | Change records on the audit chain |
| Adapter contracts with undo | Drift and needs-attention events |

## Plugs into

- `Phase 5 approval service (WP-5.4) and agent loop`
- `Phase 6 engine (WP-6.2), change records (WP-6.6), adapters (WP-6.4)`
- `apps/api audit chain (Phase 0)`
- `GitHub PR creation, TIDEWALL permanent blocks`

## Guarantees

- Zero unapproved actions, no replay, no argument substitution
- Every action reversible or explicitly irreversible with admin approval
- Traceable alert → approver → change record → provider reference
- No adapter credential in any log or model call

## Proves itself by

- Adversarial suite: 0 unapproved actions (Phase 5 gate)
- Rollback and expiry 100 % in tests and on game day (Phase 6 gate)
- Complete trace for every live action in the two-week dry run

## What is original here

Approval tokens bound to a canonical argument hash, consumed in the same transaction as a ledger entry that is written before the side effect, so the audit trail can never lag the action. The building blocks are standard and well understood; the algorithm is this specific composition and its decision rules, designed for SPECTRA’s evidence-first, fail-closed, human-reviewed pipeline.

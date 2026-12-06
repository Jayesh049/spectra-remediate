# Operator how-to: `/approvals` (Phase 5 · SEAL)

**Job:** Create and decide SEAL approvals. Requester cannot approve themselves. Block-tier needs a second approver. Tokens are HMAC’d to args and single-use.

Sibling: [agent.md](agent.md) (start runs that park on ACT).

## Prerequisites

Local API + web + Postgres. Signed-in session with a fresh JWT (stale token → Unauthorized → re-login).

## Walkthrough

1. Open **Approvals** → `/approvals`. Confirm Phase 5 **Built** badge.
2. Filter tabs: Pending / Approved / Rejected / Consumed / Expired / All.
3. **Request approval:** Source type (`agent` · `playbook` · `shield`) → Source id → Tier (`contain` · `block`) → **Create**.
4. Open a pending row → decide Approve / Reject with matching args only. Block tier: second approver after first.
5. Re-auth when prompted (password) for high-tier paths.
6. Partner gates panel stays `partnerExitClaim: false` until real adoption evidence.
7. Eng: `npm run test:agent` · `npm run test:seal` · `npm run e2e:phases-inject`.

## Diligence

Weekly partner use + MCP: `npm run eval:agent-adoption:partner` · phase5-partner-evidence.md · `diligence/phase-5/`

## Failures

| Symptom | Check |
|---|---|
| Unauthorized | API `:4000` up; sign out / re-login — stale JWT is cleared on 401 |
| Create disabled | Fill source id; ensure session still valid |
| Empty table on Pending | Expected with no queue — switch to All or create a request |
| Second approver blocked | Use a different user than the requester / first approver |
| Live `:3000` unstyled | Clear `apps/web/.next`, restart `dev:web`, hard-refresh |

## Honesty

Empty pending queue is success when nothing awaits decision. Eng SEAL stubs ≠ partner weekly use. Never invent `partnerExitClaim: true`.

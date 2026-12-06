# Operator how-to: `/enterprise` (Phase 7)

**Job:** Domains, SSO mock/live RP honesty, SCIM, sessions, role bindings, WORM stub, runners.

## Prerequisites

Local API + web + Postgres. Demo seed has no verified domains until you add one.

## Walkthrough

1. Open **Enterprise** → `/enterprise`. Confirm Phase 7 **Built**.
2. Add + verify a domain (JSON body `{}` on verify).
3. SSO: mock start → complete on login tab; live RP refuses without configured IdP (`OIDC_*` ≠ live soak).
4. Role bindings table (`enterprise-role-bindings`) — IdP group sync follow-up evidence recommended.
5. Audit anchors / WORM schedule stub — never durable production tip; `ops evidence not filed`.
6. Readiness scorecards stay **planned** in UI even when phase badge is Built.
7. Eng: `npm run test:enterprise`.

## Diligence

[oidc-soak-runbook.md](../oidc-soak-runbook.md) · [worm-audit-anchors-runbook.md](../worm-audit-anchors-runbook.md) · `diligence/phase-7/`

## Failures

| Symptom | Check |
|---|---|
| SSO live refused | Expected without IdP — mock path still works |
| WORM tip not durable | Stub only; production tip is diligence |
| Readiness scorecards planned | Correct — letters not invented |

## Honesty

Built via scorecard. Soak / letters / production WORM deferred. No fake letters in diligence drop.

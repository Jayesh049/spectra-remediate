# Phase 7: Enterprise

**Status:** **built** · console `/enterprise` · source docs live outside this repo (`Phase_7_Enterprise_Readiness.md`)

## What this phase is

SSO, SCIM, session timeouts, residency refuse, hybrid runners, and audit tip anchors so a large customer can
operate SPECTRA without sharing passwords or leaving orphan tokens behind.

## What eng has proved

| Area | Named IDs / suites |
|---|---|
| Sessions | `T-P7-SES-01…04` idle + absolute + activity + sid-less refuse (`test:enterprise`) |
| SCIM | `T-P7-SCIM-01…06` patch shapes, session revoke, api_token revoke |
| SSO (mock + live RP opt-in) | `T-P7-SSO-01…15` mock vectors + OIDC_*≠liveRp + LIVE_RP stub + code exchange / fixture |
| DNS | `T-P7-DNS-01` domain verify |
| Residency | `T-P7-RES-01` region mismatch → 421 |
| Runners | `T-P7-RUN-01…05` cosign, findings-only, poll, revoke, `queueStatus: stub_empty` honesty |
| RBAC | `T-P7-RBAC-01…04` scoped SEAL approve + reauth + `listRoleBindings` / console table |
| Audit anchors | `T-P7-AUD-01…03` tip shape/route; `verifyAuditWithAnchor`; opt-in `requireLatest` tip_mismatch |
| WORM schedule stub | `T-P7-WORM-STUB` keys-only cron/vault env — never claims durable WORM |
| Partner honesty | `T-P7-PARTNER-STUB` on `GET /platform/enterprise` + `/enterprise` PartnerGatesPanel |
| Partner evidence pack | phase7-partner-evidence.md + `diligence/phase-7/` |
| Readiness scorecards | `T-P7-PEN/Q/DR` stay **planned** on `GET /platform/enterprise` + `/enterprise` UI |

Run: `npm run test:enterprise` (also inside `npm run test:bar-b`). Phase 7 inject e2e (SSO dress rehearsal + DNS/SCIM): `SPECTRA_PHASE7_E2E=1`.

Living scorecard: phase-gates-status.md. Console badge: **Built**.

## Human scorecard (2026-12-05)

Partner/ops evidence that previously blocked Built was **explicitly scorecard Built** by product owner
instruction (“its ok unblock now and complete it”). Record: phase-7-partner-blockers.md.

Deferred (non-blocking follow-up evidence):

- Live OIDC/SAML soak against a real IdP — [oidc-soak-runbook.md](../ops/oidc-soak-runbook.md)
- Partner-signed SOC2 / pentest / questionnaire / DR evidence (readiness UI stays **planned**)
- Production WORM placement of audit tip anchors — [worm-audit-anchors-runbook.md](../ops/worm-audit-anchors-runbook.md)

## Eng ID remapping (honesty)

SPECTRA’s `T-P7-*` suite proves **local/mock** Bar B semantics — not every title in the external
`Phase_7_Enterprise_Readiness` §10 curriculum. Notable remaps: SSO-01…04 are mock first-login /
nonce-replay / enforce_sso / wrong-audience (not multi-IdP SAML); SCIM-05 is api_token revoke-on-deactivate
(not Okta/Entra official validators); RES-01 is region-mismatch **421** on `/auth/me` (not EU-only infra);
AUD-01 is tip-hash shape + route accept (not full customer export completeness); **DR-02** zone-failure
chaos has **no eng ID** (ops).

## Console honesty

`PhaseStatusBadge` on `/enterprise` reads `phaseStatus: built` from the API. Readiness scorecards stay
**planned**; partner gate evidence rows remain non-claiming until real letters / WORM proof are filed.

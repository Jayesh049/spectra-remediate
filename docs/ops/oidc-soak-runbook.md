# Live OIDC / SAML soak (Phase 7)

**Status:** engineering runbook — does **not** claim Phase 7 **built**. Mock SSO suites (`T-P7-SSO-01…13`) pass in CI; live IdP soak remains partner/ops. SAML is not ready (`samlReady: false` on `GET /auth/sso/config`). `OIDC_*` env alone sets `oidcEnvPresent` / legacy `oidcReady` but **`liveRp: false`** until `SPECTRA_OIDC_LIVE_RP=1` (`T-P7-SSO-12` / `T-P7-SSO-13`).

## Purpose

Document how engineering prepares and partners execute a live OIDC (or future SAML) soak against SPECTRA enterprise SSO without flipping console badges prematurely.

## Eng already proved (keep green)

| Proof | Command / suite |
|---|---|
| Mock SSO + live exchange | `npm run test:enterprise` (`T-P7-SSO-01…15`) |
| Sessions | `T-P7-SES-01…04` |
| SCIM | `T-P7-SCIM-01…06` |
| Enforce SSO / audience / issuer / expiry / nonce / domain / state / user / missing / LIVE_RP stub | Covered in `sso-replay.test.ts` |
| Dress rehearsal e2e | `SPECTRA_PHASE7_E2E=1` → start → callback → sid → replay |

Local helpers: `apps/api/src/services/sso/mockOidc.ts`, `liveOidcRp.ts`, `scripts/mock-oidc.mjs`, `e2e/fixtures/mock-oidc.mjs`.

## Env matrix

| Mode | Key env | Behaviour today |
|---|---|---|
| Mock (default CI/dev) | unset `OIDC_*`, or `MOCK_OIDC=1` / `AUTH_MODE=mock-oidc` | `GET /auth/sso/start` uses in-process mock authorize; unsigned claims stub |
| OIDC env only | `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_REDIRECT_URI` | `oidcEnvPresent: true` but **`liveRp: false`**, start stays mock (`T-P7-SSO-12`) |
| Live RP opt-in | above + `SPECTRA_OIDC_LIVE_RP=1` | `liveRp: true`; start uses `openid-client` discovery; callback exchanges `code` via `authorizationCodeGrant` |
| Live RP stub (CI) | above + `SPECTRA_OIDC_LIVE_RP_STUB=1` | Authorize URL without discovery — callback refuses exchange (`T-P7-SSO-14`, **not** soak) |
| Live code fixture (CI) | stub + `SPECTRA_OIDC_LIVE_CODE_FIXTURE=1` | Callback accepts mock id_token as `code` for wiring tests (`T-P7-SSO-15`) — **not** soak |
| DNS double (tests only) | `SPECTRA_DNS_VERIFY_DOUBLE=1` | Domain verify without public TXT |

Evidence template: phase7-partner-evidence.md. Diligence: `diligence/phase-7/soak-transcript.md`.

Mock defaults: issuer `https://mock-oidc.spectra.local`, audience `spectra-remediate-mock`, redirect `http://127.0.0.1:3000/auth/sso/callback`.

## Partner soak checklist (follow-up evidence recommended)

1. Register SPECTRA as an OIDC RP (or SAML SP) in the customer IdP.
2. Configure tenant SSO settings in console **Enterprise** (issuer, client id, audiences) and verified domain + `enforce_sso` when ready.
3. First-login path: new user provisioned, existing user linked, wrong audience refused.
4. Nonce replay refused; `enforce_sso` blocks password login when enabled.
5. Idle + absolute session timeouts observed (`T-P7-SES` behaviours in production).
6. Record soak transcript (below) under diligence — **do not** store IdP secrets in SPECTRA logs.

## Failure taxonomy (API codes)

| Partner symptom | HTTP | `code` |
|---|---|---|
| Missing id_token / code | 400 | `missing_token` |
| Bad issuer / audience / expiry / parse | 401 | `invalid_assertion` |
| Request nonce ≠ token nonce | 401 | `nonce_mismatch` |
| State/nonce mismatch vs pending start | 401 | `state_mismatch` |
| Replayed nonce | 409 | `sso_replay` |
| Email domain not verified | 403 | `domain_not_verified` |
| No local user for SSO email | 403 | `user_not_found` |
| Password login while enforce_sso | 403 | `sso_required` |
| Live stub authorize + code callback | 501 | `live_stub_no_exchange` |
| Live code exchange / discovery failure | 401 | `live_exchange_failed` |

## Soak transcript template

| Field | Value |
|---|---|
| Date (UTC) | |
| Tenant slug | |
| IdP product / region | |
| SPECTRA build / commit | |
| Steps: start / first login / link / wrong aud / replay / enforce_sso / idle | pass/fail each |
| Observed error codes | |
| Secrets stored? | **No** |

## Honesty

Phase 7 is **Built** (human scorecard 2026-12-05). Live IdP soak + ops evidence remain follow-up evidence only; keep `ops evidence not filed`. See phase-gates-status.md.

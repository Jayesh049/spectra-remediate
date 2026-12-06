# Operator how-to: `/settings`

**Job:** Read phase board, billing/SLA/AI policy, kill-switch, partner gate stubs.

## Prerequisites

Local API + web + Postgres (see [console-operator-guide.md](../console-operator-guide.md)). Signed-in operator JWT.

## Walkthrough

1. Open **Settings** in the shell nav → `/settings`.
2. Phase badges row — all **0–7 Built** when API healthy (`defaultPhaseStatus` fallback if offline).
3. Partner gate stubs section — evidence rows stay non-claiming (`ops evidence not filed`).
4. AI policy / response kill-switch / SLA panels as needed.
5. Optional `?debug=1` raw dump (`PhaseConsole`) — structured tabs are the operator surface; prefer them over raw JSON.

## Failures

| Symptom | Check |
|---|---|
| All badges Preview offline | API `/platform/phase-gates` failed — UI falls back to Built 0–7 |
| Kill switch unexpected | Response kill panel + Settings kill control; dry-run still allowed |
| Partner stubs empty | Expected when no nextPartnerAction / progress payloads |

## Related

`npm run phase:status` · `npm run phase:next` · phase-gates-status.md

## Honesty

Built may be via scorecard. Settings never invents partner evidence.

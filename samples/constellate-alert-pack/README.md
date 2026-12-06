# CONSTELLATE alert pack (Phase 4)

Synthetic multi-alert pack for incident correlation demos (Wiz-style “group related signals”).

## Contents

| Path | Role |
|---|---|
| `alerts.json` | Titles/rules/shared IP cluster for create-incident demos |

## Operator walkthrough

1. Create alerts via `/platform/alerts` (or console) using titles/rules from `alerts.json`.
2. Open `/incidents` → create an incident attaching related alert IDs (same IP cluster).
3. Confirm why-grouped / `linked_by` on incident detail.
4. Walk `/entities` neighborhood for `203.0.113.10` (depth/fanout controls).
5. Guide: `docs/ops/console/incidents.md`.

**Honesty:** synthetic only — not partner compression letter or ≥10:1 partner-data proof.

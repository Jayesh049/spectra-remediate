# Production WORM audit tip anchors (Phase 7)

**Status:** engineering runbook — eng provides `verifyAuditWithAnchor` / `T-P7-AUD-01…03`, `npm run audit:verify`, and `T-P7-WORM-STUB` (keys-only cron/vault env on `/platform/enterprise`); **scheduled WORM placement** is ops.

## Eng already proved

- Tip-anchor shape and route gate: `T-P7-AUD-01` (`assertAuditAnchorInput`, `POST /platform/enterprise/audit-anchors`).
- Live tip verify + mismatch refuse: `T-P0-AUD-06`, `T-P7-AUD-02` (`verifyAuditWithAnchor` invalid/mismatch/match).
- Schema: `audit_anchors` uses `tip_id` / `tip_hash` / `external_uri` (0036 + 0053 rename align).
- Append-only: `REVOKE UPDATE, DELETE` on `audit_anchors` from `aise_app`.
- Console/API must not claim WORM durability until ops schedules writes (`wormSchedule.opsEvidenceFiled` always false).
- Optional eng env hints (not proof): `SPECTRA_WORM_CRON`, `SPECTRA_WORM_VAULT_URI`, `SPECTRA_WORM_OPS_PENDING=1`.

## Tip export contract (ops handoff)

A tip for anchoring is the **latest** `audit_log.row_hash` for the tenant, lowercase 64-hex:

```json
{
  "tenantId": "<uuid>",
  "tipHash": "<64-hex row_hash>",
  "tipId": "<ops day or event id>",
  "asOf": "<ISO-8601 when tip was read>",
  "externalUri": "<worm object uri after write>"
}
```

Sources for `tipHash`:

1. `latestAuditTipHash(tenantId)` in API library code.
2. `npm run audit:verify -w @aisecurity/api` prints live `tip` hex when the chain is readable.
3. Last row of `/audit/export` (`rowHash` field).

## Verify after WORM write

```bash
# One tip (tenant tip hash from export)
set SPECTRA_AUDIT_TIP_ANCHORS=tenantSlugOrId:abcdef...64hex
npm run audit:verify -w @aisecurity/api

# Or a JSON/text file of tips
set SPECTRA_AUDIT_TIP_ANCHORS_FILE=C:\path\to\tips.txt
npm run audit:verify -w @aisecurity/api
```

Library equivalent: `verifyAuditWithAnchor(tenantId, tipHash)` → `ok` requires chain green **and** tip match (`anchorReason`: `invalid anchor` | `tail deleted`).

Record the tip in SPECTRA (metadata only; not a substitute for Object Lock):

`POST /platform/enterprise/audit-anchors` with `{ tipId, tipHash, externalUri, requireLatest? }`.

Set `requireLatest: true` to refuse when `tipHash` ≠ live `latestAuditTipHash` (`code: tip_mismatch`, `T-P7-AUD-03`). Default remains shape-only so synthetic drills still work.

## Ops schedule (follow-up evidence recommended)

1. Choose WORM store (object lock / immutability vault) reachable from the control plane.
2. Cron or worker: export tip hash + metadata on an agreed interval (use tip JSON above).
3. Retention ≥ customer contract; verify with `audit:verify` / `verifyAuditWithAnchor` against stored tips.
4. Document restore drill in ops DR evidence (Phase 7/8 diligence).

## Evidence drop

Ops tip JSON + verify logs: `diligence/phase-7/worm-tips/`. Master template: phase7-partner-evidence.md.

## Honesty

Phase 7 is **Built** via scorecard; eng verify alone must not set filed ops evidence. Living scorecard: phase-gates-status.md.

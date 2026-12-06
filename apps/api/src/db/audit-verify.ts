/**
 * Check every tenant's audit chain (Phase 0, WP-0.7).
 *
 * Meant to run on a schedule, daily being the figure in the document. It exits non-zero and names
 * the entries that broke, so a scheduler or CI job turns a quiet tampering into a loud failure.
 *
 *   npm run audit:verify
 *   SPECTRA_AUDIT_TIP_ANCHORS='{"demo":"<64hex>"}' npm run audit:verify
 *   # or path to JSON: SPECTRA_AUDIT_TIP_ANCHORS_FILE=./anchors.json
 *
 * Tip anchors (optional) catch deletion of the newest row — the hash chain alone cannot.
 */
import fs from 'node:fs';
import { closePools, withAdmin } from './pg';
import { latestAuditTipHash, refuseAnchoredTipMismatch } from '../services/audit';

export interface TenantChainResult {
  tenantId: string;
  slug: string;
  entries: number;
  problems: Array<{ id: string; reason: string }>;
  tipHash?: string | null;
  anchorOk?: boolean;
  anchorReason?: string;
}

function loadTipAnchors(): Record<string, string> {
  const file = process.env.SPECTRA_AUDIT_TIP_ANCHORS_FILE?.trim();
  if (file && fs.existsSync(file)) {
    try {
      const raw = JSON.parse(fs.readFileSync(file, 'utf8')) as unknown;
      if (raw && typeof raw === 'object' && !Array.isArray(raw)) return raw as Record<string, string>;
    } catch {
      console.error(`Could not parse SPECTRA_AUDIT_TIP_ANCHORS_FILE=${file}`);
      process.exit(2);
    }
  }
  const inline = process.env.SPECTRA_AUDIT_TIP_ANCHORS?.trim();
  if (!inline) return {};
  try {
    const raw = JSON.parse(inline) as unknown;
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) return raw as Record<string, string>;
  } catch {
    console.error('SPECTRA_AUDIT_TIP_ANCHORS must be JSON object { slug: tipHash }');
    process.exit(2);
  }
  return {};
}

export async function verifyAllTenants(anchors: Record<string, string> = {}): Promise<TenantChainResult[]> {
  return withAdmin(async (client) => {
    const tenants = (
      await client.query<{ id: string; slug: string }>('SELECT id, slug FROM spectra.tenants ORDER BY created_at')
    ).rows;

    const results: TenantChainResult[] = [];
    for (const tenant of tenants) {
      const entries = Number(
        (
          await client.query<{ c: string }>('SELECT COUNT(*)::int AS c FROM spectra.audit_log WHERE tenant_id = $1', [
            tenant.id,
          ])
        ).rows[0].c
      );
      const problems = (
        await client.query<{ bad_id: string; reason: string }>(
          'SELECT bad_id, reason FROM spectra.audit_verify($1) ORDER BY bad_id',
          [tenant.id]
        )
      ).rows.map((row) => ({ id: String(row.bad_id), reason: row.reason }));

      const tipHash = await latestAuditTipHash(tenant.id);
      const expected = anchors[tenant.slug] ?? anchors[tenant.id];
      let anchorOk: boolean | undefined;
      let anchorReason: string | undefined;
      if (expected) {
        const check = refuseAnchoredTipMismatch(expected, tipHash);
        anchorOk = check.ok;
        if (!check.ok) anchorReason = check.reason;
      }

      results.push({
        tenantId: tenant.id,
        slug: tenant.slug,
        entries,
        problems,
        tipHash,
        anchorOk,
        anchorReason,
      });
    }
    return results;
  });
}

if (require.main === module) {
  const anchors = loadTipAnchors();
  verifyAllTenants(anchors)
    .then(async (results) => {
      let broken = 0;
      let anchorFails = 0;
      for (const r of results) {
        if (r.problems.length) {
          broken += r.problems.length;
          console.error(`tenant ${r.slug}: ${r.entries} entries, ${r.problems.length} broken`);
          for (const p of r.problems) console.error(`  entry ${p.id}: ${p.reason}`);
        } else {
          console.log(`tenant ${r.slug}: ${r.entries} entries, chain intact`);
        }
        if (r.tipHash) console.log(`  tip ${r.tipHash}`);
        if (r.anchorOk === false) {
          anchorFails += 1;
          console.error(`  anchor refuse: ${r.anchorReason}`);
        } else if (r.anchorOk === true) {
          console.log('  tip anchor matches');
        }
      }
      await closePools();
      if (broken || anchorFails) {
        if (broken) {
          console.error(`\n${broken} audit ${broken === 1 ? 'entry does' : 'entries do'} not match the chain.`);
        }
        if (anchorFails) {
          console.error(`\n${anchorFails} tip ${anchorFails === 1 ? 'anchor does' : 'anchors do'} not match.`);
        }
        process.exit(1);
      }
      console.log(`\n${results.length} ${results.length === 1 ? 'tenant' : 'tenants'} checked, every chain intact.`);
    })
    .catch(async (error) => {
      console.error(error instanceof Error ? error.message : error);
      await closePools();
      process.exit(1);
    });
}

/**
 * Check every tenant's audit chain (Phase 0, WP-0.7).
 *
 * Meant to run on a schedule, daily being the figure in the document. It exits non-zero and names
 * the entries that broke, so a scheduler or CI job turns a quiet tampering into a loud failure.
 *
 *   npm run audit:verify
 */
import { closePools, withAdmin } from './pg';

export interface TenantChainResult {
  tenantId: string;
  slug: string;
  entries: number;
  problems: Array<{ id: string; reason: string }>;
}

export async function verifyAllTenants(): Promise<TenantChainResult[]> {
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

      results.push({ tenantId: tenant.id, slug: tenant.slug, entries, problems });
    }
    return results;
  });
}

if (require.main === module) {
  verifyAllTenants()
    .then(async (results) => {
      let broken = 0;
      for (const r of results) {
        if (r.problems.length) {
          broken += r.problems.length;
          console.error(`tenant ${r.slug}: ${r.entries} entries, ${r.problems.length} broken`);
          for (const p of r.problems) console.error(`  entry ${p.id}: ${p.reason}`);
        } else {
          console.log(`tenant ${r.slug}: ${r.entries} entries, chain intact`);
        }
      }
      await closePools();
      if (broken) {
        console.error(`\n${broken} audit ${broken === 1 ? 'entry does' : 'entries do'} not match the chain.`);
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

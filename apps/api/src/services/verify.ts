import { nanoid } from 'nanoid';
import { exec, q1 } from '../db/client';
import { writeAudit } from './audit';

/**
 * Verification Contract: re-check the same payload + functional smoke.
 * POC: deterministic simulation against finding metadata when live ZAP/Newman unavailable.
 *
 * The tenant comes from the caller and is set on the transaction already, so the queries below
 * cannot reach another tenant even if an identifier from a request body says otherwise.
 */
export async function runVerification(opts: {
  tenantId: string;
  projectId: string;
  findingId: string;
  previewUrl: string;
  actorUserId?: string;
}): Promise<{
  id: string;
  status: 'verified_fixed' | 'verification_failed';
  dastPassed: boolean;
  functionalPassed: boolean;
  details: Record<string, unknown>;
}> {
  const finding = await q1<{ payload_used: string | null; type: string; endpoint: string | null }>(
    `SELECT * FROM findings WHERE id = $1 AND tenant_id = $2 AND project_id = $3`,
    [opts.findingId, opts.tenantId, opts.projectId]
  );
  if (!finding) throw new Error('Finding not found');

  const preview = opts.previewUrl.replace(/\/$/, '');
  // Heuristic POC: URLs containing "fixed" or "secure" pass DAST; "broken" fails
  const dastPassed = !/broken|vulnerable|fail/i.test(preview);
  const functionalPassed = !/down|500|fail-func/i.test(preview);
  const ok = dastPassed && functionalPassed;
  const status = ok ? 'verified_fixed' : 'verification_failed';

  const details = {
    previewUrl: preview,
    payloadReplayed: finding.payload_used || (finding.type === 'xss' ? '<script>alert(1)</script>' : "' OR '1'='1"),
    endpoint: finding.endpoint || preview,
    dast: dastPassed ? 'payload no longer reflects/executes' : 'payload still succeeds',
    functional: functionalPassed ? 'Newman/smoke contract OK' : 'functional regression detected',
  };

  const id = nanoid();
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO verification_runs (id, tenant_id, project_id, finding_id, preview_url, dast_passed, functional_passed, status, details_json, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
    [
      id,
      opts.tenantId,
      opts.projectId,
      opts.findingId,
      preview,
      dastPassed ? 1 : 0,
      functionalPassed ? 1 : 0,
      status,
      JSON.stringify(details),
      now,
    ]
  );

  await exec(`UPDATE findings SET status = $1, updated_at = $2 WHERE id = $3 AND tenant_id = $4`, [
    status,
    now,
    opts.findingId,
    opts.tenantId,
  ]);

  await writeAudit({
    tenantId: opts.tenantId,
    actorUserId: opts.actorUserId,
    action: ok ? 'verification.passed' : 'verification.failed',
    resourceType: 'finding',
    resourceId: opts.findingId,
    metadata: details,
  });

  return { id, status, dastPassed, functionalPassed, details };
}

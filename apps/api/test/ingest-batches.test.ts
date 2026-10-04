/**
 * Findings are saved in batches, and the result is the same as saving them one by one (4 Oct 2026).
 *
 * The one-by-one save that ingestFindings used until then is kept below as the reference. The same
 * scans go through both, each into its own project, and every row they leave behind is compared:
 * the findings, their occurrences, the secret details and the audit entries, in order. The scans
 * cover what can happen to a finding: new, seen again, listed twice in one scan, decided on by a
 * person, gone from the main branch, back after a fix, and seen only on a pull request.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { nanoid } from 'nanoid';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import type { FindingStatus, IngestResult, NormalisedFinding, ScanRecord } from '../src/services/scan/store';

type Mods = {
  pg: typeof import('../src/db/pg');
  store: typeof import('../src/services/scan/store');
  audit: typeof import('../src/services/audit');
  origin: typeof import('../src/security-core/origin');
};

let m: Mods;
let tenant: TestTenant;
const inTenant = <T>(fn: () => Promise<T>) => m.pg.withTenant(tenant.tenantId, tenant.userId, fn);

/** The one-by-one save, as it was before batching: the reference the batched save must match. */
async function ingestOneByOne(scan: ScanRecord, findings: readonly NormalisedFinding[], actorUserId: string): Promise<IngestResult> {
  const { q, q1, exec } = m.pg;
  const result: IngestResult = { created: 0, updated: 0, regressed: 0, fixed: 0, total: findings.length };
  const timestamp = new Date().toISOString();
  const seen: string[] = [];

  for (const finding of findings) {
    const existing = await q1<{ id: string; status: FindingStatus }>(
      `SELECT id, status FROM scan_findings WHERE tenant_id = $1 AND project_id = $2 AND fingerprint = $3`,
      [scan.tenantId, scan.projectId, finding.fingerprint]
    );
    let findingId: string;
    if (!existing) {
      findingId = nanoid();
      await exec(
        `INSERT INTO scan_findings (
           id, tenant_id, project_id, fingerprint, kind, rule_id, title, message, remediation,
           cwe, owasp, severity, confidence, status, first_seen_scan, last_seen_scan,
           first_seen_at, last_seen_at, extra, lifecycle_state, origin, where_facts)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'open',$14,$14,$15,$15,$16::jsonb,'analyzed',$17,$18::jsonb)`,
        [
          findingId, scan.tenantId, scan.projectId, finding.fingerprint, finding.kind, finding.ruleId, finding.title,
          finding.message, finding.remediation, finding.cwe, finding.owasp, finding.severity, finding.confidence, scan.id,
          timestamp, JSON.stringify(finding.extra ?? {}),
          m.origin.classifyOrigin({ kind: finding.kind, ruleId: finding.ruleId, path: finding.occurrence.path, evidenceKinds: [] }),
          JSON.stringify({ file: finding.occurrence.path, startLine: finding.occurrence.startLine, endLine: finding.occurrence.endLine }),
        ]
      );
      result.created += 1;
    } else {
      findingId = existing.id;
      const regressed = existing.status === 'fixed';
      await exec(
        `UPDATE scan_findings
            SET last_seen_scan = $1, last_seen_at = $2, severity = $3, confidence = $4,
                title = $5, message = $6, remediation = $7, extra = $8::jsonb,
                status = CASE WHEN status = 'fixed' THEN 'open' ELSE status END,
                lifecycle_state = CASE WHEN status = 'fixed' THEN 'reopened' ELSE lifecycle_state END
          WHERE id = $9 AND tenant_id = $10`,
        [scan.id, timestamp, finding.severity, finding.confidence, finding.title, finding.message, finding.remediation, JSON.stringify(finding.extra ?? {}), findingId, scan.tenantId]
      );
      result.updated += 1;
      if (regressed) {
        result.regressed += 1;
        await m.audit.writeAudit({
          tenantId: scan.tenantId, actorType: 'system', actorUserId, action: 'finding.regressed', resourceType: 'finding',
          resourceId: findingId, metadata: { scanId: scan.id, commit: scan.commitSha, ruleId: finding.ruleId },
        });
      }
    }
    seen.push(findingId);
    await exec(
      `INSERT INTO scan_finding_occurrences (tenant_id, finding_id, scan_id, path, start_line, end_line, snippet, trace)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb)
       ON CONFLICT (tenant_id, finding_id, scan_id) DO UPDATE
         SET path = excluded.path, start_line = excluded.start_line, end_line = excluded.end_line,
             snippet = excluded.snippet, trace = excluded.trace`,
      [scan.tenantId, findingId, scan.id, finding.occurrence.path, finding.occurrence.startLine, finding.occurrence.endLine, finding.occurrence.snippet ?? null, JSON.stringify(finding.occurrence.trace ?? [])]
    );
    if (finding.secret) {
      await exec(
        `INSERT INTO secret_details (tenant_id, finding_id, secret_sha256, preview, detector, entropy, in_history_only, commit_sha)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT (tenant_id, finding_id) DO UPDATE
           SET in_history_only = excluded.in_history_only, commit_sha = excluded.commit_sha`,
        [scan.tenantId, findingId, finding.secret.sha256, finding.secret.preview, finding.secret.detector, finding.secret.entropy ?? null, finding.secret.inHistoryOnly ? 1 : 0, finding.secret.commitSha ?? null]
      );
    }
  }

  if (scan.isDefaultBranch) {
    const stale = await q<{ id: string; rule_id: string }>(
      `SELECT id, rule_id FROM scan_findings
        WHERE tenant_id = $1 AND project_id = $2 AND status IN ('open','confirmed')
          AND NOT (id = ANY($3::text[]))`,
      [scan.tenantId, scan.projectId, seen]
    );
    for (const row of stale) {
      await exec(`UPDATE scan_findings SET status = 'fixed', lifecycle_state = 'fixed', last_seen_at = $1 WHERE id = $2 AND tenant_id = $3`, [timestamp, row.id, scan.tenantId]);
      await m.audit.writeAudit({
        tenantId: scan.tenantId, actorType: 'system', action: 'finding.fixed', resourceType: 'finding', resourceId: row.id,
        metadata: { scanId: scan.id, commit: scan.commitSha, ruleId: row.rule_id },
      });
    }
    result.fixed = stale.length;
  }
  return result;
}

// ---- the scans ---------------------------------------------------------------------------------

function finding(fp: string, over: Partial<NormalisedFinding> = {}): NormalisedFinding {
  return {
    fingerprint: fp,
    kind: 'sast',
    ruleId: `aise.test.${fp}`,
    title: `Title ${fp}`,
    message: `Message for ${fp}, with "quotes" and a backslash \\ in it`,
    remediation: 'Use a parameterised query.',
    cwe: [89, 564],
    owasp: ['A05:2025 - Injection'],
    severity: 'high',
    confidence: 'medium',
    occurrence: { path: `src/${fp}.js`, startLine: 3, endLine: 4, snippet: `db.query('x' + ${fp})`, trace: [{ path: `src/${fp}.js`, line: 3, label: 'source' }] },
    extra: { risk: { score: 7.5 }, note: `extra ${fp}` },
    ...over,
  };
}

const secret = (fp: string, over: Partial<NonNullable<NormalisedFinding['secret']>> = {}) =>
  finding(fp, {
    kind: 'secret',
    cwe: [798],
    occurrence: { path: 'config/app.properties', startLine: 12, endLine: 12, snippet: 'password=****' },
    secret: { sha256: `sha-${fp}`, preview: 'pass****', detector: 'generic-password', entropy: 3.75, inHistoryOnly: false, commitSha: 'a1b2c3d', ...over },
  });

const dependency = (fp: string) =>
  finding(fp, { kind: 'dependency', ruleId: `aise.dep.${fp}`, cwe: [1395], occurrence: { path: 'package-lock.json', startLine: 0, endLine: 0, snippet: 'lodash@4.17.20' } });

/** Enough findings to need more than one statement per table. */
const bulk = Array.from({ length: 600 }, (_, i) => finding(`bulk-${String(i).padStart(3, '0')}`, { severity: i % 2 ? 'low' : 'medium' }));

const SCANS: Array<{ name: string; isDefaultBranch: boolean; findings: NormalisedFinding[] }> = [
  {
    name: 'first scan: new findings, a fingerprint listed twice, a secret seen twice',
    isDefaultBranch: true,
    findings: [
      finding('f1'), finding('f2'), finding('f3'), finding('f4'), finding('f5'),
      secret('s1'), dependency('d1'),
      finding('f2', { title: 'Title f2, second sighting', occurrence: { path: 'src/f2-moved.js', startLine: 9, endLine: 9 } }),
      secret('s1', { inHistoryOnly: true, commitSha: 'ffeeddc', sha256: 'sha-ignored-on-conflict' }),
      ...bulk,
    ],
  },
  {
    name: 'second scan: changed details, a decision that must stick, two gone, one new',
    isDefaultBranch: true,
    findings: [finding('f1', { severity: 'critical', title: 'Title f1, now critical' }), finding('f2'), finding('f3'), secret('s1'), dependency('d1'), finding('f6'), ...bulk],
  },
  {
    name: 'pull request scan: a fixed finding is back on a branch, listed twice; nothing is marked fixed',
    isDefaultBranch: false,
    findings: [finding('f4', { title: 'Title f4, back' }), finding('f4')],
  },
  {
    name: 'main branch again: one fixed finding back, everything else gone',
    isDefaultBranch: true,
    findings: [finding('f1'), finding('f5')],
  },
];

// ---- comparing what each project holds ---------------------------------------------------------

/** Everything ingest wrote for a project, with ids, scans and times replaced by what they stand for. */
async function snapshot(projectId: string, scans: ScanRecord[]) {
  const { q } = m.pg;
  const scanIndex = (id: string) => scans.findIndex((s) => s.id === id);
  const rows = await q<Record<string, any>>(
    `SELECT id, fingerprint, kind, rule_id, title, message, remediation, cwe, owasp, severity, confidence, status, status_reason,
            lifecycle_state, origin, where_facts, extra, first_seen_scan, last_seen_scan, first_seen_at, last_seen_at
       FROM scan_findings WHERE tenant_id = $1 AND project_id = $2 ORDER BY fingerprint`,
    [tenant.tenantId, projectId]
  );
  // Times differ between the two projects; which save wrote them must not.
  const times = [...new Set(rows.flatMap((r) => [r.first_seen_at, r.last_seen_at]))].sort();
  const fingerprintOf = new Map(rows.map((r) => [r.id, r.fingerprint]));
  const findings = rows.map(({ id: _id, first_seen_scan, last_seen_scan, first_seen_at, last_seen_at, ...rest }) => ({
    ...rest,
    firstSeenScan: scanIndex(first_seen_scan),
    lastSeenScan: scanIndex(last_seen_scan),
    firstSeenAt: times.indexOf(first_seen_at),
    lastSeenAt: times.indexOf(last_seen_at),
  }));

  const occurrences = (
    await q<Record<string, any>>(
      `SELECT o.finding_id, o.scan_id, o.path, o.start_line, o.end_line, o.snippet, o.trace
         FROM scan_finding_occurrences o JOIN scan_findings f ON f.id = o.finding_id
        WHERE f.tenant_id = $1 AND f.project_id = $2`,
      [tenant.tenantId, projectId]
    )
  )
    .map(({ finding_id, scan_id, ...rest }) => ({ fingerprint: fingerprintOf.get(finding_id), scan: scanIndex(scan_id), ...rest }))
    .sort((a, b) => `${a.fingerprint}:${a.scan}`.localeCompare(`${b.fingerprint}:${b.scan}`));

  const secrets = (
    await q<Record<string, any>>(
      `SELECT s.finding_id, s.secret_sha256, s.preview, s.detector, s.entropy, s.in_history_only, s.commit_sha
         FROM secret_details s JOIN scan_findings f ON f.id = s.finding_id
        WHERE f.tenant_id = $1 AND f.project_id = $2`,
      [tenant.tenantId, projectId]
    )
  ).map(({ finding_id, ...rest }) => ({ fingerprint: fingerprintOf.get(finding_id), ...rest }));

  const audits = (
    await q<{ action: string; actor_type: string; actor_id: string; target_id: string; details: Record<string, unknown> }>(
      `SELECT a.action, a.actor_type, a.actor_id, a.target_id, a.details
         FROM audit_log a JOIN scan_findings f ON f.id = a.target_id
        WHERE a.tenant_id = $1 AND f.project_id = $2 ORDER BY a.id`,
      [tenant.tenantId, projectId]
    )
  ).map((a) => ({
    action: a.action,
    actorType: a.actor_type,
    actorId: a.actor_id,
    finding: fingerprintOf.get(a.target_id),
    scan: typeof a.details.scanId === 'string' ? scanIndex(a.details.scanId) : null,
    ruleId: a.details.ruleId ?? null,
    reason: a.details.reason ?? null,
  }));

  return { findings, occurrences, secrets, audits: fixedAsSets(audits) };
}

/**
 * The query that picks what a scan has fixed has no ORDER BY, in the old save and the new one alike,
 * so the order among one scan's `finding.fixed` entries is whatever the table returns, which depends
 * on how its rows were written. Those runs are compared as sets; every other entry keeps its place.
 */
function fixedAsSets<T extends { action: string; scan: number | null; finding: string | undefined }>(audits: T[]): T[] {
  const out: T[] = [];
  let run: T[] = [];
  const flush = () => {
    out.push(...run.sort((a, b) => String(a.finding).localeCompare(String(b.finding))));
    run = [];
  };
  for (const entry of audits) {
    const sameRun = entry.action === 'finding.fixed' && run.length > 0 && run[0].scan === entry.scan;
    if (!sameRun) flush();
    if (entry.action === 'finding.fixed') run.push(entry);
    else out.push(entry);
  }
  flush();
  return out;
}

before(async () => {
  await prepareDatabase();
  m = {
    pg: await import('../src/db/pg'),
    store: await import('../src/services/scan/store'),
    audit: await import('../src/services/audit'),
    origin: await import('../src/security-core/origin'),
  };
  tenant = await createTenant('batches');
});

after(async () => {
  if (tenant) await dropTenant(tenant.tenantId);
  await closeDatabase();
});

describe('saving findings in batches gives the same result as one by one', () => {
  const projects = { reference: '', batched: '' };
  const scans: Record<keyof typeof projects, ScanRecord[]> = { reference: [], batched: [] };

  before(async () => {
    const now = new Date().toISOString();
    for (const which of ['reference', 'batched'] as const) {
      projects[which] = `p-${tenant.slug}-${which}`;
      await inTenant(() =>
        m.pg.exec(
          `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
           VALUES ($1, $2, $3, 'github', 'git_pr', 'node', 'react', 'main', $4, $4)`,
          [projects[which], tenant.tenantId, which, now]
        )
      );
    }
  });

  SCANS.forEach((plan, index) => {
    test(plan.name, async () => {
      const results: Partial<Record<keyof typeof projects, IngestResult>> = {};
      const progress: number[] = [];

      for (const which of ['reference', 'batched'] as const) {
        const scan = await inTenant(() =>
          m.store.createScan({
            tenantId: tenant.tenantId,
            projectId: projects[which],
            commitSha: String(index + 1).repeat(40),
            trigger: plan.isDefaultBranch ? 'push' : 'pull_request',
            prNumber: plan.isDefaultBranch ? null : 7,
            isDefaultBranch: plan.isDefaultBranch,
          })
        );
        scans[which].push(scan);
        results[which] = await inTenant(() =>
          which === 'reference'
            ? ingestOneByOne(scan, plan.findings, tenant.userId)
            : m.store.ingestFindings(scan, plan.findings, { actorUserId: tenant.userId, onProgress: (saved) => progress.push(saved) })
        );

        // After the first scan a person decides f3 is not a problem; the next scans must leave that alone.
        if (index === 0) {
          const f3 = await inTenant(() => m.pg.q1<{ id: string }>(`SELECT id FROM scan_findings WHERE project_id = $1 AND fingerprint = 'f3'`, [projects[which]]));
          await inTenant(() =>
            m.store.changeFindingStatus({ tenantId: tenant.tenantId, userId: tenant.userId, findingId: f3!.id, status: 'false_positive', reason: 'Test fixture, never deployed.' })
          );
        }
      }

      assert.deepEqual(results.batched, results.reference, 'the same counts');
      const [reference, batched] = await inTenant(() => Promise.all([snapshot(projects.reference, scans.reference), snapshot(projects.batched, scans.batched)]));
      assert.equal(batched.findings.length, reference.findings.length);
      assert.deepEqual(batched.findings, reference.findings, 'the same findings');
      assert.deepEqual(batched.occurrences, reference.occurrences, 'the same occurrences');
      assert.deepEqual(batched.secrets, reference.secrets, 'the same secret details');
      assert.deepEqual(batched.audits, reference.audits, 'the same audit entries, in the same order');

      // Progress ends at the total and never goes back.
      for (let i = 1; i < progress.length; i++) assert.ok(progress[i] >= progress[i - 1]);
      assert.equal(progress[progress.length - 1], plan.findings.length);
    });
  });

  test('the cases above really happened', async () => {
    const { findings, audits, secrets } = await inTenant(() => snapshot(projects.batched, scans.batched));
    const byFp = new Map(findings.map((f) => [f.fingerprint, f]));
    assert.equal(byFp.get('f2')!.title, 'Title f2', 'details follow the latest scan that saw it');
    assert.equal(byFp.get('f3')!.status, 'false_positive', 'a decision sticks');
    assert.equal(byFp.get('f1')!.severity, 'high', 'details follow the latest scan');
    assert.equal(byFp.get('f4')!.status, 'fixed', 'back on a branch, then gone from the main branch again');
    assert.deepEqual([byFp.get('f5')!.status, byFp.get('f5')!.lifecycle_state], ['open', 'reopened'], 'back on the main branch');
    assert.equal(byFp.get('bulk-000')!.status, 'fixed', 'gone from the main branch');
    assert.deepEqual(byFp.get('d1')!.cwe, [1395]);
    assert.equal(secrets.length, 1);
    assert.equal(secrets[0].secret_sha256, 'sha-s1', 'the first sighting names the secret');
    assert.equal(secrets[0].commit_sha, 'a1b2c3d', 'a later scan moves where it was seen');
    const regressed = audits.filter((a) => a.action === 'finding.regressed').map((a) => a.finding);
    assert.deepEqual(regressed, ['f4', 'f5'], 'one regression entry each, even for f4 listed twice');
    assert.ok(audits.filter((a) => a.action === 'finding.fixed').length > 600);
  });

  test('a scan of 1,203 new findings takes six statements, not thousands', async () => {
    const projectId = `p-${tenant.slug}-count`;
    const now = new Date().toISOString();
    await inTenant(() =>
      m.pg.exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
         VALUES ($1, $2, 'count', 'github', 'git_pr', 'node', 'react', 'main', $3, $3)`,
        [projectId, tenant.tenantId, now]
      )
    );
    const scan = await inTenant(() =>
      m.store.createScan({ tenantId: tenant.tenantId, projectId, commitSha: 'c'.repeat(40), trigger: 'push', isDefaultBranch: true })
    );
    const many = Array.from({ length: 1203 }, (_, i) => finding(`many-${i}`));
    const progress: number[] = [];
    const result = await inTenant(() => m.store.ingestFindings(scan, many, { onProgress: (saved) => progress.push(saved) }));
    assert.equal(result.created, 1203);
    // Three batches of findings and three of occurrences; one report after each.
    assert.equal(progress.length, 6, progress.join(','));
    const [{ n }] = await inTenant(() => m.pg.q<{ n: number }>(`SELECT count(*)::int AS n FROM scan_finding_occurrences WHERE scan_id = $1`, [scan.id]));
    assert.equal(n, 1203);
  });
});

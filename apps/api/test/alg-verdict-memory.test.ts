/**
 * T-A2-VRD (04 VERDICT-MEMORY, P2, 22 October 2026): decisions remembered on the shape of the code,
 * end to end: the real API, the real scanner, the real database with its row-level security, and a
 * stub in place of the Python sidecar that records what /v1/train is sent.
 *
 * The fixture project (test/fixtures/algorithms/verdict) holds five SQL flows of one shape (A to D),
 * one near it (E), one of the same rule and another shape (G) and an HTML flow (F). Decisions are
 * made through the Security page's route, scans through its scan route, exactly as the console does.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import AdmZip from 'adm-zip';
import type { FastifyInstance } from 'fastify';
import { multipart } from './fixtures/makeZip';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { freePort } from './helpers/sidecar';

const FIXTURE = path.join(process.cwd(), 'test', 'fixtures', 'algorithms', 'verdict');
const ONE_LOWER: Record<string, string> = { act: 'attend', attend: 'track_star', track_star: 'track', track: 'track' };

function fixtureZip(): Buffer {
  const zip = new AdmZip();
  const walk = (dir: string, prefix: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(path.join(dir, entry.name), rel);
      else zip.addFile(rel, fs.readFileSync(path.join(dir, entry.name)));
    }
  };
  walk(FIXTURE, '');
  return zip.toBuffer();
}

/** A stand-in for the sidecar's /v1/train: answers ok and keeps every body it was sent. */
async function startTrainStub(): Promise<{ url: string; bodies: any[]; close(): Promise<void> }> {
  const bodies: any[] = [];
  const server = http.createServer((req, res) => {
    let data = '';
    req.on('data', (chunk) => (data += chunk));
    req.on('end', () => {
      if (req.url === '/v1/train') bodies.push({ headers: req.headers, body: JSON.parse(data) });
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ ok: true, tenant: 'stub', labels: bodies.length }));
    });
  });
  const port = await freePort();
  await new Promise<void>((resolve) => server.listen(port, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${port}`, bodies, close: () => new Promise((resolve) => server.close(() => resolve())) };
}

type Row = { id: string; rule_id: string; path: string; start_line: number; status: string; fingerprint: string };

describe('T-A2-VRD verdict memory, end to end', () => {
  let app: FastifyInstance;
  let tenant: TestTenant;
  let other: TestTenant;
  let token = '';
  let projectA = '';
  let projectB = '';
  let stub: Awaited<ReturnType<typeof startTrainStub>>;
  let m: { pg: typeof import('../src/db/pg'); audit: typeof import('../src/services/audit') };
  const touched = new Set<string>();
  const setEnv = (values: Record<string, string | undefined>) => {
    for (const [key, value] of Object.entries(values)) {
      touched.add(key);
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  };
  const auth = () => ({ authorization: `Bearer ${token}` });
  const inTenant = <T>(fn: () => Promise<T>) => m.pg.withTenant(tenant.tenantId, tenant.userId, fn);

  async function upload(): Promise<string> {
    const { payload, headers } = multipart([{ name: 'file', filename: 'verdict.zip', data: fixtureZip() }]);
    const up = await app.inject({ method: 'POST', url: '/projects/upload', payload, headers: { ...headers, ...auth() } });
    assert.equal(up.statusCode, 200, up.body.slice(0, 300));
    return JSON.parse(up.body).project.id;
  }
  async function scan(projectId = projectA): Promise<any> {
    const res = await app.inject({ method: 'POST', url: `/security/projects/${projectId}/scan`, payload: {}, headers: auth() });
    assert.equal(res.statusCode, 201, res.body.slice(0, 400));
    return JSON.parse(res.body);
  }
  const rows = (projectId = projectA) =>
    inTenant(() =>
      m.pg.q<Row>(
        `SELECT f.id, f.rule_id, o.path, o.start_line, f.status, f.fingerprint
           FROM scan_findings f JOIN scan_finding_occurrences o ON o.finding_id = f.id AND o.tenant_id = f.tenant_id AND o.scan_id = f.last_seen_scan
          WHERE f.tenant_id = $1 AND f.project_id = $2 AND f.kind = 'sast' ORDER BY o.path, o.start_line`,
        [tenant.tenantId, projectId]
      )
    );
  const at = (list: Row[], file: string, line: number) => {
    const row = list.find((r) => r.path === file && r.start_line === line);
    assert.ok(row, `${file}:${line} is a finding: ${list.map((r) => `${r.path}:${r.start_line}`).join(', ')}`);
    return row;
  };
  const suggestionOf = async (id: string) => {
    const res = await app.inject({ method: 'GET', url: `/security/findings/${id}/suggestion`, headers: auth() });
    assert.equal(res.statusCode, 200, res.body);
    return JSON.parse(res.body) as { enabled: boolean; suggestion: any };
  };
  const decide = async (id: string, body: Record<string, unknown>) => {
    const res = await app.inject({ method: 'PATCH', url: `/security/findings/${id}/status`, payload: body, headers: auth() });
    assert.equal(res.statusCode, 200, res.body.slice(0, 400));
    return JSON.parse(res.body);
  };
  const risk = (id: string) => inTenant(() => m.pg.q<any>(`SELECT bucket, previous_bucket, inputs, notes FROM finding_risk WHERE tenant_id = $1 AND finding_id = $2`, [tenant.tenantId, id])).then((r) => r[0]);
  const verdicts = (projectId = projectA) => inTenant(() => m.pg.q<any>(`SELECT * FROM verdict_signatures WHERE tenant_id = $1 AND project_id = $2 ORDER BY decided_at, id`, [tenant.tenantId, projectId]));
  const suggestions = (projectId = projectA) =>
    inTenant(() => m.pg.q<any>(`SELECT s.* FROM verdict_suggestions s JOIN scan_findings f ON f.id = s.finding_id AND f.tenant_id = s.tenant_id WHERE s.tenant_id = $1 AND f.project_id = $2`, [tenant.tenantId, projectId]));
  const labels = () => inTenant(() => m.pg.q<any>(`SELECT * FROM verdict_labels WHERE tenant_id = $1 ORDER BY created_at, id`, [tenant.tenantId]));
  const audits = (action: string) => inTenant(() => m.pg.q<any>(`SELECT * FROM audit_log WHERE tenant_id = $1 AND action = $2 ORDER BY id`, [tenant.tenantId, action]));

  const REASON = 'Only reachable from the seeded admin console, which is not deployed.';

  before(async () => {
    await prepareDatabase();
    (await import('../src/analyzers')).registerDefaultAnalyzers();
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('alg-verdict');
    other = await createTenant('alg-verdict-other');
    token = JSON.parse((await app.inject({ method: 'POST', url: '/auth/login', payload: { email: tenant.email, password: tenant.password } })).body).token;
    m = { pg: await import('../src/db/pg'), audit: await import('../src/services/audit') };
    stub = await startTrainStub();
    setEnv({
      ALG_VERDICT_MEMORY_ENABLED: 'true',
      ALG_VERDICT_MEMORY_SETTINGS: undefined,
      ALG_CLEANSE_INFER_ENABLED: 'false',
      AI_PYTHON_ENABLED: 'true',
      AI_PYTHON_URL: stub.url,
      AI_PYTHON_TOKEN: 'stub-token-for-this-run',
      AI_TRIAGE_ENABLED: 'false',
    });
    projectA = await upload();
    projectB = await upload();
  });

  after(async () => {
    for (const key of touched) delete process.env[key];
    await app?.close();
    await stub?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (other) await dropTenant(other.tenantId);
    await closeDatabase();
  });

  let first: Row[] = [];

  test('the first scan stores a signature per taint finding and suggests nothing: there is nothing to remember yet', async () => {
    const summary = await scan();
    assert.equal(summary.scan.stats.verdict.signatures, 7, 'seven findings, seven signatures');
    assert.equal(summary.scan.stats.verdict.suggested, 0);
    first = await rows();
    const sigs = await inTenant(() => m.pg.q<any>(`SELECT finding_id, sig_hash FROM finding_signatures WHERE tenant_id = $1 AND project_id = $2`, [tenant.tenantId, projectA]));
    const hashOf = (file: string, line: number) => sigs.find((s: any) => s.finding_id === at(first, file, line).id)?.sig_hash;
    assert.ok(hashOf('server.js', 12));
    assert.equal(hashOf('server.js', 19), hashOf('server.js', 12), 'B has the shape of A');
    assert.equal(hashOf('routes/more.js', 11), hashOf('server.js', 12), 'C has the shape of A');
    assert.equal(hashOf('routes/more.js', 18), hashOf('server.js', 12), 'D has the shape of A');
    assert.notEqual(hashOf('server.js', 26), hashOf('server.js', 12), 'E is near, not the same');
    assert.equal((await audits('verdict.suggested')).length, 0);
  });

  test('a decision is captured on the signature, becomes a label for this tenant, and the next scan suggests it to the others', async () => {
    const a = at(first, 'server.js', 12);
    const decided = await decide(a.id, { status: 'false_positive', reason: REASON, reasonClass: 'test_code' });
    assert.equal(decided.finding.status, 'false_positive');
    assert.deepEqual({ captured: decided.verdict.captured, count: decided.verdict.count, disagreed: decided.verdict.disagreed }, { captured: true, count: 1, disagreed: false });

    const [v] = await verdicts();
    assert.equal(v.status, 'false_positive');
    assert.equal(v.reason_class, 'test_code');
    assert.equal(v.reason, REASON);
    assert.equal(v.count, 1);
    assert.equal(v.source_finding_id, a.id);
    assert.equal(v.decided_by, tenant.userId);

    const [label] = await labels();
    assert.equal(label.source, 'decision');
    assert.equal(label.label, 0);
    assert.ok(!JSON.stringify(label.features).includes('SELECT'), 'the SQL text is folded to STR before it is a feature');
    assert.equal(stub.bodies.length, 1, 'the sidecar was sent the label');
    assert.equal(stub.bodies[0].body.tenant_id, tenant.tenantId);
    assert.deepEqual(stub.bodies[0].body.labels, [0]);
    assert.equal(stub.bodies[0].headers.authorization, 'Bearer stub-token-for-this-run');

    const summary = await scan();
    assert.deepEqual(
      { suggested: summary.scan.stats.verdict.suggested, exact: summary.scan.stats.verdict.exact, near: summary.scan.stats.verdict.near },
      { suggested: 4, exact: 3, near: 1 },
      'B, C and D exactly; E nearly; G and F not at all'
    );
    const b = await suggestionOf(at(first, 'server.js', 19).id);
    assert.equal(b.enabled, true);
    assert.equal(b.suggestion.kind, 'exact');
    assert.equal(b.suggestion.weight.toFixed(4), '0.3000', 'test code has base 0.9; one decision of three for full weight');
    assert.equal(b.suggestion.adjusts, false);
    assert.equal(b.suggestion.status, 'false_positive');
    assert.equal(b.suggestion.reasonClass, 'test_code');
    assert.equal(b.suggestion.reason, REASON);
    const e = await suggestionOf(at(first, 'server.js', 26).id);
    assert.equal(e.suggestion.kind, 'near');
    assert.equal(e.suggestion.weight.toFixed(4), '0.1800', 'near × 0.6');
    assert.equal((await suggestionOf(at(first, 'server.js', 31).id)).suggestion, null, 'another shape of the same rule');
    assert.equal((await suggestionOf(at(first, 'server.js', 36).id)).suggestion, null, 'another rule');
  });

  test('T-A2-VRD-03, 05 after three decisions the fourth of the shape is strong enough, and its bucket moves one down', async () => {
    const b = at(first, 'server.js', 19);
    const c = at(first, 'routes/more.js', 11);
    const d = at(first, 'routes/more.js', 18);
    assert.equal((await decide(b.id, { status: 'false_positive', reason: REASON, reasonClass: 'test_code' })).verdict.count, 2);
    assert.equal((await decide(c.id, { status: 'false_positive', reason: REASON, reasonClass: 'test_code' })).verdict.count, 3);
    const before = (await risk(d.id)).bucket as string;
    assert.notEqual(before, 'track', `D sits above Track before the suggestion (${before})`);

    const summary = await scan();
    const dsug = (await suggestionOf(d.id)).suggestion;
    assert.equal(dsug.weight, 0.9, 'three decisions, today, the same shape, base 0.9 for test code');
    assert.equal(dsug.adjusts, true);
    assert.equal(dsug.count, 3);
    const after = await risk(d.id);
    assert.equal(after.bucket, ONE_LOWER[before], 'one bucket down');
    assert.equal(after.previous_bucket, before);
    assert.deepEqual(after.inputs.sources.verdict, { id: dsug.id, kind: 'exact', weight: 0.9, status: 'test_code', originalBucket: before, effect: 'lowered' });
    const esug = (await suggestionOf(at(first, 'server.js', 26).id)).suggestion;
    assert.equal(esug.weight.toFixed(4), '0.5400', 'near × 0.6');
    assert.equal(esug.adjusts, false, 'under the 0.7 threshold');
    assert.equal((await risk(at(first, 'server.js', 26).id)).inputs.sources.verdict, undefined, 'E is not moved');
    const batch = (await audits('verdict.suggested')).at(-1);
    assert.equal(batch.details.adjusting, 1);
    assert.equal(summary.scan.stats.verdict.suggested, 2, 'D and E are the open findings that match');

    // T-A2-VRD-05: a probe that confirmed the weakness holds the bucket, checked at scoring time.
    await inTenant(() =>
      m.pg.exec(
        `INSERT INTO security_verifications (id, tenant_id, project_id, finding_id, kind, outcome, summary, started_at, finished_at)
         VALUES ('probe-d', $1, $2, $3, 'safe-probe', 'confirmed', 'the probe reached the sink', $4, $4)`,
        [tenant.tenantId, projectA, d.id, new Date().toISOString()]
      )
    );
    await scan();
    const held = await risk(d.id);
    // A confirmed probe is active exploitation to the engine, so its own bucket is Act now; the point is that the suggestion does not touch it.
    assert.equal(held.inputs.sources.verdict.effect, 'kept');
    assert.equal(held.bucket, held.inputs.sources.verdict.originalBucket, 'the bucket is the one the engine gives');
    assert.equal(held.bucket, 'act');
    assert.match(held.notes.at(-1), /a probe confirmed it/);
    await inTenant(() => m.pg.exec(`DELETE FROM security_verifications WHERE tenant_id = $1 AND id = 'probe-d'`, [tenant.tenantId]));
    await scan();
    assert.equal((await risk(d.id)).bucket, ONE_LOWER[before], 'and moved again once the probe is gone');
  });

  test('T-A2-VRD-03 applying the suggestion is the same decision again: the count stays, the label says applied', async () => {
    const d = at(first, 'routes/more.js', 18);
    const sug = (await suggestionOf(d.id)).suggestion;
    const applied = await decide(d.id, { status: 'false_positive', reason: sug.reason, suggestionId: sug.id });
    assert.equal(applied.finding.status, 'false_positive');
    assert.equal(applied.verdict.applied, true);
    assert.equal(applied.verdict.count, 3, 'not a fourth decision');
    assert.equal((await verdicts()).find((v: any) => v.id === sug.id).count, 3);
    assert.ok((await suggestions()).find((s: any) => s.finding_id === d.id).applied_at, 'marked applied');
    assert.equal((await labels()).at(-1).source, 'applied');
    assert.equal((await audits('verdict.applied')).length, 1);
    await scan();
    assert.ok((await suggestions()).find((s: any) => s.finding_id === d.id).applied_at, 'a later scan leaves an applied suggestion as it is');
  });

  test('T-A2-VRD-06 Disagree writes a counter-signature on the shape, and nothing of that shape is suggested again in the project', async () => {
    // B was decided by its own hand; reopened, it is of the shape again and gets the suggestion back.
    const b = at(first, 'server.js', 19);
    await decide(b.id, { status: 'open' });
    await scan();
    const bsug = (await suggestionOf(b.id)).suggestion;
    assert.equal(bsug?.kind, 'exact', 'B matches the verdict again');

    const res = await app.inject({ method: 'POST', url: `/security/findings/${b.id}/suggestion/disagree`, payload: {}, headers: auth() });
    assert.equal(res.statusCode, 200, res.body);
    const all = await verdicts();
    const counter = all.find((v: any) => v.counter);
    assert.ok(counter, 'a counter row');
    assert.equal(counter.sig_hash, all.find((v: any) => !v.counter).sig_hash, 'on the signature of the shape');
    assert.equal(counter.source_finding_id, b.id);
    assert.ok((await suggestions()).find((s: any) => s.finding_id === b.id).disagreed_at);
    assert.equal((await labels()).at(-1).source, 'disagreed');
    assert.equal((await audits('verdict.disagreed')).length, 1);

    // C reopened would have matched exactly, E nearly: the counter-signature stops both.
    const c = at(first, 'routes/more.js', 11);
    const e = at(first, 'server.js', 26);
    await decide(c.id, { status: 'open' });
    const summary = await scan();
    assert.equal((await suggestionOf(c.id)).suggestion, null, 'no suggestion for C');
    assert.equal((await suggestionOf(e.id)).suggestion, null, 'E lost its near suggestion');
    assert.equal(summary.scan.stats.verdict.suggested, 0);
    // C's row went when C was decided (a decided finding carries no suggestion); E's goes now.
    assert.equal(summary.scan.stats.verdict.removed, 1, 'the row of E is gone');
    assert.ok((await suggestions()).find((s: any) => s.finding_id === b.id).disagreed_at, 'the disagreement is kept');
    assert.ok((await suggestions()).find((s: any) => s.finding_id === at(first, 'routes/more.js', 18).id).applied_at, 'and so is the applied one');
  });

  test('T-A2-VRD-04 never across projects: the same code in another project of the tenant gets no suggestion', async () => {
    const summary = await scan(projectB);
    assert.equal(summary.scan.stats.verdict.signatures, 7);
    assert.equal(summary.scan.stats.verdict.suggested, 0);
    assert.equal((await suggestions(projectB)).length, 0);
    assert.equal((await verdicts(projectB)).length, 0);
  });

  test('T-A2-VRD-07, 08 every batch and reversal is in the audit chain; labels belong to this tenant only', async () => {
    assert.equal((await audits('verdict.captured')).length, 3);
    assert.ok((await audits('verdict.suggested')).length >= 3);
    assert.equal((await audits('verdict.applied')).length, 1);
    assert.equal((await audits('verdict.disagreed')).length, 1);
    assert.ok((await inTenant(() => m.audit.verifyAudit(tenant.tenantId))).ok, 'the chain verifies');

    const all = await labels();
    assert.deepEqual(
      all.map((l: any) => l.source),
      ['decision', 'decision', 'decision', 'applied', 'disagreed']
    );
    assert.ok(all.every((l: any) => l.tenant_id === tenant.tenantId));
    assert.ok(all.every((l: any) => !JSON.stringify(l.features).includes('SELECT')), 'no SQL text in any label');
    assert.equal(stub.bodies.length, all.length, 'one /v1/train call per label');
    assert.ok(stub.bodies.every((b) => b.body.tenant_id === tenant.tenantId && b.body.redact === true));
    const theirs = await m.pg.withTenant(other.tenantId, other.userId, () => m.pg.q<any>(`SELECT count(*)::int AS n FROM verdict_labels`, []));
    assert.equal(theirs[0].n, 0, 'another tenant sees none of them');
    // Labels are write-once for the application role.
    await assert.rejects(inTenant(() => m.pg.exec(`DELETE FROM verdict_labels WHERE tenant_id = $1`, [tenant.tenantId])), /permission denied/);
  });

  test('with the flag off nothing is suggested, captured or shown', async () => {
    setEnv({ ALG_VERDICT_MEMORY_ENABLED: 'false' });
    const summary = await scan();
    assert.equal(summary.scan.stats.verdict, undefined);
    const g = at(first, 'server.js', 31);
    assert.deepEqual(await suggestionOf(g.id), { enabled: false, suggestion: null });
    const decided = await decide(g.id, { status: 'confirmed' });
    assert.equal(decided.verdict, undefined, 'the response is what it always was');
    assert.equal((await verdicts()).filter((v: any) => v.status === 'confirmed').length, 0);
    setEnv({ ALG_VERDICT_MEMORY_ENABLED: 'true' });
  });
});

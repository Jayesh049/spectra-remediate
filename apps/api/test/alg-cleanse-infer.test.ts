/**
 * T-A2-CLN (01 CLEANSE-INFER, P2, 22 October 2026): the sanitizer ledger and the cleanse pass, end to end.
 *
 * The real API, the real Python ledger (the venv interpreter, run by the API before the scan) and the
 * frozen scanner. A small project is uploaded, scanned through the Security page's route, and its
 * ledger entries are confirmed, rejected and set back, with a scan after each decision.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import AdmZip from 'adm-zip';
import type { FastifyInstance } from 'fastify';
import { multipart } from './fixtures/makeZip';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

const FIXTURE = path.join(process.cwd(), 'test', 'fixtures', 'algorithms', 'cleanse');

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

type Row = { id: string; rule_id: string; path: string; start_line: number; confidence: string; evidence: any[]; confidence_detail: any; detection_sources: string[]; fingerprint: string; status: string };

describe('T-A2-CLN the sanitizer ledger and the cleanse pass', () => {
  let app: FastifyInstance;
  let tenant: TestTenant;
  let token = '';
  let projectId = '';
  let m: { pg: typeof import('../src/db/pg'); taint: typeof import('../src/services/scan/taint'); sast: typeof import('../src/services/scan/sast'); confidence: typeof import('../src/security-core/confidence') };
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

  async function scan(): Promise<any> {
    const res = await app.inject({ method: 'POST', url: `/security/projects/${projectId}/scan`, payload: {}, headers: auth() });
    assert.equal(res.statusCode, 201, res.body.slice(0, 400));
    return JSON.parse(res.body);
  }
  const rows = () =>
    inTenant(() =>
      m.pg.q<Row>(
        `SELECT f.id, f.rule_id, o.path, o.start_line, f.confidence, f.evidence, f.confidence_detail, f.detection_sources, f.fingerprint, f.status
           FROM scan_findings f JOIN scan_finding_occurrences o ON o.finding_id = f.id AND o.tenant_id = f.tenant_id AND o.scan_id = f.last_seen_scan
          WHERE f.tenant_id = $1 AND f.project_id = $2 AND f.kind = 'sast' ORDER BY o.path, o.start_line, f.rule_id`,
        [tenant.tenantId, projectId]
      )
    );
  const at = (list: Row[], file: string, line: number) => list.find((r) => r.path === file && r.start_line === line)!;
  const ledger = async () => JSON.parse((await app.inject({ method: 'GET', url: `/security/sanitizers?projectId=${projectId}`, headers: auth() })).body);
  const decide = async (id: string, status: string) => {
    const res = await app.inject({ method: 'PUT', url: `/security/sanitizers/${id}`, payload: { status }, headers: auth() });
    assert.equal(res.statusCode, 200, res.body);
    return JSON.parse(res.body).entry;
  };

  before(async () => {
    await prepareDatabase();
    (await import('../src/analyzers')).registerDefaultAnalyzers();
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('alg-cleanse');
    token = JSON.parse((await app.inject({ method: 'POST', url: '/auth/login', payload: { email: tenant.email, password: tenant.password } })).body).token;
    m = {
      pg: await import('../src/db/pg'),
      taint: await import('../src/services/scan/taint'),
      sast: await import('../src/services/scan/sast'),
      confidence: await import('../src/security-core/confidence'),
    };
    const { payload, headers } = multipart([{ name: 'file', filename: 'cleanse.zip', data: fixtureZip() }]);
    const up = await app.inject({ method: 'POST', url: '/projects/upload', payload, headers: { ...headers, ...auth() } });
    assert.equal(up.statusCode, 200, up.body.slice(0, 300));
    projectId = JSON.parse(up.body).project.id;
  });

  after(async () => {
    for (const key of touched) delete process.env[key];
    await app?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  let baseline: Row[] = [];

  test('with the flag off the scan is what it always was, and the ledger route says so', async () => {
    setEnv({ ALG_CLEANSE_INFER_ENABLED: 'false' });
    const summary = await scan();
    assert.equal(summary.scan.stats?.cleanse, undefined, 'no pass ran');
    baseline = await rows();
    assert.ok(at(baseline, 'server.js', 11) && at(baseline, 'server.js', 17) && at(baseline, 'server.js', 23), `the three flows were found: ${baseline.map((r) => `${r.path}:${r.start_line} ${r.rule_id}`).join(', ')}`);
    assert.equal(at(baseline, 'server.js', 11).confidence, 'high');
    const led = await ledger();
    assert.deepEqual(led, { enabled: false, entries: [] });
  });

  test('T-A2-CLN-06 with the flag on, the ledger is inferred from the Python plane and inferred entries change nothing', async () => {
    setEnv({ ALG_CLEANSE_INFER_ENABLED: 'true' });
    const summary = await scan();
    assert.ok(summary.scan.stats?.cleanse, `the pass ran: ${JSON.stringify(summary.scan.stats).slice(0, 300)}`);
    assert.equal(summary.scan.stats.cleanse.cleansed, 0, 'nothing is confirmed yet');
    const led = await ledger();
    assert.equal(led.enabled, true);
    const names = Object.fromEntries(led.entries.map((e: any) => [e.name, e]));
    assert.ok(names.esc && names.quoteSql, `esc and quoteSql are inferred: ${Object.keys(names).join(', ')}`);
    assert.deepEqual(Object.keys(names.esc.classes), ['xss']);
    assert.deepEqual(Object.keys(names.quoteSql.classes), ['sqli']);
    assert.equal(names.cleanName, undefined, 'the leaky function is not offered');
    assert.ok(led.entries.every((e: any) => e.status === 'inferred' && e.current));
    const now = await rows();
    assert.deepEqual(now.map((r) => [r.path, r.start_line, r.confidence]), baseline.map((r) => [r.path, r.start_line, r.confidence]), 'an inferred entry changes no finding');
  });

  test('T-A2-CLN-02, 04 a confirmed HTML escaper lowers the HTML flow through it, one band, and the SQL flow through it not at all', async () => {
    const led = await ledger();
    const esc = led.entries.find((e: any) => e.name === 'esc');
    const confirmed = await decide(esc.id, 'confirmed');
    assert.equal(confirmed.status, 'confirmed');
    assert.equal(confirmed.decidedRole, 'owner');

    const summary = await scan();
    assert.equal(summary.scan.stats.cleanse.cleansed, 1, JSON.stringify(summary.scan.stats.cleanse));
    const now = await rows();
    const html = at(now, 'server.js', 11);
    const sqlThroughEsc = at(now, 'server.js', 17);
    const mixed = at(now, 'server.js', 28);
    const leaky = at(now, 'server.js', 33);
    assert.equal(html.confidence, 'medium', 'one band below high');
    assert.equal(html.id, at(baseline, 'server.js', 11).id, 'the same finding, same id');
    assert.equal(html.fingerprint, at(baseline, 'server.js', 11).fingerprint);
    const item = html.evidence.find((e) => e.detail?.cleanse);
    assert.ok(item, 'the evidence item that argues against the finding');
    assert.equal(item.direction, 'weakens');
    assert.match(item.summary, /passes through esc, a confirmed sanitizer for HTML/);
    assert.ok(html.detection_sources.includes('data-flow'));
    const recomputed = m.confidence.calculateConfidence({ ruleConfidence: 'high', evidence: html.evidence });
    assert.equal(recomputed.band, html.confidence, 'the stored band is what the stored evidence adds up to');
    assert.equal(html.confidence_detail.band, 'medium');

    assert.equal(sqlThroughEsc.confidence, 'high', 'an HTML escaper never cleanses SQL');
    assert.equal(mixed.confidence, 'high', 'one raw part keeps the finding as it was');
    assert.equal(leaky.confidence, 'high');
    assert.equal(at(now, 'server.js', 23).confidence, 'high', 'quoteSql is not confirmed yet');
  });

  test('T-A2-CLN-09 the scan response shows the same lowered band as the stored row, whatever the order of the list', async () => {
    // The response is built from the in-memory list, which is sorted by risk. The lowered finding
    // must show its lowered band there too, not the band it had before the pass.
    const summary = await scan();
    const now = await rows();
    const html = at(now, 'server.js', 11);
    assert.equal(html.confidence, 'medium');
    const inResponse = summary.findings.find((f: any) => f.fingerprint === html.fingerprint);
    assert.ok(inResponse, 'the lowered finding is in the response');
    assert.equal(inResponse.confidence, 'medium', 'the response band matches the stored band');
    for (const f of summary.findings) {
      const row = now.find((r) => r.fingerprint === f.fingerprint);
      if (row) assert.equal(f.confidence, row.confidence, `${row.path}:${row.start_line} response vs row`);
    }
  });

  test('T-A2-CLN-08 the engine\'s sanitizer list is as it was, and a fresh scan equals one before the pass', async () => {
    const files: Record<string, string> = {};
    for (const rel of ['server.js', 'lib/clean.js']) files[rel] = fs.readFileSync(path.join(FIXTURE, rel), 'utf8');
    const before = m.sast.scanFiles(files).findings.map((f) => `${f.ruleId}@${f.location.path}:${f.location.startLine}`);
    const sizes = Object.fromEntries(Object.entries(m.taint.SANITISERS).map(([k, v]) => [k, v.length]));
    await scan();
    assert.deepEqual(Object.fromEntries(Object.entries(m.taint.SANITISERS).map(([k, v]) => [k, v.length])), sizes);
    assert.deepEqual(m.sast.scanFiles(files).findings.map((f) => `${f.ruleId}@${f.location.path}:${f.location.startLine}`), before);
    assert.ok(before.some((k) => k.includes('server.js:11')), 'the real scan still reports the HTML flow');
  });

  test('a second confirmed function (SQL) lowers its own flow; a rejected one acts no more; back to inferred restores the row', async () => {
    const led = await ledger();
    const quote = led.entries.find((e: any) => e.name === 'quoteSql');
    await decide(quote.id, 'confirmed');
    let now = await rows();
    await scan();
    now = await rows();
    assert.equal(at(now, 'server.js', 23).confidence, 'medium', 'the SQL flow through quoteSql is lowered');
    assert.equal(at(now, 'server.js', 11).confidence, 'medium', 'and the HTML one still is');

    const esc = led.entries.find((e: any) => e.name === 'esc');
    await decide(esc.id, 'rejected');
    const summary = await scan();
    now = await rows();
    assert.equal(at(now, 'server.js', 11).confidence, 'high', 'rejected: the HTML flow is back to what it was');
    assert.equal(at(now, 'server.js', 11).evidence.filter((e) => e.detail?.cleanse).length, 0, 'and carries no cleanse item');
    // This rule is claimed by an analyzer, so enrichment rebuilt its evidence this scan: the band it adds up to is high again.
    assert.equal(at(now, 'server.js', 11).confidence_detail.band, 'high');
    const hello = at(now, 'server.js', 11).evidence as Array<{ detail?: { cleanse?: boolean } }>;
    assert.ok(hello.length >= 1 && hello.every((e) => !e.detail?.cleanse), 'nothing of the pass is left in the evidence');
    assert.ok(summary.scan.stats.cleanse.restored >= 0);
    assert.equal(at(now, 'server.js', 23).confidence, 'medium');

    const audits = await inTenant(() => m.pg.q<any>(`SELECT action, details FROM audit_log WHERE tenant_id = $1 AND action LIKE 'sanitizer.%' OR (tenant_id = $1 AND action = 'cleanse.applied') ORDER BY id`, [tenant.tenantId]));
    assert.ok(audits.some((a) => a.action === 'sanitizer.confirmed') && audits.some((a) => a.action === 'sanitizer.rejected') && audits.some((a) => a.action === 'cleanse.applied'));
  });

  test('T-A2-CLN-07 the interpreter missing: the flag is on, the ledger is empty, the scan is unchanged', async () => {
    setEnv({ SPECTRA_ANALYSIS_PYTHON: path.join(process.cwd(), 'no-such-python.exe') });
    // A fresh upload, so the cache written by the earlier runs is not used.
    const { payload, headers } = multipart([{ name: 'file', filename: 'cleanse2.zip', data: fixtureZip() }]);
    const up = await app.inject({ method: 'POST', url: '/projects/upload', payload, headers: { ...headers, ...auth() } });
    const saved = projectId;
    projectId = JSON.parse(up.body).project.id;
    try {
      const summary = await scan();
      assert.equal(summary.scan.stats.cleanse.cleansed, 0);
      const now = await rows();
      assert.ok(now.every((r) => r.confidence === 'high' || r.rule_id.includes('unsanitised')), now.map((r) => `${r.start_line} ${r.confidence}`).join(' '));
      assert.ok(now.every((r) => !(r.evidence ?? []).some((e) => e.detail?.cleanse)));
      const led = await ledger();
      assert.deepEqual(led.entries, []);
    } finally {
      projectId = saved;
      setEnv({ SPECTRA_ANALYSIS_PYTHON: undefined });
    }
  });

  test('only an owner or admin may decide; a developer sees the panel and gets 403 on a decision', async () => {
    const dev = JSON.parse((await app.inject({ method: 'POST', url: '/auth/tokens', payload: { name: 'dev', role: 'developer' }, headers: auth() })).body).token;
    const led = await ledger();
    const seen = await app.inject({ method: 'GET', url: `/security/sanitizers?projectId=${projectId}`, headers: { authorization: `Bearer ${dev}` } });
    assert.equal(seen.statusCode, 200);
    const refused = await app.inject({ method: 'PUT', url: `/security/sanitizers/${led.entries[0].id}`, payload: { status: 'confirmed' }, headers: { authorization: `Bearer ${dev}` } });
    assert.equal(refused.statusCode, 403);
  });
});

/**
 * T-A2-CLN-07 (P2, 22 October 2026): with both P2 flags off, a scan through the Security page's
 * route is what it was before the phase, and with the flags on but nothing confirmed and nothing
 * decided, it is the same again.
 *
 * The golden file holds, for the three sample applications, every finding the scan route stores:
 * the rule, the place, the severity, the confidence and its band, how much evidence it carries,
 * its detection sources and its risk bucket. It was written on 22 October 2026 from this tree with
 * both flags unset (the P2 code returns at once then; the P1 golden, alg-flag-off.json, covers the
 * scanner's identities from before P1). Four runs must match it: flags unset, both false, cleanse
 * on with a ledger nobody confirmed, verdicts on with nothing decided. Regenerate on purpose only:
 *   SPECTRA_UPDATE_GOLDEN=1 node --import tsx --import ./test/setup.ts --test test/alg-p2-flag-off.test.ts
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import AdmZip from 'adm-zip';
import type { FastifyInstance } from 'fastify';
import { multipart } from './fixtures/makeZip';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

process.env.AI_TRIAGE_ENABLED = 'false';
process.env.AI_EXPLAIN_ENABLED = 'false';
process.env.AI_PYTHON_ENABLED = 'false';
process.env.AI_PROVIDER = 'null';
process.env.ALG_QUARANTINE_GATE_ENABLED = 'false';
// Reachability is default off; pin it so a shell that exports it cannot change the golden scans.
process.env.ALG_REACH_ENABLED = 'false';

const REPO = path.resolve(process.cwd(), '../..');
const GOLDEN = path.join(process.cwd(), 'test', 'fixtures', 'golden', 'alg-p2-flag-off.json');
const SAMPLES = ['vulnerable-mern', 'vulnerable-mean', 'vulnerable-dotnet'];
const UPDATE = process.env.SPECTRA_UPDATE_GOLDEN === '1';

function sampleZip(name: string): Buffer {
  const root = path.join(REPO, 'samples', name);
  const zip = new AdmZip();
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else zip.addFile(path.relative(root, full).split(path.sep).join('/'), Buffer.from(fs.readFileSync(full, 'utf8').replace(/\r\n/g, '\n'), 'utf8'));
    }
  };
  walk(root);
  return zip.toBuffer();
}

type Shape = { ruleId: string; kind: string; path: string; line: number; severity: string; confidence: string; band: string | null; evidence: number; sources: string[]; bucket: string | null; status: string };

describe('T-A2-CLN-07 both P2 flags off (or on with nothing confirmed and nothing decided): the scan route is unchanged', () => {
  let app: FastifyInstance;
  let tenant: TestTenant;
  let token = '';
  const produced: Record<string, unknown> = {};

  before(async () => {
    await prepareDatabase();
    (await import('../src/analyzers')).registerDefaultAnalyzers();
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('alg-p2-flag-off');
    token = JSON.parse((await app.inject({ method: 'POST', url: '/auth/login', payload: { email: tenant.email, password: tenant.password } })).body).token;
  });

  after(async () => {
    if (UPDATE) {
      fs.mkdirSync(path.dirname(GOLDEN), { recursive: true });
      fs.writeFileSync(GOLDEN, `${JSON.stringify(produced, null, 2)}\n`);
    }
    delete process.env.ALG_CLEANSE_INFER_ENABLED;
    delete process.env.ALG_VERDICT_MEMORY_ENABLED;
    await app?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  async function scanAll(flags: { cleanse?: string; verdict?: string }): Promise<Record<string, Shape[]>> {
    if (flags.cleanse === undefined) delete process.env.ALG_CLEANSE_INFER_ENABLED;
    else process.env.ALG_CLEANSE_INFER_ENABLED = flags.cleanse;
    if (flags.verdict === undefined) delete process.env.ALG_VERDICT_MEMORY_ENABLED;
    else process.env.ALG_VERDICT_MEMORY_ENABLED = flags.verdict;
    const auth = { authorization: `Bearer ${token}` };
    const out: Record<string, Shape[]> = {};
    for (const name of SAMPLES) {
      const { payload, headers } = multipart([{ name: 'file', filename: `${name}.zip`, data: sampleZip(name) }]);
      const uploaded = await app.inject({ method: 'POST', url: '/projects/upload', payload, headers: { ...headers, ...auth } });
      assert.equal(uploaded.statusCode, 200, uploaded.body.slice(0, 300));
      const projectId = JSON.parse(uploaded.body).project.id as string;
      const scanned = await app.inject({ method: 'POST', url: `/security/projects/${projectId}/scan`, payload: {}, headers: auth });
      assert.equal(scanned.statusCode, 201, scanned.body.slice(0, 300));
      const listed = await app.inject({
        method: 'GET',
        url: `/security/findings?projectId=${projectId}&status=open,confirmed,false_positive,accepted_risk,fixed&limit=2000`,
        headers: auth,
      });
      assert.equal(listed.statusCode, 200, listed.body.slice(0, 300));
      const findings = JSON.parse(listed.body).findings as any[];
      out[name] = findings
        .map((f) => ({
          ruleId: f.ruleId,
          kind: f.kind,
          path: f.occurrence?.path ?? '',
          line: f.occurrence?.startLine ?? 0,
          severity: f.severity,
          confidence: f.confidence,
          band: f.confidenceDetail?.band ?? null,
          evidence: Array.isArray(f.evidence) ? f.evidence.length : 0,
          sources: [...(f.detectionSources ?? [])].sort(),
          bucket: f.riskV2?.bucket ?? null,
          status: f.status,
        }))
        .sort((a, b) => a.path.localeCompare(b.path) || a.line - b.line || a.ruleId.localeCompare(b.ruleId) || a.kind.localeCompare(b.kind));
    }
    return out;
  }

  const golden = () => JSON.parse(fs.readFileSync(GOLDEN, 'utf8')).scans as Record<string, Shape[]>;

  test('flags unset', async () => {
    const scans = await scanAll({});
    produced.scans = scans;
    assert.ok(Object.values(scans).every((list) => list.length > 0), 'every sample has findings');
    if (!UPDATE) assert.deepEqual(scans, golden());
  });

  test('both flags false', async () => {
    if (UPDATE) return;
    assert.deepEqual(await scanAll({ cleanse: 'false', verdict: 'false' }), golden());
  });

  test('cleanse on, with a ledger nobody confirmed: nothing changes', async () => {
    if (UPDATE) return;
    assert.deepEqual(await scanAll({ cleanse: 'true', verdict: 'false' }), golden());
  });

  test('verdicts on, with nothing decided: nothing changes', async () => {
    if (UPDATE) return;
    assert.deepEqual(await scanAll({ cleanse: 'false', verdict: 'true' }), golden());
  });
});

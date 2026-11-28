/**
 * T-A1-GATE-08: with the gate's flag off, the product does exactly what it did before the gate existed.
 *
 * Two proofs, both against a golden file written from the last commit before P1 (9e40889), before any
 * caller was wired to the gate:
 *  1. the scanner: every finding the scanner produces for the three sample applications, with its
 *     fingerprint, compared field by field;
 *  2. the product path: upload a ZIP, scan it, build the fixed ZIP, and compare the findings, the
 *     triage the console shows, and every file in the fixed ZIP (SECURITY_CHANGES.md with its
 *     timestamp and finding ids taken out).
 *
 * The product path runs three times: flag unset, flag set to false, and flag set to true with no
 * model configured. All three must match the golden file. Regenerate it only on purpose:
 *   SPECTRA_UPDATE_GOLDEN=1 node --import tsx --import ./test/setup.ts --test test/alg-flag-off.test.ts
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import AdmZip from 'adm-zip';
import type { FastifyInstance } from 'fastify';
import { multipart } from './fixtures/makeZip';
import { artifactsDir, closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

// The AI plane stays off for this proof, whatever the developer's .env says: the golden file is the
// product without a model, and dotenv never overrides a variable that is already set.
process.env.AI_TRIAGE_ENABLED = 'false';
process.env.AI_EXPLAIN_ENABLED = 'false';
process.env.AI_PYTHON_ENABLED = 'false';
process.env.AI_PROVIDER = 'null';

const REPO = path.resolve(process.cwd(), '../..');
const GOLDEN = path.join(process.cwd(), 'test', 'fixtures', 'golden', 'alg-flag-off.json');
const SAMPLES = ['vulnerable-mern', 'vulnerable-mean', 'vulnerable-dotnet'];
const UPDATE = process.env.SPECTRA_UPDATE_GOLDEN === '1';

const sha = (data: Buffer | string) => crypto.createHash('sha256').update(data).digest('hex');

function sampleFiles(name: string): Record<string, string> {
  const root = path.join(REPO, 'samples', name);
  const files: Record<string, string> = {};
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else files[path.relative(root, full).split(path.sep).join('/')] = fs.readFileSync(full, 'utf8').replace(/\r\n/g, '\n');
    }
  };
  walk(root);
  return files;
}

function sampleZip(name: string): Buffer {
  const zip = new AdmZip();
  for (const [rel, content] of Object.entries(sampleFiles(name))) zip.addFile(rel, Buffer.from(content, 'utf8'));
  return zip.toBuffer();
}

/** Keys whose values change on every run and say nothing about behaviour. */
const VOLATILE = new Set(['id', 'tenantId', 'projectId', 'createdAt', 'updatedAt', 'triagedAt', 'bundleId', 'findingId']);

function stable(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stable);
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      if (!VOLATILE.has(key)) out[key] = stable((value as Record<string, unknown>)[key]);
    }
    return out;
  }
  return value;
}

const byPlace = (a: any, b: any) =>
  String(a.file ?? '').localeCompare(String(b.file ?? '')) || (a.line ?? 0) - (b.line ?? 0) || String(a.type).localeCompare(String(b.type)) || String(a.title).localeCompare(String(b.title));

/**
 * SECURITY_CHANGES.md as a sorted list of its entries. The bundle reads the findings without an
 * ORDER BY, so the same fixes can be listed in either order from one run to the next (seen on 13
 * October 2026, before any P1 caller change); the entries themselves, and every fixed file, are what
 * must not change. The timestamp, the finding ids and the entry numbers are taken out.
 */
function changelogEntries(text: string): string[] {
  const [head, ...sections] = text
    .replace(/^Generated: .*$/m, 'Generated: <time>')
    .replace(/\*\*Finding ID:\*\* `[^`]+`/g, '**Finding ID:** `<id>`')
    .split(/\n## \d+\. /);
  return [head, ...sections.sort()];
}

function readGolden(): any {
  return JSON.parse(fs.readFileSync(GOLDEN, 'utf8'));
}

describe('T-A1-GATE-08 flag off: the product is unchanged', () => {
  let app: FastifyInstance;
  let tenant: TestTenant;
  let token = '';
  const produced: Record<string, unknown> = {};

  before(async () => {
    await prepareDatabase();
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('alg-flag-off');
    const login = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: tenant.email, password: tenant.password } });
    token = JSON.parse(login.body).token;
  });

  after(async () => {
    if (UPDATE) {
      fs.mkdirSync(path.dirname(GOLDEN), { recursive: true });
      fs.writeFileSync(GOLDEN, `${JSON.stringify(produced, null, 2)}\n`);
    }
    await app?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('the scanner finds the same findings, with the same identities, in the three sample applications', async () => {
    const { analyseFiles } = await import('../src/services/scan/pipeline');
    const scanner: Record<string, unknown> = {};
    for (const name of SAMPLES) {
      const { findings } = analyseFiles({ tenantId: 'golden', projectId: 'golden', commitSha: '0000000', trigger: 'manual', files: sampleFiles(name) });
      scanner[name] = findings
        .map((f) => ({ kind: f.kind, ruleId: f.ruleId, path: f.occurrence.path, line: f.occurrence.startLine, severity: f.severity, confidence: f.confidence, fingerprint: f.fingerprint }))
        .sort((a, b) => a.path.localeCompare(b.path) || a.line - b.line || a.ruleId.localeCompare(b.ruleId) || a.fingerprint.localeCompare(b.fingerprint));
    }
    produced.scanner = scanner;
    if (!UPDATE) assert.deepEqual(scanner, readGolden().scanner);
  });

  async function uploadScanFix(flag: string | undefined): Promise<unknown> {
    if (flag === undefined) delete process.env.ALG_QUARANTINE_GATE_ENABLED;
    else process.env.ALG_QUARANTINE_GATE_ENABLED = flag;
    const auth = { authorization: `Bearer ${token}` };

    const { payload, headers } = multipart([{ name: 'file', filename: 'vulnerable-mern.zip', data: sampleZip('vulnerable-mern') }]);
    const uploaded = await app.inject({ method: 'POST', url: '/projects/upload', payload, headers: { ...headers, ...auth } });
    assert.equal(uploaded.statusCode, 200, uploaded.body.slice(0, 300));
    const projectId = JSON.parse(uploaded.body).project.id as string;

    const scanned = await app.inject({ method: 'POST', url: `/projects/${projectId}/scan`, headers: auth });
    assert.equal(scanned.statusCode, 200, scanned.body.slice(0, 300));
    const scan = JSON.parse(scanned.body);

    const bundled = await app.inject({ method: 'POST', url: `/projects/${projectId}/remediate/bundle`, payload: {}, headers: auth });
    assert.equal(bundled.statusCode, 200, bundled.body.slice(0, 300));

    const projectDir = path.join(artifactsDir, tenant.tenantId, projectId);
    const zipName = fs.readdirSync(projectDir).find((n) => n.endsWith('-fixed.zip'));
    assert.ok(zipName, 'the fixed ZIP was written');
    const entries: Record<string, unknown> = {};
    for (const entry of new AdmZip(path.join(projectDir, zipName!)).getEntries()) {
      if (entry.isDirectory) continue;
      const body = entry.getData();
      if (entry.entryName.endsWith('SECURITY_CHANGES.md')) {
        entries[entry.entryName] = changelogEntries(body.toString('utf8'));
      } else if (entry.entryName.endsWith('security-changes.json')) {
        entries[entry.entryName] = (stable(JSON.parse(body.toString('utf8'))) as any[]).sort(byPlace);
      } else {
        entries[entry.entryName] = sha(body);
      }
    }

    return {
      stack: scan.stack,
      findings: (stable(scan.findings) as any[]).sort(byPlace),
      fixedZip: Object.fromEntries(Object.entries(entries).sort(([a], [b]) => a.localeCompare(b))),
    };
  }

  test('upload, scan and fixed ZIP match the golden file with the flag unset', async () => {
    const result = await uploadScanFix(undefined);
    produced.product = result;
    if (!UPDATE) assert.deepEqual(result, readGolden().product);
  });

  test('the same with the flag set to false', async () => {
    if (UPDATE) return;
    assert.deepEqual(await uploadScanFix('false'), readGolden().product);
  });

  test('the same with the flag on and no model configured: the gate adds nothing when nothing is sent', async () => {
    if (UPDATE) return;
    assert.deepEqual(await uploadScanFix('true'), readGolden().product);
    delete process.env.ALG_QUARANTINE_GATE_ENABLED;
  });
});

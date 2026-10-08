/**
 * Reported issues through the API (5 Oct 2026): an audit's finding kept with its evidence, read,
 * and found in the code. The application is the audited-shape fixture; every credential in a request
 * is made up when the test runs, and the test checks it is never stored.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { auditedAppZip } from './fixtures/aspnetApp';
import { multipart } from './fixtures/makeZip';

const CATALOGUE = path.join(__dirname, 'fixtures', 'catalogue');
const cookie = `fake${Math.random().toString(36).slice(2, 12)}`;

/** A real 1x1 PNG, built byte by byte. */
function tinyPng(): Buffer {
  const crcTable = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  const crc = (buf: Buffer) => {
    let c = 0xffffffff;
    for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type: string, data: Buffer) => {
    const body = Buffer.concat([Buffer.from(type), data]);
    const out = Buffer.alloc(8 + data.length + 4);
    out.writeUInt32BE(data.length, 0);
    body.copy(out, 4);
    out.writeUInt32BE(crc(body), 8 + data.length);
    return out;
  };
  const ihdr = Buffer.from([0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(Buffer.from([0, 255, 255, 255]))), chunk('IEND', Buffer.alloc(0))]);
}

const burpRequest = `GET / HTTP/1.1\r\nHost: upccms.example.test\r\nUser-Agent: PostmanRuntime/7.48.1\r\nCookie: idsession=${cookie}\r\nPostman-Token: ${cookie}-tok\r\n\r\n`;

describe('reported issues with their evidence', () => {
  let app: FastifyInstance;
  let tenant: TestTenant;
  let other: TestTenant;
  let token = '';
  let otherToken = '';
  let viewerToken = '';
  let sessionId = '';
  let projectId = '';
  let m: { client: typeof import('../src/db/client'); ocr: typeof import('../src/services/reports/ocr') };

  const call = (method: 'GET' | 'POST' | 'PATCH' | 'DELETE', url: string, body?: unknown, bearer = token) =>
    app.inject({ method, url, payload: body as never, headers: { authorization: `Bearer ${bearer}` } });
  const attach = (rid: string, filename: string, data: Buffer, bearer = token) => {
    const { payload, headers } = multipart([{ name: 'file', filename, data }]);
    return app.inject({ method: 'POST', url: `/remediation/reports/${rid}/attachments`, payload, headers: { ...headers, authorization: `Bearer ${bearer}` } });
  };
  const create = async (body: Record<string, unknown>) => {
    const res = await call('POST', `/remediation/sessions/${sessionId}/reports`, body);
    assert.equal(res.statusCode, 201, res.body);
    return JSON.parse(res.body).report;
  };

  before(async () => {
    await prepareDatabase();
    const { runCatalogueImport } = await import('../src/services/catalogue/cli');
    await runCatalogueImport({ file: path.join(CATALOGUE, 'cwe-sample.xml'), dryRun: false });
    await runCatalogueImport({ file: path.join(CATALOGUE, 'cwe-config-sample.xml'), dryRun: false });
    (await import('../src/analyzers')).registerDefaultAnalyzers();
    m = { client: await import('../src/db/client'), ocr: await import('../src/services/reports/ocr') };
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('reports');
    other = await createTenant('reports-other');
    const login = async (t: TestTenant) => JSON.parse((await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } })).body).token as string;
    token = await login(tenant);
    otherToken = await login(other);
    viewerToken = JSON.parse((await call('POST', '/auth/tokens', { name: 'viewer', role: 'viewer' })).body).token;

    const { payload, headers } = multipart([{ name: 'name', value: 'Audited Web API' }, { name: 'archive', filename: 'webapp.zip', data: auditedAppZip() }]);
    const res = await app.inject({ method: 'POST', url: '/remediation/sessions', payload, headers: { ...headers, authorization: `Bearer ${token}` } });
    assert.equal(res.statusCode, 201, res.body.slice(0, 300));
    ({ id: sessionId, projectId } = JSON.parse(res.body).session);
  });

  after(async () => {
    m?.ocr.setOcrEngine(null);
    await app?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (other) await dropTenant(other.tenantId);
    await closeDatabase();
  });

  test('an issue is kept with its request, and the request keeps no credential', async () => {
    const report = await create({ title: 'Server Banner Grabbing', source: 'burp', cwe: 'CWE-200', severity: 'Low', cvss: 3.1, owaspCategory: 'OWASP Information Gathering Testing', description: 'The Server header names IIS and its version.', request: burpRequest });
    assert.equal(report.status, 'open');
    assert.equal(report.method, 'GET', 'taken from the request');
    assert.equal(report.url, 'https://upccms.example.test/');
    assert.deepEqual(report.cwe, [200]);
    assert.equal(report.severity, 'low');
    assert.ok(!JSON.stringify(report).includes(cookie), 'no cookie or token in what is stored');
    assert.match(report.request, /Cookie: <redacted>/);
  });

  test('what cannot be stored is refused with the reason', async () => {
    const bad = [
      [{ source: 'burp' }, 'FIELD_REQUIRED'],
      [{ title: 'x', source: 'nessus' }, 'INVALID_FIELD'],
      [{ title: 'x', source: 'burp', cvss: 11 }, 'INVALID_FIELD'],
      [{ title: 'x', source: 'burp', severity: 'urgent' }, 'INVALID_FIELD'],
      [{ title: 'x', source: 'burp', request: 'this is not a request' }, 'INVALID_REQUEST'],
      [{ title: 'x'.repeat(201), source: 'burp' }, 'FIELD_TOO_LONG'],
    ] as const;
    for (const [body, code] of bad) {
      const res = await call('POST', `/remediation/sessions/${sessionId}/reports`, body);
      assert.equal(res.statusCode, 400, JSON.stringify(body));
      assert.equal(JSON.parse(res.body).code, code, JSON.stringify(body));
    }
  });

  test('a screenshot is kept and served as an image that cannot run anything', async () => {
    const report = await create({ title: 'Improper Error Handling', source: 'browser', cwe: 'CWE-209' });
    const res = await attach(report.id, 'error page.png', tinyPng());
    assert.equal(res.statusCode, 201, res.body);
    const [a] = JSON.parse(res.body).attachments;
    assert.equal(a.kind, 'screenshot');
    assert.equal(a.mime, 'image/png');
    const file = await call('GET', `/remediation/reports/${report.id}/attachments/${a.id}`);
    assert.equal(file.statusCode, 200);
    assert.equal(file.headers['content-type'], 'image/png');
    assert.equal(file.headers['x-content-type-options'], 'nosniff');
    assert.equal(file.headers['content-security-policy'], "default-src 'none'");
    assert.match(String(file.headers['cache-control']), /no-store/);
    assert.ok(fs.existsSync(path.join(m.client.getArtifactsDir(), tenant.tenantId, projectId, 'evidence', report.id)));
  });

  test('files that are neither screenshots nor requests are refused, whatever their name says', async () => {
    const report = await create({ title: 'Evidence checks', source: 'other' });
    const gif = Buffer.from('GIF89a\x01\x00\x01\x00\x00\x00\x00;', 'latin1');
    const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
    assert.equal((await attach(report.id, 'shot.gif', gif)).statusCode, 415);
    assert.equal((await attach(report.id, 'shot.png', svg)).statusCode, 415, 'an SVG named .png is still refused');
    const big = Buffer.concat([tinyPng(), Buffer.alloc(10 * 1024 * 1024)]);
    assert.equal((await attach(report.id, 'huge.png', big)).statusCode, 413);
  });

  test('a HAR export is kept without its credentials, and fills the request when there was none', async () => {
    const report = await create({ title: 'CORS', source: 'browser', cwe: 'CWE-942' });
    const har = JSON.stringify({ log: { entries: [{ request: { method: 'OPTIONS', url: 'https://apiebegin.example.test/api/Ccms/ccms_ops', headers: [{ name: 'Origin', value: 'https://other.example.test' }, { name: 'Cookie', value: `s=${cookie}` }] } }] } });
    const res = await attach(report.id, 'session.har', Buffer.from(har));
    assert.equal(res.statusCode, 201, res.body);
    const body = JSON.parse(res.body);
    assert.equal(body.attachments[0].kind, 'har');
    assert.match(body.report.request, /^OPTIONS \/api\/Ccms\/ccms_ops HTTP\/1\.1/);
    const stored = await call('GET', `/remediation/reports/${report.id}/attachments/${body.attachments[0].id}`);
    assert.ok(!stored.body.includes(cookie), 'the stored export holds no cookie');
    assert.equal(stored.headers['content-type'], 'text/plain; charset=utf-8', 'a text export is never served as something a browser runs');
  });

  test('reading a screenshot: the text is suggested, credentials taken out, and kept with the file', async () => {
    m.ocr.setOcrEngine({ read: async () => ({ text: `1 GET / HTTP/1.1 1 HTTP/1.1 200 OK\n2 Host: upccms.example.test 2 Server: Microsoft-IIS/10.0\n3 Cookie: s=${cookie} 3 X-Powered-By: ASP.NET`, confidence: 88 }) });
    const report = await create({ title: 'Backend Technology Disclosure', source: 'burp' });
    const a = JSON.parse((await attach(report.id, 'burp.png', tinyPng())).body).attachments[0];
    const res = await call('POST', `/remediation/reports/${report.id}/attachments/${a.id}/ocr`);
    assert.equal(res.statusCode, 200, res.body);
    const { ocr } = JSON.parse(res.body);
    assert.deepEqual(ocr.request, { method: 'GET', path: '/' });
    assert.equal(ocr.confidence, 88);
    assert.ok(ocr.responseHeaders.some((h: { name: string }) => h.name === 'Server'));
    assert.ok(!res.body.includes(cookie));
    const kept = JSON.parse((await call('GET', `/remediation/reports/${report.id}`)).body).attachments[0];
    assert.equal(kept.ocrConfidence, 88);
    assert.ok(kept.ocrText && !kept.ocrText.includes(cookie));
  });

  test('an enlarged copy of a small screenshot is what gets read, and it must be an image', async () => {
    let read: Buffer | null = null;
    m.ocr.setOcrEngine({ read: async (image) => ((read = image), { text: '1 GET / HTTP/1.1', confidence: 61 }) });
    const report = await create({ title: 'Small screenshot', source: 'burp' });
    const a = JSON.parse((await attach(report.id, 'small.png', tinyPng())).body).attachments[0];
    const enlarged = Buffer.concat([tinyPng(), Buffer.from('enlarged')]);
    const ocrWith = (data: Buffer) => {
      const { payload, headers } = multipart([{ name: 'rendering', filename: 'rendering.png', data }]);
      return app.inject({ method: 'POST', url: `/remediation/reports/${report.id}/attachments/${a.id}/ocr`, payload, headers: { ...headers, authorization: `Bearer ${token}` } });
    };
    const res = await ocrWith(enlarged);
    assert.equal(res.statusCode, 200, res.body);
    assert.equal(JSON.parse(res.body).ocr.enlarged, true);
    assert.ok(read && (read as Buffer).equals(enlarged), 'the engine read the enlarged copy');
    assert.equal((await ocrWith(Buffer.from('<svg/>'))).statusCode, 415);
    const kept = JSON.parse((await call('GET', `/remediation/reports/${report.id}`)).body).attachments[0];
    assert.equal(kept.bytes, tinyPng().length, 'the stored screenshot is still the original');
  });

  test('when OCR is not installed, the answer says so', async () => {
    m.ocr.setOcrEngine({ read: async () => Promise.reject(new m.ocr.OcrUnavailable('OCR is not installed on this computer.')) });
    const report = await create({ title: 'Needs OCR', source: 'burp' });
    const a = JSON.parse((await attach(report.id, 'burp.png', tinyPng())).body).attachments[0];
    const res = await call('POST', `/remediation/reports/${report.id}/attachments/${a.id}/ocr`);
    assert.equal(res.statusCode, 503);
    assert.equal(JSON.parse(res.body).code, 'OCR_UNAVAILABLE');
  });

  test('find in code: an issue of a kind that is here is tied to the line where it is', async () => {
    const report = await create({ title: 'Server Banner Grabbing', source: 'burp', cwe: 'CWE-200', request: burpRequest });
    const res = await call('POST', `/remediation/reports/${report.id}/locate`);
    assert.equal(res.statusCode, 200, res.body);
    const { located, report: after } = JSON.parse(res.body);
    assert.equal(located.status, 'located');
    assert.equal(after.status, 'located');
    const top = located.findings[0];
    assert.match(top.title, /Server header/);
    assert.match(top.file, /Web\.config$/);
    assert.equal(top.location.status, 'verified');
    assert.ok(after.linkedFindings.includes(top.ref.id));
    // The audit filed it under CWE-200, which covers every disclosure; the name narrows it.
    const titles = located.findings.map((f: { title: string }) => f.title).join(' | ');
    assert.ok(!/custom error page|TRACE/i.test(titles), titles);
    assert.ok(located.findings.every((f: { cwe: number[] }) => f.cwe.includes(497)), titles);
  });

  test('fix and retest: refused until the issue is found in the code, then fixed and its status kept', async () => {
    const report = await create({ title: 'Backend Technology Disclosure', source: 'burp', cwe: 'CWE-200', request: burpRequest });
    const early = await call('POST', `/remediation/reports/${report.id}/fix`, { confirm: true });
    assert.equal(early.statusCode, 409);
    assert.equal(JSON.parse(early.body).code, 'NOT_LOCATED');
    await call('POST', `/remediation/reports/${report.id}/locate`);
    assert.equal((await call('POST', `/remediation/reports/${report.id}/fix`, {})).statusCode, 400, 'a confirmation is needed');
    const started = await call('POST', `/remediation/reports/${report.id}/fix`, { confirm: true });
    assert.equal(started.statusCode, 202, started.body);
    const jobId = JSON.parse(started.body).job.id;
    let job: { status: string; result: { items: Array<{ status: string; title: string }> } | null } = { status: 'running', result: null };
    for (let i = 0; i < 200 && job.status === 'running'; i += 1) {
      await new Promise((r) => setTimeout(r, 100));
      job = JSON.parse((await call('GET', `/remediation/fix-all/${jobId}`)).body).job;
    }
    assert.equal(job.status, 'done');
    assert.ok(job.result!.items.length >= 4, 'every disclosure header the issue was tied to');
    assert.ok(job.result!.items.every((i) => i.status === 'fixed_not_retested'), JSON.stringify(job.result!.items));
    const after = JSON.parse((await call('GET', `/remediation/reports/${report.id}`)).body).report;
    assert.equal(after.status, 'fixed_not_retested', 'no running copy here: fixed and proven, and said not to be retested');
  });

  test('retest as uploaded: refused until found in the code; with nothing to run it here it says so, and the status moves only on a real answer', async () => {
    const report = await create({ title: 'Server Banner Grabbing', source: 'burp', cwe: 'CWE-200', request: burpRequest });
    const early = await call('POST', `/remediation/reports/${report.id}/retest`);
    assert.equal(early.statusCode, 409);
    assert.equal(JSON.parse(early.body).code, 'NOT_LOCATED');
    await call('POST', `/remediation/reports/${report.id}/locate`);
    assert.equal((await call('POST', `/remediation/reports/${report.id}/retest`, undefined, viewerToken)).statusCode, 403);

    const started = await call('POST', `/remediation/reports/${report.id}/retest`);
    assert.equal(started.statusCode, 202, started.body);
    const jobId = JSON.parse(started.body).job.id;
    let job: { status: string; result: { verdict: string; detail: string } | null } = { status: 'running', result: null };
    for (let i = 0; i < 200 && job.status === 'running'; i += 1) {
      await new Promise((r) => setTimeout(r, 100));
      job = JSON.parse((await call('GET', `/remediation/retests/${jobId}`)).body).job;
    }
    assert.equal(job.status, 'done');
    assert.equal(job.result!.verdict, 'not_run', 'these tests run nothing (SPECTRA_HOST_RUN and SPECTRA_CONTAINERS are off)');
    assert.match(job.result!.detail, /No way to run this application/);
    assert.equal((await call('GET', `/remediation/retests/${jobId}`, undefined, otherToken)).statusCode, 404, 'only the person who started it');
    assert.equal(JSON.parse((await call('GET', `/remediation/reports/${report.id}`)).body).report.status, 'located', 'not run is not an answer');

    // A real answer moves the status: not reproduced, then reproduced again.
    const pg = await import('../src/db/pg');
    const store = await import('../src/services/reports/store');
    const statusNow = async () => JSON.parse((await call('GET', `/remediation/reports/${report.id}`)).body).report.status;
    const passed = { title: 'No Server header', status: 'passed' as const, detail: 'answered as expected' };
    await pg.withTenant(tenant.tenantId, tenant.userId, () => store.recordRetest(tenant.tenantId, report.id, 'job-np', { verdict: 'not_reproduced', results: [passed] }));
    assert.equal(await statusNow(), 'not_reproduced');
    await pg.withTenant(tenant.tenantId, tenant.userId, () => store.recordRetest(tenant.tenantId, report.id, 'job-r', { verdict: 'reproduced', results: [{ ...passed, status: 'failed', detail: 'the answer still has the Server header' }] }));
    assert.equal(await statusNow(), 'located');
  });

  test('find in code: an address this code has no route for belongs to another application', async () => {
    const report = await create({ title: 'CORS', source: 'postman', cwe: 'CWE-942', url: 'https://apiebegin.example.test/api/Ccms/ccms_ops', method: 'POST' });
    const { located } = JSON.parse((await call('POST', `/remediation/reports/${report.id}/locate`)).body);
    assert.equal(located.status, 'not_in_code');
    assert.match(located.reason, /No route in this code answers \/api\/Ccms\/ccms_ops on apiebegin\.example\.test/);
    assert.equal(located.route.declared, null);
  });

  test('another tenant cannot see any of it, and a read-only member cannot change it', async () => {
    const report = await create({ title: 'Mine', source: 'burp' });
    assert.equal((await call('GET', `/remediation/reports/${report.id}`, undefined, otherToken)).statusCode, 404);
    assert.equal((await call('GET', `/remediation/sessions/${sessionId}/reports`, undefined, otherToken)).statusCode, 404);
    assert.equal((await call('GET', `/remediation/reports/${report.id}`, undefined, viewerToken)).statusCode, 200);
    assert.equal((await call('PATCH', `/remediation/reports/${report.id}`, { title: 'Changed' }, viewerToken)).statusCode, 403);
    assert.equal((await attach(report.id, 'x.png', tinyPng(), viewerToken)).statusCode, 403);
    assert.equal((await call('GET', `/remediation/reports/no-such-report-id`)).statusCode, 404);
  });

  test('an issue is removed only when confirmed, with its files', async () => {
    const report = await create({ title: 'Remove me', source: 'other' });
    await attach(report.id, 'x.png', tinyPng());
    const dir = path.join(m.client.getArtifactsDir(), tenant.tenantId, projectId, 'evidence', report.id);
    assert.equal((await call('DELETE', `/remediation/reports/${report.id}`, {})).statusCode, 400);
    assert.equal((await call('DELETE', `/remediation/reports/${report.id}`, { confirm: true })).statusCode, 200);
    assert.equal((await call('GET', `/remediation/reports/${report.id}`)).statusCode, 404);
    assert.equal(fs.existsSync(dir), false);
  });

  test('freeing the project space keeps the evidence; the summary counts it', async () => {
    const report = await create({ title: 'Kept on free', source: 'burp' });
    await attach(report.id, 'x.png', tinyPng());
    const summary = JSON.parse((await call('GET', `/projects/${projectId}/removal`)).body).removal;
    assert.ok(summary.records.evidence >= 1, JSON.stringify(summary.records));
    const res = await call('POST', `/projects/${projectId}/free-space`, { confirm: 'Audited Web API' });
    assert.equal(res.statusCode, 200, res.body);
    assert.ok(fs.existsSync(path.join(m.client.getArtifactsDir(), tenant.tenantId, projectId, 'evidence', report.id)), 'the evidence is still there');
    const a = JSON.parse((await call('GET', `/remediation/reports/${report.id}`)).body).attachments[0];
    assert.equal((await call('GET', `/remediation/reports/${report.id}/attachments/${a.id}`)).statusCode, 200);
  });
});

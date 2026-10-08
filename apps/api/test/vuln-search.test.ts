/**
 * Searching an analysed project for a vulnerability (Remediate search, 4 Oct 2026).
 *
 * What a query means, how results are ranked and why, whether each result is still where the scanner
 * recorded it, and the search over a real analysis of samples/vulnerable-mern through the API.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { parseQuery } from '../src/services/remediation/search/query';
import { rankCandidates, type QueryMeaning, type SearchCandidate } from '../src/services/remediation/search/rank';
import { locateFixable, locateScanFinding } from '../src/services/remediation/search/locate';
import { maskSecret } from '../src/services/scan/secrets';

const repo = path.resolve(__dirname, '../../..');
const FIXTURE_CATALOGUE = path.join(__dirname, 'fixtures', 'catalogue', 'cwe-sample.xml');
const sha = (text: string) => crypto.createHash('sha256').update(text).digest('hex');

describe('what a query means', () => {
  test('CWE ids in any spelling', () => {
    assert.deepEqual(parseQuery('CWE-89 cwe 79 CWE943').cweIds, [89, 79, 943]);
  });

  test('a file and line, a line range, and a path', () => {
    const q = parseQuery('xss in src/components/Comment.jsx:5 and server.js:16-18 under routes/');
    assert.deepEqual(q.fileLines, [
      { path: 'src/components/comment.jsx', line: 5, endLine: 5 },
      { path: 'server.js', line: 16, endLine: 18 },
    ]);
    assert.deepEqual(q.paths, ['routes/']);
    assert.ok(q.terms.includes('xss'));
  });

  test('advisory ids and a package name', () => {
    const q = parseQuery('CVE-2021-23337 in lodash, also GHSA-35jh-r3h4-6jhm');
    assert.deepEqual(q.advisoryIds, ['CVE-2021-23337', 'GHSA-35JH-R3H4-6JHM']);
    assert.ok(q.terms.includes('lodash'));
  });

  test('severities filter, and words people use for a technology are not files', () => {
    const q = parseQuery('high critical web.config debug in asp.net');
    assert.deepEqual(q.severities, ['high', 'critical']);
    assert.deepEqual(q.paths, []);
    assert.equal(q.words, 'web.config debug asp.net');
  });

  test('rule ids: SPECTRA ids always, detector ids only when typed exactly', () => {
    const q = parseQuery('aise.js.sqli.concat and sql-concat but not well-known', new Set(['sql-concat']));
    assert.deepEqual(q.ruleIds, ['aise.js.sqli.concat', 'sql-concat']);
    assert.ok(q.terms.includes('well-known'));
  });

  test('the CWE lists audit trackers write', () => {
    assert.deepEqual(parseQuery('CWE: 16, 200').cweIds, [16, 200]);
    assert.deepEqual(parseQuery('CWE-16/200 and CWE-79, CWE-89').cweIds, [16, 200, 79, 89]);
    assert.equal(parseQuery('CWE: 16, 200').words, '');
  });

  test('an OWASP testing checklist name is read as the weakness it tests for', () => {
    const q = parseQuery('OWASP Error Handling Testing');
    assert.equal(q.words, 'error handling');
    assert.equal(q.checklist, true);
    const conf = parseQuery('OWASP Configuration and Deploy Management Testing');
    assert.equal(conf.phrase, 'configuration and deploy management', 'the phrase keeps "and" so it can match exactly');
    assert.equal(conf.words, 'configuration deploy management');
    assert.equal(parseQuery('Server Banner Grabbing').checklist, false);
  });

  test('words that only say what the person wants are not search terms', () => {
    assert.deepEqual(parseQuery('please find and fix the sql injection vulnerability').terms, ['sql', 'injection']);
  });

  test('a very long query is cut to the limit, never refused half-read', () => {
    assert.equal(parseQuery('x'.repeat(500)).text.length, 200);
  });
});

describe('ranking', () => {
  const candidate = (over: Partial<SearchCandidate> & { id: string }): SearchCandidate => ({
    ref: { kind: 'scan', id: over.id },
    source: 'code',
    title: 'A finding',
    text: 'a finding',
    cwe: [],
    severity: 'medium',
    ruleIds: ['aise.js.x'],
    file: 'src/app.js',
    line: 10,
    endLine: 10,
    ...over,
  });
  const meaning = (text: string, extra: Partial<QueryMeaning> = {}): QueryMeaning => ({
    parsed: parseQuery(text),
    asked: new Set(parseQuery(text).cweIds),
    askedTree: new Set(parseQuery(text).cweIds),
    named: new Map(),
    namedTree: new Map(),
    ...extra,
  });

  test('a finding of the named kind outranks one whose title merely contains the words', () => {
    const results = rankCandidates(
      [
        candidate({ id: 'word', title: 'SQL injection mentioned in a comment', text: 'sql injection mentioned in a comment', cwe: [20] }),
        candidate({ id: 'kind', title: 'Query built from input', text: 'query built from input', cwe: [89] }),
      ],
      meaning('sql injection', { named: new Map([[89, 'SQL Injection']]), namedTree: new Map([[89, 'SQL Injection']]) })
    );
    assert.deepEqual(results.map((r) => r.ref.id), ['kind', 'word']);
    assert.match(results[0].reasons.join(' '), /CWE-89: SQL Injection/);
  });

  test('the exact file and line is the strongest match, and says so', () => {
    const results = rankCandidates(
      [candidate({ id: 'other-line', line: 40, endLine: 40 }), candidate({ id: 'this-line', line: 9, endLine: 11 })],
      meaning('app.js:10')
    );
    assert.equal(results[0].ref.id, 'this-line');
    assert.deepEqual(results[0].reasons, ['at src/app.js:9-11']);
    assert.deepEqual(results[1].reasons, ['in src/app.js']);
  });

  test('a child of the CWE asked for counts, less than the CWE itself', () => {
    const results = rankCandidates(
      [candidate({ id: 'child', cwe: [89] }), candidate({ id: 'asked', cwe: [74] })],
      meaning('CWE-74', { askedTree: new Set([74, 89, 943]) })
    );
    assert.deepEqual(results.map((r) => [r.ref.id, r.score]), [['asked', 60], ['child', 45]]);
  });

  test('nothing that matched means no result: findings are never guessed into the list', () => {
    assert.deepEqual(rankCandidates([candidate({ id: 'a' })], meaning('ldap injection')), []);
  });

  test('sharing one word is not a match: "ldap injection" does not return a NoSQL injection', () => {
    const nosql = candidate({ id: 'nosql', title: 'NoSQL operator injection', text: 'nosql operator injection', cwe: [943] });
    assert.deepEqual(rankCandidates([nosql], meaning('ldap injection')), []);
    assert.equal(rankCandidates([nosql], meaning('operator injection'))[0]?.ref.id, 'nosql', 'every word present is a match');
  });

  test('a severity filter is a filter, not a preference', () => {
    const results = rankCandidates(
      [candidate({ id: 'high', severity: 'high', cwe: [79] }), candidate({ id: 'low', severity: 'low', cwe: [79] })],
      meaning('high CWE-79')
    );
    assert.deepEqual(results.map((r) => r.ref.id), ['high']);
  });

  test('a package and its advisory are found by name or id', () => {
    const lib = candidate({
      id: 'lodash',
      source: 'library',
      file: 'package-lock.json',
      line: null,
      endLine: null,
      cwe: [1395],
      package: { name: 'lodash', version: '4.17.20', fixedVersion: '4.17.21', advisoryId: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337'] },
    });
    assert.equal(rankCandidates([lib], meaning('lodash'))[0]?.reasons[0], 'package lodash');
    assert.equal(rankCandidates([lib], meaning('CVE-2021-23337'))[0]?.reasons[0], 'advisory CVE-2021-23337');
  });

  test('equal scores come out in a fixed order: severity, then file, then line', () => {
    const results = rankCandidates(
      [
        candidate({ id: 'b-low', severity: 'low', file: 'b.js', cwe: [79] }),
        candidate({ id: 'a-high', severity: 'high', file: 'z.js', cwe: [79] }),
        candidate({ id: 'a-low', severity: 'low', file: 'a.js', cwe: [79] }),
      ],
      meaning('CWE-79')
    );
    assert.deepEqual(results.map((r) => r.ref.id), ['a-high', 'a-low', 'b-low']);
  });
});

describe('is it still where the scan said?', () => {
  const reader = (files: Record<string, string>) => ({ readSource: (rel: string) => files[rel] ?? null });
  const code = ['const a = 1;', 'const b = 2;', 'app.get("/u", (req) => {', '  db.query("SELECT " + req.query.id);', '});', 'module.exports = app;', ''].join('\n');
  // What sast.ts snippetOf keeps for line 4: lines 2 to 6.
  const window = code.split('\n').slice(1, 6).join('\n');

  test('the five-line window at the recorded line is verified', () => {
    const at = locateScanFinding(reader({ 'app.js': code }), { kind: 'sast', ruleId: 'aise.js.sqli', file: 'app.js', line: 4, snippet: window });
    assert.deepEqual([at.status, at.line], ['verified', 4]);
  });

  test('code that moved down is found at its new line', () => {
    const moved = `// header\n// more\n${code}`;
    const at = locateScanFinding(reader({ 'app.js': moved }), { kind: 'sast', ruleId: 'aise.js.sqli', file: 'app.js', line: 4, snippet: window });
    assert.deepEqual([at.status, at.line], ['moved', 6]);
  });

  test('code that changed is reported as changed, never as the old line', () => {
    const changed = code.replace('"SELECT " + req.query.id', '"SELECT $1", [req.query.id]');
    const at = locateScanFinding(reader({ 'app.js': changed }), { kind: 'sast', ruleId: 'aise.js.sqli', file: 'app.js', line: 4, snippet: window });
    assert.deepEqual([at.status, at.line], ['changed', null]);
  });

  test('CRLF line endings do not count as a change', () => {
    const at = locateScanFinding(reader({ 'app.js': code.replace(/\n/g, '\r\n') }), { kind: 'sast', ruleId: 'aise.js.sqli', file: 'app.js', line: 4, snippet: window });
    assert.equal(at.status, 'verified');
  });

  test('a secret is recognised by its hash, long or short, and never by a look-alike', () => {
    for (const secret of ['AKIAIOSFODNN7EXAMPLE', 'hunter2!']) {
      const line = `const key = "${secret}";`;
      const evidence = line.split(secret).join(maskSecret(secret));
      const files = { 'cfg.js': `// config\n${line}\n` };
      assert.equal(locateScanFinding(reader(files), { kind: 'secret', ruleId: 'aise.secret.x', file: 'cfg.js', line: 2, snippet: evidence, secretSha256: sha(secret) }).status, 'verified', secret);
      const other = { 'cfg.js': `// config\n${line.replace(secret, secret.slice(0, -1) + 'X')}\n` };
      assert.equal(locateScanFinding(reader(other), { kind: 'secret', ruleId: 'aise.secret.x', file: 'cfg.js', line: 2, snippet: evidence, secretSha256: sha(secret) }).status, 'changed', `${secret} look-alike`);
    }
  });

  test('a configuration setting is found by its element', () => {
    const xml = '<configuration>\n  <system.web>\n    <compilation debug="true" />\n  </system.web>\n</configuration>\n';
    const files = { 'web.config': xml };
    assert.deepEqual(
      Object.values(locateScanFinding(reader(files), { kind: 'sast', ruleId: 'aise.dotnet.config.compilation.debug', file: 'web.config', line: 3, snippet: 'web.config compilation debug is true', configKey: 'compilation.debug' })).slice(0, 2),
      ['verified', 3]
    );
    assert.equal(
      locateScanFinding(reader(files), { kind: 'sast', ruleId: 'aise.dotnet.config.trace.enabled', file: 'web.config', line: 3, snippet: 'x', configKey: 'trace.enabled' }).status,
      'changed'
    );
  });

  test('a library is checked in its lockfile by name and version', () => {
    const lock = '{\n  "node_modules/lodash": {\n    "version": "4.17.20"\n  }\n}\n';
    const e = { kind: 'dependency', ruleId: 'aise.dep.x', file: 'package-lock.json', line: null, snippet: 'lodash@4.17.20', package: { name: 'lodash', version: '4.17.20' } };
    assert.equal(locateScanFinding(reader({ 'package-lock.json': lock }), e).status, 'verified');
    assert.equal(locateScanFinding(reader({ 'package-lock.json': lock.replace('4.17.20', '4.17.21') }), e).status, 'changed');
  });

  test('a fixable finding is verified by the bytes analysed, and a missing file is said plainly', () => {
    const files = { 'server.js': code };
    assert.equal(locateFixable(reader(files), { file: 'server.js', lineStart: 4, sourceSha256: sha(code) }).status, 'verified');
    assert.equal(locateFixable(reader(files), { file: 'server.js', lineStart: 4, sourceSha256: sha('other') }).status, 'changed');
    assert.equal(locateFixable(reader({}), { file: 'server.js', lineStart: 4, sourceSha256: sha(code) }).status, 'file_missing');
  });
});

describe('searching an analysed project through the API', () => {
  let app: FastifyInstance;
  let tenant: TestTenant;
  let other: TestTenant;
  let token = '';
  let otherToken = '';
  let sessionId = '';
  let projectId = '';

  const login = async (t: TestTenant) => {
    const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
    assert.equal(res.statusCode, 200, res.body);
    return JSON.parse(res.body).token as string;
  };
  const search = async (q: string, bearer = token) => {
    const res = await app.inject({ method: 'GET', url: `/remediation/sessions/${sessionId}/search?q=${encodeURIComponent(q)}`, headers: { authorization: `Bearer ${bearer}` } });
    return { status: res.statusCode, body: JSON.parse(res.body) };
  };

  before(async () => {
    await prepareDatabase();
    const { runCatalogueImport } = await import('../src/services/catalogue/cli');
    await runCatalogueImport({ file: FIXTURE_CATALOGUE, dryRun: false });
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('search');
    other = await createTenant('search-other');
    token = await login(tenant);
    otherToken = await login(other);

    const { multipart } = await import('./fixtures/makeZip');
    const { payload, headers } = multipart([{ name: 'archive', filename: 'vulnerable-mern.zip', data: fs.readFileSync(path.join(repo, 'samples/zips/vulnerable-mern.zip')) }]);
    const res = await app.inject({ method: 'POST', url: '/remediation/sessions', payload, headers: { ...headers, authorization: `Bearer ${token}` } });
    assert.equal(res.statusCode, 201, res.body.slice(0, 300));
    ({ id: sessionId, projectId } = JSON.parse(res.body).session);
  });

  after(async () => {
    await app?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (other) await dropTenant(other.tenantId);
    await closeDatabase();
  });

  const spots = (results: Array<{ file: string; line: number; endLine: number }>) =>
    results.map((r) => `${path.posix.basename(r.file)}:${r.line}${r.endLine !== r.line ? `-${r.endLine}` : ''}`);

  test('"nosql injection" finds both NoSQL injections, at their exact lines, checked against the files', async () => {
    const { status, body } = await search('nosql injection');
    assert.equal(status, 200);
    const top = body.search.project.results.filter((r: any) => r.source === 'fixable');
    assert.deepEqual(spots(top).slice(0, 2).sort(), ['server.js:16-18', 'server.js:9']);
    for (const r of top.slice(0, 2)) {
      assert.deepEqual(r.cwe, [943]);
      assert.equal(r.location.status, 'verified');
      assert.equal(r.fix.automatic, true);
      assert.equal(r.fix.method, 'code-pattern');
    }
    assert.match(body.search.query.understood.join(' | '), /CWE-943/);
  });

  test('"xss" finds the two XSS findings first', async () => {
    const { body } = await search('xss');
    assert.deepEqual(spots(body.search.project.results.slice(0, 2)).sort(), ['Comment.jsx:5', 'Comment.jsx:9']);
  });

  test('by CWE id and by file:line', async () => {
    const byCwe = await search('CWE-79');
    assert.deepEqual(spots(byCwe.body.search.project.results.filter((r: any) => r.source === 'fixable')).sort(), ['Comment.jsx:5', 'Comment.jsx:9']);
    const byLine = await search('server.js:17');
    assert.equal(spots(byLine.body.search.project.results)[0], 'server.js:16-18');
    assert.match(byLine.body.search.project.results[0].reasons.join(' '), /at .*server\.js:16-18/);
  });

  test('the catalogue part says what it is, how many this project has, and whether SPECTRA checks it', async () => {
    const { body } = await search('xss');
    const entry = body.search.catalogue.find((c: any) => c.id === 'CWE-79');
    assert.ok(entry, JSON.stringify(body.search.catalogue.map((c: any) => c.id)));
    assert.ok(entry.inProject >= 2);
    assert.equal(entry.checkedBy.checked, true);
    assert.ok(entry.checkedBy.technologies.length > 0);
    assert.equal(body.search.catalogueVersion, '4.20-test');
  });

  test('something this project does not have returns no project results, and never a stand-in', async () => {
    const { status, body } = await search('ldap injection');
    assert.equal(status, 200);
    assert.equal(body.search.project.total, 0);
    assert.deepEqual(body.search.project.results, []);
  });

  test('when a file changes after the analysis, the result says so instead of pointing at the old line', async () => {
    const { getArtifactsDir } = await import('../src/db/client');
    const file = path.join(getArtifactsDir(), tenant.tenantId, projectId, 'src');
    const server = fs.readdirSync(file, { recursive: true }).map(String).find((f) => f.replace(/\\/g, '/').endsWith('server.js'))!;
    const full = path.join(file, server);
    const original = fs.readFileSync(full, 'utf8');
    try {
      fs.writeFileSync(full, `// edited after the analysis\n${original}`);
      const { body } = await search('server.js:9');
      const hit = body.search.project.results.find((r: any) => r.source === 'fixable' && r.line === 9);
      assert.equal(hit.location.status, 'changed');
      assert.match(hit.location.detail, /Analyze again/);
    } finally {
      fs.writeFileSync(full, original);
    }
  });

  test('a full catalogue entry is available as the fix guide', async () => {
    const res = await app.inject({ method: 'GET', url: '/remediation/catalogue/CWE-79', headers: { authorization: `Bearer ${token}` } });
    assert.equal(res.statusCode, 200);
    const { entry } = JSON.parse(res.body);
    assert.equal(entry.mitigations.length, 2);
    assert.equal((await app.inject({ method: 'GET', url: '/remediation/catalogue/CWE-99999', headers: { authorization: `Bearer ${token}` } })).statusCode, 404);
    assert.equal((await app.inject({ method: 'GET', url: '/remediation/catalogue/xss', headers: { authorization: `Bearer ${token}` } })).statusCode, 400);
  });

  test('an empty, oversized or badly limited query is refused with the reason', async () => {
    assert.equal((await search('   ')).body.code, 'QUERY_REQUIRED');
    const long = await app.inject({ method: 'GET', url: `/remediation/sessions/${sessionId}/search?q=${'a'.repeat(201)}`, headers: { authorization: `Bearer ${token}` } });
    assert.equal(JSON.parse(long.body).code, 'QUERY_TOO_LONG');
    const limit = await app.inject({ method: 'GET', url: `/remediation/sessions/${sessionId}/search?q=xss&limit=500`, headers: { authorization: `Bearer ${token}` } });
    assert.equal(JSON.parse(limit.body).code, 'INVALID_LIMIT');
  });

  test("another tenant cannot search this session, and nobody can without signing in", async () => {
    assert.equal((await search('xss', otherToken)).status, 404);
    const anonymous = await app.inject({ method: 'GET', url: `/remediation/sessions/${sessionId}/search?q=xss` });
    assert.equal(anonymous.statusCode, 401);
  });
});

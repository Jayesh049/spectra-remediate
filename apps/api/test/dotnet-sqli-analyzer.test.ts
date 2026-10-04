/**
 * Phase 4: the SQL injection analyzer.
 *
 * The static half (candidates, evidence, root cause, impact) runs over the lab's Vulnerable and
 * Secure trees. The confirmation half runs against two tiny local HTTP servers on 127.0.0.1 that
 * mimic a concatenated query and a parameterised one, so the benign boolean/error differential can
 * be exercised end to end without a database and without leaving the loopback scope.
 */
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { buildDefaultRegistry, SqlInjectionAnalyzer, type FetchLike } from '../src/analyzers';
import { scanFiles, type RawFinding } from '../src/services/scan/sast';
import type { AnalysisTarget, Candidate } from '../src/analyzers/types';
import type { SecurityFinding, VerificationScope } from '../src/security-core';

const LAB = path.join(__dirname, '../../../labs/DotNetSecurityLab');

function tree(dir: string, base = dir): Record<string, string> {
  const out: Record<string, string> = {};
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) {
      if (name === 'bin' || name === 'obj') continue;
      Object.assign(out, tree(full, base));
    } else out[path.relative(base, full).replace(/\\/g, '/')] = readFileSync(full, 'utf8');
  }
  return out;
}

function fingerprinted(findings: RawFinding[]) {
  return findings.map((f, i) => ({ ...f, fingerprint: `fp-${i}-${f.location.startLine}` }));
}

function labTarget(twin: 'Vulnerable' | 'Secure'): AnalysisTarget {
  const files = tree(path.join(LAB, twin));
  const raw = fingerprinted(scanFiles(files).findings.filter((f) => f.ruleId.includes('sqli')));
  return { tenantId: 't', projectId: 'p', files, rawFindings: raw };
}

describe('SqlInjectionAnalyzer static analysis over the lab', () => {
  const analyzer = new SqlInjectionAnalyzer();

  it('is in the default registry at priority 10', () => {
    const registry = buildDefaultRegistry();
    const found = registry.get('sql-injection');
    assert.ok(found);
    assert.equal(found.priority, 10);
    assert.deepEqual([...found.cwe], [89]);
  });

  it('claims every SQLi hit in the Vulnerable tree and none in the Secure tree', async () => {
    const vulnerable = labTarget('Vulnerable');
    assert.ok(analyzer.canAnalyze(vulnerable));
    const candidates = await analyzer.analyze(vulnerable);
    assert.equal(candidates.length, 5, 'FromSqlRaw x2, SqliteCommand, Dapper, SqlCommand EXEC');

    const secure = labTarget('Secure');
    assert.equal(analyzer.canAnalyze(secure), false);
    assert.equal((await analyzer.analyze(secure)).length, 0);
  });

  it('adds a construction proof, a five-step root cause with an after-fix chain, and a possible-only impact', async () => {
    const target = labTarget('Vulnerable');
    const search = (await analyzer.analyze(target)).find((c) => c.where.file?.endsWith('ProductsController.cs') && c.where.startLine < 30)!;
    assert.ok(search, 'the FromSqlRaw search hit');

    const evidence = await analyzer.collectEvidence(search, target);
    assert.ok(evidence.some((e) => /built by string concatenation/.test(e.summary)), evidence.map((e) => e.summary).join(' | '));

    const confidence = analyzer.calculateConfidence(search, evidence);
    const finding = analyzer.generateFinding(search, evidence, confidence, target);
    const chain = finding.rootCause!.chain;
    assert.deepEqual(chain.map((s) => s.stage), ['input', 'missing_control', 'unsafe_processing', 'sensitive_sink', 'weakness']);
    assert.equal(finding.rootCause!.afterFix!.length, 5);
    assert.match(chain[3].text, /Entity Framework raw SQL|FromSqlRaw|database/);

    for (const list of [finding.impact!.technical, finding.impact!.application, finding.impact!.data, finding.impact!.business]) {
      assert.ok(list.length >= 1);
      assert.ok(list.every((s) => s.certainty === 'possible'), 'nothing is confirmed before a probe runs');
    }
  });
});

describe('SqlInjectionAnalyzer.generateRemediation over the lab (Phase 11)', () => {
  const analyzer = new SqlInjectionAnalyzer();
  const target = labTarget('Vulnerable');

  async function remediationAt(file: string, line: number) {
    const candidates = await analyzer.analyze(target);
    const candidate = candidates.find((c) => c.where.file === file && c.where.startLine === line);
    assert.ok(candidate, `candidate at ${file}:${line}`);
    const finding: SecurityFinding = { ...findingFor(), id: `finding-${line}`, ruleId: candidate.ruleId, fingerprint: candidate.fingerprint, where: candidate.where };
    const remediation = await analyzer.generateRemediation(finding, target);
    assert.ok(remediation, 'a remediation is always produced for a SQLi finding with source');
    return remediation;
  }

  it('EF FromSqlRaw: SAFE_TO_AUTOFIX / LOW with diff, rollback and validation', async () => {
    const r = await remediationAt('Controllers/ProductsController.cs', 27);
    assert.equal(r.classification, 'SAFE_TO_AUTOFIX');
    assert.equal(r.compatibilityRisk, 'LOW');
    assert.equal(r.strategyId, 'ef-interpolated');
    assert.equal(r.autoApplicable, true);
    assert.match(r.proposedChange.unifiedDiff, /^\+.*FromSqlInterpolated\(\$"SELECT \* FROM Products WHERE Name = \{name\}"\)/m);
    assert.match(r.proposedChange.unifiedDiff, /^-.*FromSqlRaw\("SELECT \* FROM Products WHERE Name = '" \+ name \+ "'"\)/m);
    assert.equal(r.proposedChange.before, target.files!['Controllers/ProductsController.cs']);
    assert.notEqual(r.proposedChange.after, r.proposedChange.before);
    assert.equal(r.rollback.originalSha256.length, 64);
    assert.match(r.rollback.reversePatch, /^\+.*FromSqlRaw\(/m);
    assert.ok(r.validationProcedure.length >= 3);
    assert.match(r.securityControlIntroduced, /bound SQL parameters/);
    assert.match(r.explanation.before, /EF Core FromSqlRaw ran SQL text assembled from name/);
    assert.ok(r.explanation.compatibility.every((c) => c.risk === 'LOW'));
    assert.deepEqual(r.originalFinding, { ruleId: 'aise.csharp.sqli.tainted-sql-string', file: 'Controllers/ProductsController.cs', startLine: 27, endLine: 27 });
  });

  it('ADO.NET SqliteCommand: SAFE_TO_AUTOFIX / LOW, parameters added after the statement', async () => {
    const r = await remediationAt('Controllers/ProductsController.cs', 36);
    assert.equal(r.strategyId, 'ado-net-parameters');
    assert.equal(r.classification, 'SAFE_TO_AUTOFIX');
    assert.match(r.proposedChange.unifiedDiff, /^\+.*WHERE Sku = @sku", connection\);/m);
    assert.match(r.proposedChange.unifiedDiff, /^\+\s+command\.Parameters\.AddWithValue\("@sku", sku\);/m);
  });

  it('Dapper via a local: the trace widens the scope so the string is fixed where it is built', async () => {
    const r = await remediationAt('Controllers/ProductsController.cs', 52);
    assert.equal(r.strategyId, 'dapper-parameters');
    assert.match(r.proposedChange.unifiedDiff, /^\+.*var sql = ".*WHERE Category = @category";/m);
    assert.match(r.proposedChange.unifiedDiff, /^\+.*connection\.Query<ProductRow>\(sql, new \{ category \}\)/m);
    assert.match(r.explanation.before, /Dapper Query/);
  });

  it('dynamic ORDER BY: MANUAL_REMEDIATION with allow-list guidance, never auto-applied', async () => {
    const r = await remediationAt('Controllers/ProductsController.cs', 60);
    assert.equal(r.classification, 'MANUAL_REMEDIATION');
    assert.equal(r.autoApplicable, false);
    assert.equal(r.proposedChange.unifiedDiff, '');
    assert.equal(r.proposedChange.after, r.proposedChange.before);
    assert.match(r.reason, /column identifier in an ORDER BY/);
    assert.match(r.securityControlIntroduced, /allow-list/);
    assert.ok(r.explanation.compatibility.some((c) => c.area === 'api-consumers' && c.risk === 'MEDIUM'));
  });

  it('SqlCommand EXEC: REVIEW_BEFORE_FIX / MEDIUM, not auto-applicable, database risk called out', async () => {
    const r = await remediationAt('Controllers/ReportsController.cs', 29);
    assert.equal(r.strategyId, 'ado-net-parameters');
    assert.equal(r.classification, 'REVIEW_BEFORE_FIX');
    assert.equal(r.compatibilityRisk, 'MEDIUM');
    assert.equal(r.autoApplicable, false);
    assert.match(r.proposedChange.unifiedDiff, /^\+.*"EXEC dbo\.GetSalesReport @year", connection\);/m);
    assert.ok(r.explanation.compatibility.some((c) => c.area === 'database' && c.risk === 'MEDIUM'));
    assert.equal(r.explanation.compatibility[0].risk, 'MEDIUM', 'worst risk first');
  });

  it('produces nothing for the Secure twin because there is no candidate to remediate', async () => {
    const secure = labTarget('Secure');
    assert.equal((await analyzer.analyze(secure)).length, 0);
  });
});

// ------------------------------------------------------------------------------------------------
// Confirmation against local servers that stand in for the two twins.
// ------------------------------------------------------------------------------------------------

/** A concatenated query: our payloads change the result, and an odd number of quotes breaks it. */
function vulnerableHandler(name: string): { status: number; rows: number } {
  const sql = `SELECT * FROM Products WHERE Name = '${name}'`;
  const quotes = (sql.match(/'/g) ?? []).length;
  if (quotes % 2 !== 0) return { status: 500, rows: 0 }; // unterminated string: a syntax error
  if (/OR\s+'1'\s*=\s*'1'/.test(sql)) return { status: 200, rows: 5 }; // tautology widened the query
  return { status: 200, rows: name === 'spectra' ? 0 : 0 };
}

/** A parameterised query: the whole value is compared literally, so nothing an attacker sends changes the shape. */
function secureHandler(name: string): { status: number; rows: number } {
  return { status: 200, rows: name === 'Mouse' ? 1 : 0 };
}

function labServer(kind: 'vulnerable' | 'secure'): Server {
  return createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (!url.pathname.startsWith('/api/products/search')) {
      res.writeHead(404).end('{}');
      return;
    }
    const name = url.searchParams.get('name') ?? '';
    const { status, rows } = kind === 'vulnerable' ? vulnerableHandler(name) : secureHandler(name);
    const body = JSON.stringify(Array.from({ length: rows }, (_, i) => ({ id: i + 1, name: 'row' })));
    res.writeHead(status, { 'content-type': 'application/json' }).end(status >= 500 ? '{"error":"SQLite Error: unrecognized token"}' : body);
  });
}

function listen(server: Server): Promise<number> {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve((server.address() as { port: number }).port)));
}

function findingFor(): SecurityFinding {
  const now = new Date().toISOString();
  return {
    id: 'finding-1',
    tenantId: 't',
    projectId: 'p',
    fingerprint: 'fp',
    weakness: 'sql-injection',
    ruleId: 'aise.csharp.sqli.tainted-sql-string',
    title: 'SQL query built from untrusted input',
    cwe: [89],
    severity: 'critical',
    confidence: { score: 0.6, band: 'medium', factors: [] },
    state: 'evidence_collected',
    origin: 'CODE',
    where: { file: 'Controllers/ProductsController.cs', startLine: 27, endLine: 27, endpoint: { method: 'GET', routeTemplate: '/api/products/search' }, parameter: { name: 'name', location: 'query' } },
    detectionSources: ['static-analysis'],
    evidence: [],
    verification: [],
    createdAt: now,
    updatedAt: now,
  };
}

const nativeFetch: FetchLike = async (url, init) => {
  const response = await fetch(url, init as RequestInit);
  return { status: response.status, text: () => response.text() };
};

describe('SqlInjectionAnalyzer.confirmSafely', () => {
  const analyzer = new SqlInjectionAnalyzer();
  let vulnerable: Server;
  let secure: Server;
  let vulnerableUrl: string;
  let secureUrl: string;

  before(async () => {
    vulnerable = labServer('vulnerable');
    secure = labServer('secure');
    vulnerableUrl = `http://127.0.0.1:${await listen(vulnerable)}`;
    secureUrl = `http://127.0.0.1:${await listen(secure)}`;
  });

  after(() => {
    vulnerable.close();
    secure.close();
  });

  const scope = (baseUrl: string): VerificationScope => ({ baseUrl, authorizedBy: 'lab', maxRequests: 8, timeoutMs: 5000 });

  it('confirms the vulnerable endpoint with a boolean and an error differential, recording every probe', async () => {
    const [result] = await analyzer.confirmSafely(findingFor(), scope(vulnerableUrl), { tenantId: 't', projectId: 'p', facts: { fetch: nativeFetch } });
    assert.equal(result.outcome, 'confirmed');
    assert.equal(result.nonDestructive, true);
    assert.equal(result.reproducible, true);
    assert.equal(result.scope.host, '127.0.0.1');
    const probes = result.detail.probes as Array<{ label: string; status: number | null; bytes: number }>;
    assert.deepEqual(probes.map((p) => p.label), ['baseline', 'tautology', 'contradiction', 'quote']);
    assert.equal(probes.find((p) => p.label === 'quote')!.status, 500);
    assert.ok(probes.find((p) => p.label === 'tautology')!.bytes > probes.find((p) => p.label === 'contradiction')!.bytes);
    const differentials = result.detail.differentials as { boolean: boolean; error: boolean };
    assert.ok(differentials.boolean && differentials.error);
    // No probe records a response body, only its size and a hash.
    assert.ok(!JSON.stringify(result).includes('"row"'));

    const evidence = SqlInjectionAnalyzer.confirmationEvidence(result);
    assert.ok(evidence);
    assert.equal(evidence.kind, 'security-verification');
    assert.equal(evidence.direction, 'supports');
  });

  it('does not confirm the parameterised endpoint', async () => {
    const [result] = await analyzer.confirmSafely(findingFor(), scope(secureUrl), { tenantId: 't', projectId: 'p', facts: { fetch: nativeFetch } });
    assert.equal(result.outcome, 'not_confirmed');
    assert.match(result.summary, /No differential/);
    assert.equal(SqlInjectionAnalyzer.confirmationEvidence(result), null);
  });

  it('refuses a target outside the authorised scope without sending anything', async () => {
    let sent = false;
    const spyFetch: FetchLike = async (u, i) => {
      sent = true;
      return nativeFetch(u, i);
    };
    const [result] = await analyzer.confirmSafely(findingFor(), scope('http://sqli.example.com'), { tenantId: 't', projectId: 'p', facts: { fetch: spyFetch } });
    assert.equal(result.outcome, 'skipped');
    assert.match(result.summary, /not in the authorised scope/);
    assert.equal(sent, false);
  });

  it('skips a non-GET endpoint and a finding with no endpoint', async () => {
    const post = findingFor();
    post.where.endpoint = { method: 'POST', routeTemplate: '/api/products' };
    const [postResult] = await analyzer.confirmSafely(post, scope(vulnerableUrl), { tenantId: 't', projectId: 'p', facts: { fetch: nativeFetch } });
    assert.equal(postResult.outcome, 'skipped');
    assert.match(postResult.summary, /only GET endpoints/);

    const noEndpoint = findingFor();
    delete noEndpoint.where.endpoint;
    const [noEndpointResult] = await analyzer.confirmSafely(noEndpoint, scope(vulnerableUrl), { tenantId: 't', projectId: 'p', facts: { fetch: nativeFetch } });
    assert.equal(noEndpointResult.outcome, 'skipped');
    assert.match(noEndpointResult.summary, /not tied to an endpoint/);
  });

  it('reports inconclusive when the target cannot be reached', async () => {
    const dead = `http://127.0.0.1:${await deadPort()}`;
    const [result] = await analyzer.confirmSafely(findingFor(), { ...scope(dead), timeoutMs: 1000 }, { tenantId: 't', projectId: 'p', facts: { fetch: nativeFetch } });
    assert.equal(result.outcome, 'inconclusive');
  });
});

/** A port with nothing listening: open then immediately close a server to learn a free number. */
function deadPort(): Promise<number> {
  return new Promise((resolve) => {
    const s = createServer();
    s.listen(0, '127.0.0.1', () => {
      const port = (s.address() as { port: number }).port;
      s.close(() => resolve(port));
    });
  });
}

/**
 * Checkpoint 5: the .NET SQL injection vertical slice, end to end, against the real lab with the
 * real .NET SDK. The eleven acceptance criteria of the mandate are asserted in order:
 *
 *   1 vulnerable detected        2 secure implementation not reported   3 evidence
 *   4 root cause                 5 impact                               6 remediation
 *   7 fix applied / proposed     8 application still functions          9 security re-check executed
 *  10 regression executed       11 final status accurate
 *
 * Runtime confirmation talks only to the two twins this test starts on 127.0.0.1. The fix is applied
 * only inside the verification harness's temporary copy; the lab sources are hashed before and after
 * to prove they were not written. Without a .NET SDK every check that needs one is reported as
 * skipped (MANUAL VERIFICATION REQUIRED), never as passed.
 */
import assert from 'node:assert/strict';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { createServer } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { SqlInjectionAnalyzer } from '../src/analyzers';
import { buildSourceGraph } from '../src/analyzers/dotnet/correlation';
import { extractSemantics } from '../src/analyzers/dotnet/semantics';
import { correlateDetection } from '../src/analyzers/enrich';
import type { AnalysisTarget } from '../src/analyzers/types';
import { calculateConfidence } from '../src/security-core';
import type { Detection, Remediation, SecurityFinding } from '../src/security-core';
import { scanFiles } from '../src/services/scan/sast';
import { assignFingerprints } from '../src/services/scan/fingerprint';
import { languageOfPath } from '../src/services/scan/tokenize';
import { verifyDotnetFix, type DotnetVerifyReport } from '../src/verification/dotnetBuildVerify';

const REPO = path.resolve(__dirname, '../../..');
const LAB = path.join(REPO, 'labs/DotNetSecurityLab');
const DOTNET = spawnSync('dotnet', ['--version'], { encoding: 'utf8', shell: false, windowsHide: true });
const HAS_DOTNET = DOTNET.status === 0;
const SKIP = HAS_DOTNET ? false : 'dotnet SDK not available on this machine: MANUAL VERIFICATION REQUIRED';

function tree(dir: string, base = dir): Record<string, string> {
  const out: Record<string, string> = {};
  for (const name of readdirSync(dir)) {
    if (name === 'bin' || name === 'obj' || name === 'TestResults') continue;
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) Object.assign(out, tree(full, base));
    else out[path.relative(base, full).replace(/\\/g, '/')] = readFileSync(full, 'utf8');
  }
  return out;
}

function targetFor(twin: 'Vulnerable' | 'Secure'): AnalysisTarget {
  const files = tree(path.join(LAB, twin));
  const sast = scanFiles(files);
  const fingerprints = assignFingerprints(
    sast.findings.map((f) => ({ ruleId: f.ruleId, language: f.language ?? languageOfPath(f.location.path) ?? 'js', location: { path: f.location.path, startLine: f.location.startLine, startCol: f.location.startCol } })),
    files,
  );
  const rawFindings = sast.findings.map((f, i) => ({ ...f, fingerprint: fingerprints[i] })).filter((f) => f.ruleId.includes('sqli'));
  return { tenantId: 'lab', projectId: 'dotnet-lab', applicationId: `lab-${twin.toLowerCase()}`, files, rawFindings };
}

function findingOf(detection: Detection, twin: string): SecurityFinding {
  const now = new Date().toISOString();
  return {
    id: `${twin}-${detection.fingerprint.slice(0, 12)}`,
    tenantId: 'lab',
    projectId: 'dotnet-lab',
    fingerprint: detection.fingerprint,
    weakness: detection.weakness,
    ruleId: detection.ruleId,
    title: detection.title,
    cwe: detection.cwe,
    severity: detection.severity,
    confidence: calculateConfidence({ ruleConfidence: detection.ruleConfidence, evidence: detection.evidence }),
    state: 'evidence_collected',
    origin: 'CODE',
    where: detection.where,
    rootCause: detection.rootCause,
    impact: detection.impact,
    detectionSources: [...new Set(detection.evidence.map((e) => e.kind))],
    evidence: detection.evidence,
    verification: [],
    createdAt: now,
    updatedAt: now,
  };
}

function sha256(text: string) {
  return createHash('sha256').update(text).digest('hex');
}

function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = createServer();
    s.listen(0, '127.0.0.1', () => {
      const port = (s.address() as { port: number }).port;
      s.close(() => resolve(port));
    });
  });
}

async function waitForHealth(baseUrl: string, child: ChildProcess, timeoutMs = 90_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`lab process exited with ${child.exitCode}`);
    try {
      const response = await fetch(`${baseUrl}/health`);
      if (response.ok) return;
    } catch {
      /* not listening yet */
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`lab at ${baseUrl} did not answer /health within ${timeoutMs}ms`);
}

const analyzer = new SqlInjectionAnalyzer();
const vulnerable = targetFor('Vulnerable');
const secure = targetFor('Secure');
let detections: Detection[] = [];
let findings: SecurityFinding[] = [];
let remediations = new Map<string, Remediation>();
const processes: ChildProcess[] = [];
const scratch: string[] = [];
const sourceHashesBefore = new Map<string, string>();

before(async () => {
  for (const [file, content] of Object.entries(vulnerable.files!)) sourceHashesBefore.set(file, sha256(content));

  // Detection with source correlation, the way the scan pipeline enriches findings.
  const candidates = await analyzer.analyze(vulnerable);
  const semantics = await extractSemantics({ files: vulnerable.files as Record<string, string> });
  const graph = buildSourceGraph(semantics, vulnerable.files);
  for (const candidate of candidates) {
    const evidence = await analyzer.collectEvidence(candidate, vulnerable);
    const detection = analyzer.generateFinding(candidate, evidence, analyzer.calculateConfidence(candidate, evidence), vulnerable);
    correlateDetection(graph, detection, []);
    detections.push(detection);
  }
  findings = detections.map((d) => findingOf(d, 'vulnerable'));
  for (const finding of findings) {
    const remediation = await analyzer.generateRemediation(finding, vulnerable);
    if (remediation) remediations.set(finding.id, remediation);
  }
});

after(async () => {
  // Wait for each twin to exit before deleting its database: SQLite keeps the file open until then.
  await Promise.all(
    processes.map(
      (child) =>
        new Promise<void>((resolve) => {
          if (child.exitCode !== null || child.signalCode !== null) return resolve();
          child.once('exit', () => resolve());
          child.kill();
          setTimeout(resolve, 10_000).unref();
        }),
    ),
  );
  for (const p of scratch) {
    for (let attempt = 0; attempt < 5; attempt += 1) {
      try {
        rmSync(p, { recursive: true, force: true });
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 500));
      }
    }
  }
});

const byLine = (file: string, line: number) => findings.find((f) => f.where.file === file && f.where.startLine === line)!;

describe('CP5 static half: detect, explain, propose', () => {
  it('1. vulnerable detected: all five weaknesses in the Vulnerable twin', () => {
    assert.equal(detections.length, 5);
    const lines = detections.map((d) => `${d.where.file}:${d.where.startLine}`).sort();
    assert.deepEqual(lines, ['Controllers/ProductsController.cs:27', 'Controllers/ProductsController.cs:36', 'Controllers/ProductsController.cs:52', 'Controllers/ProductsController.cs:60', 'Controllers/ReportsController.cs:29']);
  });

  it('2. secure implementation not reported', async () => {
    assert.equal(secure.rawFindings!.length, 0, 'the rule engine has nothing on the Secure twin');
    assert.equal(analyzer.canAnalyze(secure), false);
    assert.equal((await analyzer.analyze(secure)).length, 0);
  });

  it('3. evidence: rule hit, taint trace, construction proof and source correlation on every finding', () => {
    for (const d of detections) {
      const kinds = d.evidence.map((e) => e.kind);
      assert.ok(kinds.includes('static-analysis'), `${d.where.startLine}: static-analysis`);
      assert.ok(kinds.includes('data-flow'), `${d.where.startLine}: data-flow`);
      assert.ok(d.evidence.some((e) => /built by string concatenation/.test(e.summary)), `${d.where.startLine}: construction proof`);
      assert.ok(kinds.includes('evidence-correlation'), `${d.where.startLine}: correlation`);
      assert.ok(d.where.endpoint && d.where.parameter, `${d.where.startLine}: correlated to ${JSON.stringify(d.where.endpoint)} / ${JSON.stringify(d.where.parameter)}`);
    }
    const search = detections.find((d) => d.where.startLine === 27)!;
    assert.deepEqual(search.where.endpoint, { method: 'GET', routeTemplate: '/api/products/search' });
    assert.deepEqual(search.where.parameter, { name: 'name', location: 'query' });
    assert.equal(search.where.className, 'ProductsController');
    assert.equal(search.where.methodName, 'Search');
    const bySku = detections.find((d) => d.where.startLine === 36)!;
    assert.deepEqual(bySku.where.parameter, { name: 'sku', location: 'path' });
  });

  it('4. root cause: input -> missing control -> unsafe construction -> DB sink -> weakness, with the after-fix chain', () => {
    for (const d of detections) {
      const stages = d.rootCause!.chain.map((s) => s.stage);
      assert.ok(stages.includes('input') && stages.includes('missing_control') && stages.includes('unsafe_processing') && stages.includes('sensitive_sink') && stages.includes('weakness'), stages.join(','));
      assert.equal(d.rootCause!.afterFix!.length, 5);
    }
  });

  it('5. impact: technical / application / data / business, nothing confirmed before verification', () => {
    for (const d of detections) {
      for (const key of ['technical', 'application', 'data', 'business'] as const) {
        assert.ok(d.impact![key].length >= 1);
        assert.ok(d.impact![key].every((s) => s.certainty === 'possible'));
      }
    }
  });

  it('6. remediation: a classified proposal for each finding, never applied to the source', () => {
    assert.equal(remediations.size, 5);
    const classes = [...remediations.values()].map((r) => `${r.originalFinding.file}:${r.originalFinding.startLine} ${r.strategyId} ${r.classification}/${r.compatibilityRisk} auto=${r.autoApplicable}`).sort();
    assert.deepEqual(classes, [
      'Controllers/ProductsController.cs:27 ef-interpolated SAFE_TO_AUTOFIX/LOW auto=true',
      'Controllers/ProductsController.cs:36 ado-net-parameters SAFE_TO_AUTOFIX/LOW auto=true',
      'Controllers/ProductsController.cs:52 dapper-parameters SAFE_TO_AUTOFIX/LOW auto=true',
      'Controllers/ProductsController.cs:60 manual MANUAL_REMEDIATION/MEDIUM auto=false',
      'Controllers/ReportsController.cs:29 ado-net-parameters REVIEW_BEFORE_FIX/MEDIUM auto=false',
    ]);
    for (const r of remediations.values()) {
      assert.equal(r.rollback.originalSha256, sha256(vulnerable.files![r.proposedChange.file]));
      assert.ok(r.validationProcedure.length >= 3);
      assert.ok(r.explanation.before && r.explanation.after && r.explanation.securityBehaviour && r.explanation.functionalBehaviour && r.explanation.userExperience);
      assert.ok(r.explanation.compatibility.length >= 2);
    }
    for (const [file, hash] of sourceHashesBefore) assert.equal(sha256(readFileSync(path.join(LAB, 'Vulnerable', file), 'utf8')), hash, `${file} untouched`);
  });
});

describe('CP5 runtime half: confirm against the running twins (127.0.0.1 only)', { skip: SKIP }, () => {
  let vulnerableUrl = '';
  let secureUrl = '';

  before(async () => {
    const build = spawnSync('dotnet', ['build', path.join(LAB, 'Lab.Tests/Lab.Tests.csproj'), '--nologo', '-v', 'q'], { encoding: 'utf8', cwd: REPO, shell: false, windowsHide: true, timeout: 10 * 60 * 1000 });
    assert.equal(build.status, 0, `lab build failed:\n${build.stdout}\n${build.stderr}`);
    for (const twin of ['Vulnerable', 'Secure'] as const) {
      const dll = path.join(LAB, twin, 'bin/Debug/net10.0', `Lab.${twin}.dll`);
      assert.ok(existsSync(dll), `${dll} exists after the build`);
      const port = await freePort();
      const db = path.join(os.tmpdir(), `spectra-slice-${twin.toLowerCase()}-${process.pid}.db`);
      scratch.push(db);
      const child = spawn('dotnet', [dll, '--urls', `http://127.0.0.1:${port}`], {
        cwd: path.join(LAB, twin),
        env: { ...process.env, Lab__ConnectionString: `Data Source=${db};Cache=Shared`, Spectra__Observer__Enabled: 'false', ASPNETCORE_ENVIRONMENT: 'Development', DOTNET_NOLOGO: '1' },
        shell: false,
        windowsHide: true,
        stdio: 'ignore',
      });
      processes.push(child);
      const url = `http://127.0.0.1:${port}`;
      await waitForHealth(url, child);
      if (twin === 'Vulnerable') vulnerableUrl = url;
      else secureUrl = url;
    }
  });

  it('confirms the three probe-able Vulnerable endpoints with benign differentials and records every probe', async () => {
    const scope = { baseUrl: vulnerableUrl, authorizedBy: 'lab' as const, maxRequests: 8, timeoutMs: 10_000 };
    const expected = [
      [27, 'GET /api/products/search', 'query:name'],
      [36, 'GET /api/products/by-sku/{sku}', 'path:sku'],
      [52, 'GET /api/products/dapper', 'query:category'],
    ] as const;
    for (const [line, endpoint, parameter] of expected) {
      const finding = byLine('Controllers/ProductsController.cs', line);
      const [result] = await analyzer.confirmSafely(finding, scope, vulnerable);
      assert.equal(result.outcome, 'confirmed', `${endpoint}: ${result.summary}`);
      assert.equal(result.detail.endpoint, endpoint);
      assert.equal(result.detail.parameter, parameter);
      assert.equal(result.nonDestructive, true);
      assert.equal(result.scope.host, '127.0.0.1');
      const probes = result.detail.probes as Array<{ label: string; status: number | null; bodyHash: string }>;
      assert.equal(probes.length, 4);
      assert.ok(probes.every((p) => p.status !== null && p.bodyHash.length === 16));
      finding.verification.push(result);
    }
  });

  it('does not confirm anything on the Secure twin with the same probes', async () => {
    const scope = { baseUrl: secureUrl, authorizedBy: 'lab' as const, maxRequests: 8, timeoutMs: 10_000 };
    for (const line of [27, 36, 52] as const) {
      const [result] = await analyzer.confirmSafely(byLine('Controllers/ProductsController.cs', line), scope, vulnerable);
      assert.equal(result.outcome, 'not_confirmed', `${line}: ${result.summary}`);
    }
  });

  it('leaves the ORDER BY and stored-procedure findings for a person instead of guessing', async () => {
    const scope = { baseUrl: vulnerableUrl, authorizedBy: 'lab' as const, maxRequests: 8, timeoutMs: 10_000 };
    const [orderBy] = await analyzer.confirmSafely(byLine('Controllers/ProductsController.cs', 60), scope, vulnerable);
    // The identifier probes are quote-based; an ORDER BY identifier does not answer them, so the analyzer must not claim it.
    assert.notEqual(orderBy.outcome, 'confirmed');
    const [reports] = await analyzer.confirmSafely(byLine('Controllers/ReportsController.cs', 29), scope, vulnerable);
    assert.notEqual(reports.outcome, 'confirmed', 'the module answers 501 without SQL Server; nothing can be confirmed');
  });

  it('refuses any host outside the authorised scope', async () => {
    const [result] = await analyzer.confirmSafely(byLine('Controllers/ProductsController.cs', 27), { baseUrl: 'http://lab.example.org', authorizedBy: 'lab', maxRequests: 8, timeoutMs: 1000 }, vulnerable);
    assert.equal(result.outcome, 'skipped');
  });
});

describe('CP5 verification half: FIX -> BUILD -> FUNCTIONAL TEST -> SECURITY RE-CHECK -> REGRESSION -> COMPARE', { skip: SKIP }, () => {
  let report: DotnetVerifyReport;

  before(async () => {
    const finding = byLine('Controllers/ProductsController.cs', 27);
    report = await verifyDotnetFix({
      finding,
      remediation: remediations.get(finding.id)!,
      sourceRoot: REPO,
      include: ['labs/DotNetSecurityLab', 'apps/dotnet-observer'],
      projectDir: 'labs/DotNetSecurityLab/Vulnerable',
      buildTarget: 'labs/DotNetSecurityLab/Vulnerable/Vulnerable.csproj',
      testTarget: 'labs/DotNetSecurityLab/Lab.Tests/Lab.Tests.csproj',
      securityTestFilter: 'FullyQualifiedName~EF_FromSqlRaw',
      env: { SPECTRA_EXPECT_SECURE: 'true' },
      timeoutMs: 15 * 60 * 1000,
    });
    console.log('[CP5 verification]', report.status, '\n  ' + report.steps.map((s) => `${s.kind}: ${s.outcome} — ${s.summary}`).join('\n  '));
  });

  it('7. fix applied: in the temporary copy only, onto the exact bytes the proposal was made from', () => {
    assert.equal(report.appliedTo, 'labs/DotNetSecurityLab/Vulnerable/Controllers/ProductsController.cs');
    assert.equal(report.tempDir, null, 'the copy is removed afterwards');
    for (const [file, hash] of sourceHashesBefore) assert.equal(sha256(readFileSync(path.join(LAB, 'Vulnerable', file), 'utf8')), hash, `${file} untouched`);
    assert.equal(report.steps.find((s) => s.kind === 'build')?.outcome, 'passed', report.summary);
  });

  it('8. application still functions: no test that passed before the fix fails after it', () => {
    const functional = report.steps.find((s) => s.kind === 'functional-test')!;
    assert.equal(functional.outcome, 'passed', functional.summary);
    assert.deepEqual(functional.detail.regressions, []);
    assert.ok((functional.detail.improvements as string[]).some((n) => /EF_FromSqlRaw_boolean_pair.*Vulnerable/.test(n)), JSON.stringify(functional.detail.improvements));
    assert.ok((functional.detail.passedAfter as number) > (functional.detail.passedBefore as number));
  });

  it('9. security re-check executed: the analyzer no longer reports it and the security tests pass', () => {
    const rechecks = report.steps.filter((s) => s.kind === 'security-recheck');
    assert.equal(rechecks.length, 2);
    assert.ok(rechecks.every((s) => s.outcome === 'passed'), rechecks.map((s) => s.summary).join(' | '));
    assert.equal(rechecks[0].detail.fingerprintStillPresent, false);
    assert.equal(rechecks[1].detail.filter, 'FullyQualifiedName~EF_FromSqlRaw');
    assert.ok((rechecks[1].detail.total as number) >= 4);
  });

  it('10. regression executed: the other findings remain, none appeared', () => {
    const regression = report.steps.find((s) => s.kind === 'regression')!;
    assert.equal(regression.outcome, 'passed', regression.summary);
    // The registry now includes the Phase 6-8/15 analyzers, so the tree has more than the original
    // five SQLi findings. The FromSqlRaw fix must remove exactly one finding and introduce none.
    assert.ok((regression.detail.baseline as number) >= 5, String(regression.detail.baseline));
    assert.equal(regression.detail.after, (regression.detail.baseline as number) - 1);
    assert.deepEqual(regression.detail.introduced, []);
  });

  it('11. final status accurate: resolved here; manual for the ORDER BY finding; failed for a change that does not build', async () => {
    assert.equal(report.status, 'resolved', report.summary);
    assert.equal(report.steps.find((s) => s.kind === 'compare')?.outcome, 'passed');

    const orderBy = byLine('Controllers/ProductsController.cs', 60);
    const manual = await verifyDotnetFix({
      finding: orderBy,
      remediation: remediations.get(orderBy.id)!,
      sourceRoot: REPO,
      include: ['labs/DotNetSecurityLab', 'apps/dotnet-observer'],
      projectDir: 'labs/DotNetSecurityLab/Vulnerable',
      buildTarget: 'labs/DotNetSecurityLab/Vulnerable/Vulnerable.csproj',
    });
    assert.equal(manual.status, 'manual_verification_required');
    assert.deepEqual(manual.steps.map((s) => [s.kind, s.outcome]), [['build', 'skipped']]);

    // A proposal whose "after" does not compile must come back failed, with the compiler's own words.
    const search = byLine('Controllers/ProductsController.cs', 27);
    const good = remediations.get(search.id)!;
    const broken: Remediation = { ...good, proposedChange: { ...good.proposedChange, after: good.proposedChange.after.replace('FromSqlInterpolated(', 'FromSqlInterpolatedButNotReally(') } };
    const failed = await verifyDotnetFix({
      finding: search,
      remediation: broken,
      sourceRoot: REPO,
      include: ['labs/DotNetSecurityLab', 'apps/dotnet-observer'],
      projectDir: 'labs/DotNetSecurityLab/Vulnerable',
      buildTarget: 'labs/DotNetSecurityLab/Vulnerable/Vulnerable.csproj',
      timeoutMs: 10 * 60 * 1000,
    });
    console.log('[CP5 negative]', failed.status, '\n  ' + failed.steps.map((s) => `${s.kind}: ${s.outcome} — ${s.summary}`).join('\n  '));
    assert.equal(failed.status, 'verification_failed');
    const build = failed.steps.find((s) => s.kind === 'build')!;
    assert.equal(build.outcome, 'failed');
    assert.ok((build.detail.errors as string[]).some((e) => /CS\d+/.test(e)), JSON.stringify(build.detail.errors));
    for (const [file, hash] of sourceHashesBefore) assert.equal(sha256(readFileSync(path.join(LAB, 'Vulnerable', file), 'utf8')), hash, `${file} untouched`);
  });
});

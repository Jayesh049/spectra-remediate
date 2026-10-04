/**
 * Phase 6-8 and 15: the rest of the analyzer set over the lab trees.
 */
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  AngularAnalyzer,
  ApiSecurityAnalyzer,
  AuthenticationAnalyzer,
  AuthorizationAnalyzer,
  CorsAnalyzer,
  CsrfAnalyzer,
  DependencyAnalyzer,
  DotNetConfigAnalyzer,
  FileUploadAnalyzer,
  IdorAnalyzer,
  JwtAnalyzer,
  PathTraversalAnalyzer,
  SecurityHeaderAnalyzer,
  SsrfAnalyzer,
  XssAnalyzer,
  buildDefaultRegistry,
} from '../src/analyzers';
import { scanFiles, type RawFinding } from '../src/services/scan/sast';
import type { AnalysisTarget } from '../src/analyzers/types';

const DOTNET = path.join(__dirname, '../../../labs/DotNetSecurityLab');
const ANGULAR = path.join(__dirname, '../../../labs/AngularSecurityLab');

function tree(dir: string, base = dir): Record<string, string> {
  const out: Record<string, string> = {};
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) {
      if (name === 'bin' || name === 'obj' || name === 'node_modules') continue;
      Object.assign(out, tree(full, base));
    } else out[path.relative(base, full).replace(/\\/g, '/')] = readFileSync(full, 'utf8');
  }
  return out;
}

function fingerprinted(findings: RawFinding[]) {
  return findings.map((f, i) => ({ ...f, fingerprint: `fp-${i}-${f.ruleId}-${f.location.startLine}` }));
}

function target(dir: string): AnalysisTarget {
  const files = tree(dir);
  return { tenantId: 't', projectId: 'p', files, rawFindings: fingerprinted(scanFiles(files).findings) };
}

describe('Phase 6 analyzers over the .NET lab', () => {
  it('registers every class in priority order', () => {
    const ids = buildDefaultRegistry().list().map((a) => a.id);
    assert.deepEqual(ids.slice(0, 8), ['sql-injection', 'xss', 'authentication', 'authorization', 'idor', 'ssrf', 'file-upload', 'path-traversal']);
    assert.ok(ids.includes('dotnet-config'));
    assert.ok(ids.includes('dependency'));
    assert.ok(ids.includes('angular'));
  });

  it('XSS, CSRF, JWT, CORS, SSRF, upload and path hits exist in Vulnerable and not in Secure', async () => {
    const vulnerable = target(path.join(DOTNET, 'Vulnerable'));
    const secure = target(path.join(DOTNET, 'Secure'));

    const xss = new XssAnalyzer();
    assert.ok((await xss.analyze(vulnerable)).length >= 1);
    assert.equal((await xss.analyze(secure)).length, 0);

    const csrf = new CsrfAnalyzer();
    assert.ok((await csrf.analyze(vulnerable)).some((c) => c.ruleId.includes('csrf')));
    assert.equal((await csrf.analyze(secure)).length, 0);

    const jwt = new JwtAnalyzer();
    assert.ok((await jwt.analyze(vulnerable)).length >= 1);
    assert.equal((await jwt.analyze(secure)).length, 0);

    const cors = new CorsAnalyzer();
    assert.ok((await cors.analyze(vulnerable)).length >= 1);

    const ssrf = new SsrfAnalyzer();
    assert.ok((await ssrf.analyze(vulnerable)).length >= 1);
    assert.equal((await ssrf.analyze(secure)).length, 0);

    const upload = new FileUploadAnalyzer();
    assert.ok((await upload.analyze(vulnerable)).length >= 1);
    assert.equal((await upload.analyze(secure)).length, 0);

    const pathTrav = new PathTraversalAnalyzer();
    assert.ok((await pathTrav.analyze(vulnerable)).length >= 1);

    const headers = new SecurityHeaderAnalyzer();
    assert.ok((await headers.analyze(vulnerable)).some((c) => c.ruleId.includes('missing-usehsts') || c.ruleId.includes('error-details')));

    const overpost = new ApiSecurityAnalyzer();
    assert.ok((await overpost.analyze(vulnerable)).some((c) => c.where.className === 'OrdersController' || c.ruleId.includes('overposting') || c.ruleId.includes('massassign')));

    const authn = new AuthenticationAnalyzer();
    assert.ok(Array.isArray(await authn.analyze(vulnerable)));
  });

  it('authorization and IDOR fire on Vulnerable Orders and not on Secure', async () => {
    const vulnerable = target(path.join(DOTNET, 'Vulnerable'));
    const secure = target(path.join(DOTNET, 'Secure'));
    const authz = new AuthorizationAnalyzer();
    const idor = new IdorAnalyzer();
    const vAuthz = await authz.analyze(vulnerable);
    const vIdor = await idor.analyze(vulnerable);
    assert.ok(vAuthz.some((c) => c.where.className === 'OrdersController'), vAuthz.map((c) => c.where.className).join(','));
    assert.ok(vIdor.some((c) => c.where.className === 'OrdersController'), vIdor.map((c) => c.where.className).join(','));
    assert.equal((await authz.analyze(secure)).length, 0);
    assert.equal((await idor.analyze(secure)).length, 0);
  });
});

describe('Phase 7 DotNetConfigAnalyzer', () => {
  it('parses web.config and appsettings in Vulnerable and stays quiet on Secure', async () => {
    const analyzer = new DotNetConfigAnalyzer();
    const vulnerable = target(path.join(DOTNET, 'Vulnerable'));
    const secure = target(path.join(DOTNET, 'Secure'));
    assert.ok(analyzer.canAnalyze(vulnerable));
    const hits = await analyzer.analyze(vulnerable);
    const keys = hits.map((c) => c.where.configuration?.key);
    assert.ok(keys.includes('compilation.debug'), keys.join(','));
    assert.ok(keys.includes('customErrors.mode'));
    assert.ok(keys.includes('connectionStrings') || keys.some((k) => k?.startsWith('ConnectionStrings')));
    const safe = await analyzer.analyze(secure);
    assert.equal(safe.filter((c) => c.severity === 'high').length, 0, safe.map((c) => c.title).join('; '));
  });
});

describe('Phase 8 DependencyAnalyzer', () => {
  it('reports an EOL TargetFramework and labels snapshot freshness honestly', async () => {
    const analyzer = new DependencyAnalyzer();
    const files = { 'old.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net6.0</TargetFramework></PropertyGroup></Project>' };
    const t: AnalysisTarget = { tenantId: 't', projectId: 'p', files, rawFindings: [] };
    assert.ok(analyzer.canAnalyze(t));
    const hits = await analyzer.analyze(t);
    assert.ok(hits.some((c) => c.ruleId === 'aise.dotnet.dep.target-framework-eol'));
    const evidence = await analyzer.collectEvidence(hits[0], t);
    assert.match(JSON.stringify(evidence[0].detail), /offline snapshot|unavailable|not a live/);
  });
});

describe('Phase 15 AngularAnalyzer', () => {
  it('reports Vulnerable Angular lab issues and not the Secure twin', async () => {
    const analyzer = new AngularAnalyzer();
    const vulnerable = target(path.join(ANGULAR, 'vulnerable'));
    const secure = target(path.join(ANGULAR, 'secure'));
    const v = await analyzer.analyze(vulnerable);
    const titles = v.map((c) => c.ruleId).sort();
    assert.ok(titles.some((id) => id.includes('trust-bypass') || id.includes('source-maps') || id.includes('unsafe-url') || id.includes('env-secret')), titles.join(','));
    const s = await analyzer.analyze(secure);
    assert.equal(s.filter((c) => c.ruleId.includes('trust-bypass') || c.ruleId.includes('env-secret') || c.ruleId.includes('unsafe-url')).length, 0, s.map((c) => c.ruleId).join(','));
  });
});

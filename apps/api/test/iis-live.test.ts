/**
 * The real IIS Express on this computer, before and after each fix (5 Oct 2026). `npm run test:iis`.
 *
 * The application is drawn up here: a classic ASP.NET site with a web.config shaped like an audited
 * one (no error page, no header removals, no security headers), an inline Global.asax and one page.
 * ASP.NET compiles both itself, so there is nothing to build and nothing to download. For each
 * missing protection the built-in fix is applied, and the site is run as it was and as fixed.
 * Skipped, with the reason, where IIS Express is not installed.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { composeFile, createDefaultRegistry, ScopedFixEngine } from '@aisecurity/fix-adapters';
import { approachesFor } from '../src/services/remediation/missingTargets';
import { addedFiles } from '../src/services/remediation/fixJob';
import { checksForKey } from '../src/services/reports/retestChecks';
import { findIisTools, type IisTools } from '../src/verification/iisExpressRunner';
import { IisExpressVerifier } from '../src/verification/iisExpressVerifier';
import type { RetestResult } from '../src/verification/runtimeCheck';

const SITE = {
  'Web.config': `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="Main" connectionString="Data Source=10.255.255.1;Initial Catalog=x;User ID=x;Password=${Math.random().toString(36).slice(2)};" />
  </connectionStrings>
  <system.web>
    <compilation debug="false" targetFramework="4.7.2" />
    <httpRuntime targetFramework="4.7.2" />
  </system.web>
  <system.webServer>
    <defaultDocument>
      <files>
        <clear />
        <add value="Default.aspx" />
      </files>
    </defaultDocument>
    <!-- <httpProtocol><customHeaders><remove name="X-Powered-By" /></customHeaders></httpProtocol> -->
  </system.webServer>
</configuration>
`,
  'Global.asax': '<%@ Application Language="C#" %>\n<script runat="server">\n  void Application_Start(object sender, EventArgs e) { }\n</script>\n',
  'Default.aspx': '<%@ Page Language="C#" %>\n<!DOCTYPE html>\n<html><head><title>Readings</title></head><body><h1>Readings</h1><p><%= DateTime.UtcNow.Year %></p></body></html>\n',
};

describe('the real IIS Express, before and after each fix', () => {
  let tools: IisTools;
  let dir = '';
  const engine = new ScopedFixEngine(createDefaultRegistry());

  before(async () => {
    tools = await findIisTools();
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'spectra-iis-site-'));
    for (const [name, content] of Object.entries(SITE)) fs.writeFileSync(path.join(dir, name), content);
  });

  after(() => {
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  });

  /** The built-in fix for one missing protection: the files it changes or adds. */
  function fixFor(key: string): Record<string, string> {
    const { approaches, reason } = approachesFor(key, 'Web.config', SITE);
    assert.ok(approaches.length, reason ?? '');
    const a = approaches[0];
    const proposed = engine.propose(a.context);
    assert.equal(proposed.kind, 'fix', proposed.kind === 'no_safe_fix' ? proposed.reason : '');
    if (proposed.kind !== 'fix') return {};
    const composed = composeFile({ language: a.context.language, original: a.content, proposals: [{ findingId: key, scope: a.context.scope, proposal: proposed.proposal }] });
    assert.ok(composed.ok);
    return { [a.file]: composed.ok ? composed.fixed : '', ...addedFiles(a.file, proposed.proposal, SITE) };
  }

  const cases: Array<{ key: string; expect: Array<RetestResult['verdict']> }> = [
    { key: 'customHeaders.X-Powered-By', expect: ['closed'] },
    { key: 'serverHeader', expect: ['closed'] },
    { key: 'httpRuntime.enableVersionHeader', expect: ['closed'] },
    { key: 'securityHeaders', expect: ['closed'] },
    { key: 'customErrors.page', expect: ['closed'] },
    { key: 'httpMethods.trace', expect: ['closed', 'not_reproduced'] },
  ];

  for (const c of cases) {
    test(`${c.key}: the running site shows the problem before the fix and not after`, { timeout: 300_000 }, async (t) => {
      if (!tools.iisExpress) return t.skip(`IIS Express is not here: ${tools.missing.join(' ')}`);
      const changes = fixFor(c.key);
      const verifier = new IisExpressVerifier(dir, tools);
      const evidence = await verifier.verify({ files: SITE, file: 'Web.config', fixed: changes['Web.config'], changes, checks: checksForKey(c.key, SITE), jobId: `iis-${c.key}`.replace(/[^\w-]/g, '') });
      const answers = evidence.find((e) => e.check === 'app-answers')!;
      assert.equal(answers.status, 'passed', answers.detail);
      assert.match(answers.detail, /1 connection string\(s\) pointed at nothing/);
      const retest = evidence.find((e) => e.check === 'retest')!;
      assert.equal(retest.status, 'passed', retest.detail);
      const results = (retest.evidence?.results ?? []) as RetestResult[];
      const security = results.filter((r) => r.kind === 'security');
      assert.ok(security.length > 0, retest.detail);
      for (const r of security) assert.ok(c.expect.includes(r.verdict), `${r.title}: ${r.verdict} (${r.detail})`);
      for (const r of results.filter((x) => x.kind === 'behaviour')) assert.equal(r.verdict, 'kept', `${r.title}: ${r.detail}`);
      t.diagnostic(retest.detail);
    });
  }

  test('nothing is left behind: no run folder and no IIS Express of ours', { timeout: 60_000 }, async (t) => {
    if (!tools.iisExpress) return t.skip('IIS Express is not here.');
    const runs = path.join(process.env.LOCALAPPDATA ?? os.tmpdir(), 'spectra', 'runs');
    const ours = fs.existsSync(runs) ? fs.readdirSync(runs).filter((d) => d.startsWith('iis-')) : [];
    assert.deepEqual(ours, []);
  });
});

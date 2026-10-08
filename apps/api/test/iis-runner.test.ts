/**
 * The IIS Express runner, with MSBuild, IIS Express and the network stood in for (5 Oct 2026).
 *
 * When a C# fix does not build, the copy is built once more without it. If that fails too, the
 * upload does not build as it is, and the fix is not blamed: the run says so, names any C# file the
 * old-style project file leaves out, and the verifier reports the run as not run rather than broken.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { CommandResult, CommandRunner } from '../src/verification/dotnetBuildVerify';
import { frameworkWebApp, startIisRun, unlistedSources, type HostProcess, type IisTools, type StartProcess } from '../src/verification/iisExpressRunner';
import { IisExpressVerifier } from '../src/verification/iisExpressVerifier';
import { retestReport } from '../src/services/remediation/reportRetest';
import { checksForKey } from '../src/services/reports/retestChecks';

const APP = 'Api/WebApp';
const CSPROJ = `<?xml version="1.0" encoding="utf-8"?>
<Project ToolsVersion="15.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <PropertyGroup>
    <TargetFrameworkVersion>v4.7.2</TargetFrameworkVersion>
  </PropertyGroup>
  <ItemGroup>
    <Compile Include="Global.asax.cs" />
    <Compile Include="Controllers\\ReadingsController.cs" />
  </ItemGroup>
</Project>
`;
const GLOBAL = 'namespace WebApp { public class WebApiApplication : System.Web.HttpApplication { protected void Application_Start() { } } }\n';
const FIXED_GLOBAL = GLOBAL.replace('Application_Start() { ', 'Application_Start() { System.Web.Mvc.MvcHandler.DisableMvcResponseHeader = true; ');

const FILES: Record<string, string> = {
  [`${APP}/Web.config`]: '<?xml version="1.0"?>\n<configuration>\n  <connectionStrings>\n    <add name="Main" connectionString="Data Source=10.255.255.1;Initial Catalog=x" />\n  </connectionStrings>\n</configuration>\n',
  [`${APP}/Global.asax`]: '<%@ Application Codebehind="Global.asax.cs" Inherits="WebApp.WebApiApplication" Language="C#" %>',
  [`${APP}/Global.asax.cs`]: GLOBAL,
  [`${APP}/Controllers/ReadingsController.cs`]: 'namespace WebApp.Controllers { public class ReadingsController { } }\n',
  [`${APP}/Filters/GlobalExceptionFilter.cs`]: 'namespace WebApp.Filters { public class GlobalExceptionFilter { } }\n',
  [`${APP}/WebApp.csproj`]: CSPROJ,
  [`${APP}/bin/WebApp.dll`]: 'not really a dll',
};

const TOOLS: IisTools = { iisExpress: 'C:\\fake\\iisexpress.exe', msbuild: 'C:\\fake\\MSBuild.exe', missing: [] };
const result = (exitCode: number, stdout = ''): CommandResult => ({ exitCode, stdout, stderr: '', durationMs: 1, timedOut: false });
const NAMESPACE_ERROR = (dir: string) => `${dir}\\${APP.replace('/', '\\')}\\App_Start\\WebApiConfig.cs(5,15): error CS0234: The type or namespace name 'Filters' does not exist in the namespace 'WebApp' [${dir}\\${APP.replace('/', '\\')}\\WebApp.csproj]`;

/** MSBuild stood in for: answers with `outcomes` in turn, and records the Global.asax.cs each build saw. */
function fakeBuilds(outcomes: number[]) {
  const seen: string[] = [];
  const run: CommandRunner = async (command, args, options) => {
    if (command !== TOOLS.msbuild) return result(0);
    const dir = options.cwd.slice(0, options.cwd.length - APP.length - 1);
    seen.push(fs.readFileSync(path.join(options.cwd, 'Global.asax.cs'), 'utf8'));
    const code = outcomes[seen.length - 1] ?? 0;
    return result(code, code ? NAMESPACE_ERROR(dir) : 'Build succeeded.');
  };
  return { run, seen };
}

/** IIS Express stood in for: a process that runs until stopped. */
function fakeStart() {
  const started: string[][] = [];
  const start: StartProcess = (_command, args) => {
    started.push(args);
    let done: (code: number | null) => void = () => undefined;
    const exited = new Promise<number | null>((r) => (done = r));
    const proc: HostProcess = { pid: 1, exited, output: () => '', stop: async () => done(0) };
    return proc;
  };
  return { start, started };
}

const answering: typeof fetch = async () => new Response('<html>ok</html>', { status: 200, headers: { 'content-type': 'text/html' } });

describe('the IIS Express runner when the project does not build', () => {
  let srcDir = '';
  const app = frameworkWebApp(FILES)!;

  before(() => {
    srcDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spectra-iis-runner-'));
    for (const [rel, content] of Object.entries(FILES)) {
      fs.mkdirSync(path.dirname(path.join(srcDir, rel)), { recursive: true });
      fs.writeFileSync(path.join(srcDir, rel), content);
    }
  });

  after(() => {
    if (srcDir) fs.rmSync(srcDir, { recursive: true, force: true });
  });

  test('the old-style project file is read for C# files it leaves out; bin/ and wildcards are not', () => {
    assert.deepEqual(unlistedSources(CSPROJ, path.join(srcDir, APP)), ['Filters/GlobalExceptionFilter.cs']);
    assert.deepEqual(unlistedSources(CSPROJ.replace('Controllers\\ReadingsController.cs', '**\\*.cs'), path.join(srcDir, APP)), []);
    assert.deepEqual(unlistedSources('<Project Sdk="Microsoft.NET.Sdk"></Project>', path.join(srcDir, APP)), []);
  });

  test('the build fails with the fix and without it: the upload is named, not the fix, and nothing is started', async () => {
    const builds = fakeBuilds([1, 1]);
    const iis = fakeStart();
    const run = await startIisRun({ tools: TOOLS, srcDir, app, changes: { [`${APP}/Global.asax.cs`]: FIXED_GLOBAL }, label: 'unit-broken', run: builds.run, start: iis.start, fetchImpl: answering });
    await run.stop();
    assert.equal(run.url, null);
    assert.equal(run.notes.built, 'source_does_not_build');
    assert.match(run.problem ?? '', /does not build as it is, before any fix/);
    assert.match(run.problem ?? '', /error CS0234/);
    assert.match(run.problem ?? '', /Filters\/GlobalExceptionFilter\.cs is in the folder but not listed in WebApp\.csproj/);
    assert.doesNotMatch(run.problem ?? '', /spectra[\\/]runs/, 'the run folder path is taken out of the reason');
    assert.deepEqual(builds.seen, [FIXED_GLOBAL, GLOBAL], 'the second build is of the upload as it was');
    assert.equal(iis.started.length, 0);
    assert.equal(run.notes.leftover, null);
  });

  test('the build fails only with the fix: the fix is named', async () => {
    const builds = fakeBuilds([1, 0]);
    const run = await startIisRun({ tools: TOOLS, srcDir, app, changes: { [`${APP}/Global.asax.cs`]: FIXED_GLOBAL }, label: 'unit-fixbreaks', run: builds.run, start: fakeStart().start, fetchImpl: answering });
    await run.stop();
    assert.equal(run.notes.built, 'failed');
    assert.match(run.problem ?? '', /did not build with the fix/);
  });

  test('the verifier reports a run that could not build the upload as not run, with the cause', async () => {
    const builds = fakeBuilds([1, 1]);
    const verifier = new IisExpressVerifier(srcDir, TOOLS, { run: builds.run, start: fakeStart().start, fetchImpl: answering, startTimeoutMs: 5_000 });
    const evidence = await verifier.verify({ files: FILES, file: `${APP}/Global.asax.cs`, fixed: FIXED_GLOBAL, jobId: 'unit-verify' } as Parameters<IisExpressVerifier['verify']>[0]);
    const answers = evidence.find((e) => e.check === 'app-answers')!;
    assert.equal(answers.status, 'not_run', answers.detail);
    assert.equal(answers.evidence?.cause, 'source_does_not_build');
    assert.match(String(answers.evidence?.problem), /^The uploaded source does not build as it is/);
    assert.match(answers.detail, /does not build as it is/);
    assert.ok(!evidence.some((e) => e.status === 'failed'), JSON.stringify(evidence.map((e) => [e.check, e.status])));
  });

  test('a retest without a fix runs the upload once: the problem is reproduced, or not, and never called fixed', async () => {
    const checks = checksForKey('serverHeader', FILES);
    const withServer: typeof fetch = async () => new Response('<html>ok</html>', { status: 200, headers: { server: 'Microsoft-IIS/10.0' } });
    const iis = fakeStart();
    const shown = await retestReport({ checks, files: FILES, jobId: 'unit-retest-1' }, new IisExpressVerifier(srcDir, TOOLS, { run: fakeBuilds([]).run, start: iis.start, fetchImpl: withServer, startTimeoutMs: 5_000 }));
    assert.equal(shown.verdict, 'reproduced', shown.detail);
    assert.match(shown.detail, /the answer still has the Server header \(Microsoft-IIS\/10\.0\)/);
    assert.match(shown.detail, /as uploaded; 1 connection string\(s\) pointed at nothing/);
    assert.equal(iis.started.length, 1, 'one run, of the upload as it is');

    const quiet = await retestReport({ checks, files: FILES, jobId: 'unit-retest-2' }, new IisExpressVerifier(srcDir, TOOLS, { run: fakeBuilds([]).run, start: fakeStart().start, fetchImpl: answering, startTimeoutMs: 5_000 }));
    assert.equal(quiet.verdict, 'not_reproduced');
    assert.match(quiet.detail, /not reproduced on this copy/);

    assert.equal((await retestReport({ checks: [], files: FILES, jobId: 'unit-retest-3' }, null)).verdict, 'not_run');
    const noProbe = await retestReport({ checks, files: FILES, jobId: 'unit-retest-4' }, { verify: async () => [] });
    assert.equal(noProbe.verdict, 'not_run');
    assert.match(noProbe.detail, /Fix and retest runs this application before and after/);
  });
});

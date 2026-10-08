/**
 * Protections a classic ASP.NET application's configuration leaves out (5 Oct 2026).
 *
 * The application (test/fixtures/aspnetApp.ts) has the shape of a real audited one.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { DotNetConfigAnalyzer } from '../src/analyzers/dotnetConfig';
import { activeCSharp, activeXml, aspNetRoots, missingProtections } from '../src/analyzers/dotnetConfigMissing';
import { APP, auditedApp, auditedGlobal, auditedWebConfig, hardenedWebConfig } from './fixtures/aspnetApp';

const keysOf = (files: Record<string, string>) => missingProtections(files).map((c) => c.where.configuration?.key).sort();

describe('what an audited ASP.NET application is missing', () => {
  test('only the application root web.config is read, not the Views or package copies', () => {
    assert.deepEqual(aspNetRoots(auditedApp()), [`${APP}/Web.config`]);
  });

  test('each protection the audit found missing is reported once, on a real line', () => {
    const files = auditedApp();
    const found = missingProtections(files);
    assert.deepEqual(found.map((c) => c.where.configuration?.key).sort(), [
      'customErrors.page',
      'customHeaders.X-Powered-By',
      'httpMethods.trace',
      'httpRuntime.enableVersionHeader',
      'mvc.versionHeader',
      'securityHeaders',
      'serverHeader',
    ]);
    const lineOf = (key: string) => found.find((c) => c.where.configuration?.key === key)!;
    const config = files[`${APP}/Web.config`].split('\n');
    assert.match(config[lineOf('customErrors.page').where.startLine! - 1], /<system\.web>/);
    assert.match(config[lineOf('httpRuntime.enableVersionHeader').where.startLine! - 1], /<httpRuntime/);
    assert.match(config[lineOf('serverHeader').where.startLine! - 1], /<system\.webServer>/);
    const mvc = lineOf('mvc.versionHeader');
    assert.equal(mvc.where.file, `${APP}/Global.asax.cs`);
    assert.match(auditedGlobal.split('\n')[mvc.where.startLine! - 1], /Application_Start/);
    assert.deepEqual(lineOf('securityHeaders').data?.missingHeaders, ['X-Content-Type-Options', 'X-Frame-Options', 'Strict-Transport-Security', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy']);
    assert.deepEqual(lineOf('securityHeaders').cwe, [693, 1021]);
    assert.deepEqual(lineOf('customErrors.page').cwe, [209, 12]);
    assert.deepEqual(lineOf('httpMethods.trace').cwe, [16, 200]);
  });

  test('a protection inside a comment protects nothing', () => {
    const found = missingProtections(auditedApp());
    assert.ok(found.some((c) => c.where.configuration?.key === 'customHeaders.X-Powered-By'), 'the commented-out removal does not count');
    assert.ok(found.some((c) => c.where.configuration?.key === 'serverHeader'), 'the commented-out code does not count');
  });

  test('a hardened configuration reports nothing, and CSP frame-ancestors stands in for X-Frame-Options', () => {
    const files = { ...auditedApp(), [`${APP}/Web.config`]: hardenedWebConfig };
    assert.deepEqual(keysOf(files), ['mvc.versionHeader'], 'only the MVC header, which lives in code, is left');
    files[`${APP}/Global.asax.cs`] = auditedGlobal.replace('GlobalConfiguration', () => 'MvcHandler.DisableMvcResponseHeader = true;\n      GlobalConfiguration');
    assert.deepEqual(keysOf(files), []);
  });

  test('headers removed or added in the application code count as set', () => {
    const files = auditedApp();
    files[`${APP}/Global.asax.cs`] = auditedGlobal.replace(
      '    // protected void',
      () => `    protected void Application_PreSendRequestHeaders(object sender, EventArgs e)
    {
      Response.Headers.Remove("Server");
      Response.Headers.Remove("X-Powered-By");
      Response.Headers.Add("X-Content-Type-Options", "nosniff");
    }
    // protected void`
    );
    const keys = keysOf(files);
    assert.ok(!keys.includes('serverHeader'));
    assert.ok(!keys.includes('customHeaders.X-Powered-By'));
    const headers = missingProtections(files).find((c) => c.where.configuration?.key === 'securityHeaders');
    assert.ok(!(headers?.data?.missingHeaders as string[]).includes('X-Content-Type-Options'));
  });

  test('a verbs list that refuses everything unlisted refuses TRACE too', () => {
    const files = auditedApp();
    files[`${APP}/Web.config`] = hardenedWebConfig.replace(/<verbs>[\s\S]*?<\/verbs>/, () => '<verbs allowUnlisted="false"><add verb="GET" allowed="true" /><add verb="POST" allowed="true" /></verbs>');
    assert.ok(!keysOf(files).includes('httpMethods.trace'));
  });

  test('CORS open to any origin is reported where it is set, in web.config or in Web API code', () => {
    const files = auditedApp();
    files[`${APP}/Web.config`] = hardenedWebConfig.replace('<remove name="X-Powered-By" />', () => '<remove name="X-Powered-By" />\n        <add name="Access-Control-Allow-Origin" value="*" />');
    files[`${APP}/App_Start/WebApiConfig.cs`] = 'public static class WebApiConfig {\n  public static void Register(HttpConfiguration config) {\n    config.EnableCors(new EnableCorsAttribute("*", "*", "*"));\n  }\n}\n';
    const cors = missingProtections(files).filter((c) => c.where.configuration?.key === 'cors.allowAnyOrigin');
    assert.deepEqual(cors.map((c) => `${c.where.file}:${c.where.startLine}`).sort(), [`${APP}/App_Start/WebApiConfig.cs:3`, `${APP}/Web.config:19`]);
  });

  test('customErrors Off is left to the settings check, so it is not reported twice', async () => {
    const files = auditedApp();
    files[`${APP}/Web.config`] = auditedWebConfig().replace('<httpRuntime', () => '<customErrors mode="Off" />\n    <httpRuntime');
    const keys = (await new DotNetConfigAnalyzer().analyze({ tenantId: 't', projectId: 'p', files })).map((c) => c.where.configuration?.key);
    assert.ok(keys.includes('customErrors.mode'));
    assert.ok(!keys.includes('customErrors.page'));
  });

  test('a setting inside a comment is not reported as switched off either', async () => {
    const files = { [`${APP}/Web.config`]: '<configuration><system.web>\n<!-- <compilation debug="true" /> -->\n<compilation debug="false" />\n</system.web></configuration>' };
    const keys = (await new DotNetConfigAnalyzer().analyze({ tenantId: 't', projectId: 'p', files })).map((c) => c.where.configuration?.key);
    assert.ok(!keys.includes('compilation.debug'), keys.join(','));
  });

  test('a web.config with no Global.asax beside it (ASP.NET Core, a static site) is not judged by these checks', () => {
    assert.deepEqual(missingProtections({ 'site/web.config': '<configuration><system.webServer><aspNetCore processPath="dotnet" /></system.webServer></configuration>' }), []);
  });

  test('blanking comments keeps every line where it was', () => {
    const xml = 'a\n<!-- b\nc -->\nd';
    assert.equal(activeXml(xml).split('\n').length, 4);
    assert.equal(activeXml(xml).split('\n')[3], 'd');
    assert.equal(activeCSharp('x(); // y\n/* z\nw */ v();').split('\n').length, 3);
    assert.match(activeCSharp('x(); // y\n/* z\nw */ v();'), /v\(\);$/);
  });
});

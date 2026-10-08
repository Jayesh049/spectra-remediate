/**
 * Fixes for protections a web.config leaves out, and the C# that goes with them (5 Oct 2026).
 *
 * The web.config below has the shape of an audited one: CRLF line endings, a byte order mark, and the
 * header removals someone tried left in a comment. Each fix must add what is missing in the right
 * section, leave every existing line as it was (the comment included), merge with the sections the
 * other fixes create, and find its own work done when run again.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ScopedFixEngine, createDefaultRegistry, runGuards, type FixContext, type FixProposal, type VulnClass } from '../src/scoped';

const engine = new ScopedFixEngine(createDefaultRegistry());

const WEB_CONFIG = `﻿<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <appSettings>
    <add key="webpages:Version" value="3.0.0.0" />
  </appSettings>
  <system.web>
    <compilation debug="false" targetFramework="4.7.2" />
    <httpRuntime targetFramework="4.7.2" />
  </system.web>
  <system.webServer>
    <handlers>
      <remove name="TRACEVerbHandler" />
    </handlers>
    <!-- <httpProtocol>
      <customHeaders>
        <remove name="X-Powered-By" />
      </customHeaders>
    </httpProtocol> -->
  </system.webServer>
</configuration>
`.replace(/\n/g, '\r\n');

const GLOBAL = `using System;
using System.Web;
using System.Web.Mvc;

namespace WebApp
{
    public class WebApiApplication : System.Web.HttpApplication
    {
        protected void Application_Start()
        {
            AreaRegistration.RegisterAllAreas();
        }

        // protected void Application_PreSendRequestHeaders(object sender, EventArgs e)
        // {
        //     HttpContext.Current.Response.Headers.Remove("Server");
        // }
    }
}
`;

const lineOf = (text: string, offset: number) => text.slice(0, offset).split('\n').length;

/** A context whose scope is the whole first element `element`, as the API hands it in. */
function ctx(content: string, vulnClass: VulnClass, element: string, options?: Record<string, string>, language: 'config' | 'cs' = 'config'): FixContext {
  const start = language === 'cs' ? 0 : content.search(new RegExp(`<${element.replace('.', '\\.')}[\\s>]`));
  const close = language === 'cs' ? content.length : content.indexOf(`</${element}>`) + element.length + 3;
  assert.ok(start >= 0 && close > start, element);
  return {
    filePath: language === 'cs' ? 'Global.asax.cs' : 'Web.config',
    language,
    content,
    scope: { start, end: close, startLine: lineOf(content, start), endLine: lineOf(content, close) },
    vulnClass,
    match: { start, end: start },
    project: { npmDependencies: new Set() },
    ...(options ? { options } : {}),
  };
}

const apply = (content: string, edits: FixProposal['edits']) =>
  [...edits].sort((a, b) => b.start - a.start).reduce((text, e) => text.slice(0, e.start) + e.text + text.slice(e.end), content);

/** Propose, apply, run every guard; the fixed text. */
function fix(c: FixContext): { fixed: string; proposal: FixProposal } {
  const result = engine.propose(c);
  assert.equal(result.kind, 'fix', result.kind === 'no_safe_fix' ? result.reason : '');
  if (result.kind !== 'fix') throw new Error('no fix');
  const fixed = apply(c.content, result.proposal.edits);
  assert.deepEqual(runGuards({ filePath: c.filePath, language: c.language, original: c.content, fixed, scopes: [c.scope], helperBlock: null }), { ok: true, guard: 'all' });
  return { fixed, proposal: result.proposal };
}

/** Every original line is still there, in order: the fix only added lines (or attributes). */
function onlyAdded(before: string, after: string) {
  const a = after.split('\r\n');
  let i = 0;
  for (const line of before.split('\r\n')) {
    while (i < a.length && a[i] !== line && !a[i].startsWith(line.replace(/\s*\/?>$/, ''))) i += 1;
    assert.ok(i < a.length, `line kept: ${line}`);
    i += 1;
  }
}

describe('fixes for a protection web.config leaves out', () => {
  test('X-Powered-By: a real <httpProtocol> is added; the commented one is left exactly as it was', () => {
    const { fixed } = fix(ctx(WEB_CONFIG, 'config-powered-by-header', 'system.webServer'));
    assert.ok(fixed.includes('    <!-- <httpProtocol>\r\n      <customHeaders>'), 'the comment is untouched');
    assert.match(fixed, /<\/handlers>[\s\S]*-->\r\n    <httpProtocol>\r\n      <customHeaders>\r\n        <remove name="X-Powered-By" \/>\r\n      <\/customHeaders>\r\n    <\/httpProtocol>\r\n  <\/system\.webServer>/);
    assert.ok(fixed.startsWith('﻿'), 'the byte order mark is kept');
    assert.ok(!/[^\r]\n/.test(fixed), 'every line ends in CRLF, as the file did');
    onlyAdded(WEB_CONFIG, fixed);
  });

  test('the security headers go into the same <customHeaders>, never a second <httpProtocol>', () => {
    const once = fix(ctx(WEB_CONFIG, 'config-powered-by-header', 'system.webServer')).fixed;
    const { fixed, proposal } = fix(ctx(once, 'config-security-headers', 'system.webServer'));
    assert.equal(fixed.match(/<httpProtocol>/g)?.length, 2, 'one active block, one in the comment');
    for (const name of ['X-Content-Type-Options', 'X-Frame-Options', 'Strict-Transport-Security', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy']) {
      assert.match(fixed, new RegExp(`<remove name="${name}" />\\r\\n\\s*<add name="${name}" value="[^"]+" />`), name);
    }
    assert.match(fixed, /<add name="Content-Security-Policy" value="default-src &apos;self&apos;|value="default-src 'self';/);
    assert.equal(proposal.remediationClass, 'REVIEW_BEFORE_FIX', 'CSP and HSTS change what browsers do: a person reviews them');
    onlyAdded(once, fixed);
  });

  test('the person\'s choices for CSP and HSTS are used, escaped for XML', () => {
    const { fixed } = fix(ctx(WEB_CONFIG, 'config-security-headers', 'system.webServer', { csp: `default-src 'self' "x"`, hsts: 'max-age=600' }));
    assert.match(fixed, /<add name="Content-Security-Policy" value="default-src 'self' &quot;x&quot;" \/>/);
    assert.match(fixed, /<add name="Strict-Transport-Security" value="max-age=600" \/>/);
  });

  test('the Server header and TRACE share one <requestFiltering>, opened to take the verbs', () => {
    const server = fix(ctx(WEB_CONFIG, 'config-server-header', 'system.webServer')).fixed;
    assert.match(server, /<security>\r\n      <requestFiltering removeServerHeader="true" \/>\r\n    <\/security>/);
    const both = fix(ctx(server, 'config-trace-verbs', 'system.webServer')).fixed;
    assert.match(both, /<requestFiltering removeServerHeader="true">\r\n        <verbs>\r\n          <add verb="TRACE" allowed="false" \/>\r\n          <add verb="TRACK" allowed="false" \/>\r\n        <\/verbs>\r\n      <\/requestFiltering>/);
    assert.equal(both.match(/<requestFiltering/g)?.length, 1);
  });

  test('X-AspNet-Version: the attribute is added to the existing <httpRuntime>', () => {
    const { fixed } = fix(ctx(WEB_CONFIG, 'config-version-header', 'system.web'));
    assert.ok(fixed.includes('<httpRuntime targetFramework="4.7.2" enableVersionHeader="false" />'));
    assert.equal(fixed.split('\r\n').length, WEB_CONFIG.split('\r\n').length, 'no line added');
  });

  test('custom errors: a page of its own is added, with the plain Error.html it points at', () => {
    const { fixed, proposal } = fix(ctx(WEB_CONFIG, 'config-custom-error-page', 'system.web'));
    assert.match(fixed, /<httpRuntime targetFramework="4\.7\.2" \/>\r\n    <customErrors mode="On" defaultRedirect="~\/Error\.html" \/>\r\n  <\/system\.web>/);
    assert.equal(proposal.files?.[0]?.path, 'Error.html');
    assert.ok(!/ASP\.NET|IIS|stack/i.test(proposal.files![0].content), 'the page names no technology');
  });

  test('custom errors set to RemoteOnly without a page get On and a page, in one edit of that tag', () => {
    const remoteOnly = WEB_CONFIG.replace('<httpRuntime targetFramework="4.7.2" />', '<customErrors mode="RemoteOnly" />');
    const { fixed } = fix(ctx(remoteOnly, 'config-custom-error-page', 'system.web'));
    assert.ok(fixed.includes('<customErrors mode="On" defaultRedirect="~/Error.html" />'), fixed);
  });

  test('run again, every fix finds its work done and changes nothing', () => {
    const steps: Array<[VulnClass, string]> = [
      ['config-powered-by-header', 'system.webServer'],
      ['config-security-headers', 'system.webServer'],
      ['config-server-header', 'system.webServer'],
      ['config-trace-verbs', 'system.webServer'],
      ['config-version-header', 'system.web'],
      ['config-custom-error-page', 'system.web'],
    ];
    let content = WEB_CONFIG;
    for (const [vulnClass, element] of steps) content = fix(ctx(content, vulnClass, element)).fixed;
    for (const [vulnClass, element] of steps) {
      const again = engine.propose(ctx(content, vulnClass, element));
      assert.equal(again.kind, 'no_safe_fix', vulnClass);
      assert.match(again.kind === 'no_safe_fix' ? again.reason : '', /already|Every/, vulnClass);
    }
  });

  test('CORS is narrowed only to an origin a person named', () => {
    const open = WEB_CONFIG.replace('  </system.webServer>', '    <httpProtocol>\r\n      <customHeaders>\r\n        <add name="Access-Control-Allow-Origin" value="*" />\r\n      </customHeaders>\r\n    </httpProtocol>\r\n  </system.webServer>');
    const none = engine.propose(ctx(open, 'config-cors-any-origin', 'system.webServer'));
    assert.equal(none.kind, 'no_safe_fix');
    assert.match(none.kind === 'no_safe_fix' ? `${none.reason} ${none.guidance}` : '', /decision, not a guess[\s\S]*Type the origins/);
    const { fixed } = fix(ctx(open, 'config-cors-any-origin', 'system.webServer', { corsOrigins: 'https://dashboard.example.org' }));
    assert.ok(fixed.includes('<add name="Access-Control-Allow-Origin" value="https://dashboard.example.org" />'));
  });

  test('the guard still refuses a fix that changes or removes existing markup', () => {
    const broken = WEB_CONFIG.replace('<remove name="TRACEVerbHandler" />', '');
    const scope = { start: 0, end: WEB_CONFIG.length, startLine: 1, endLine: 30 };
    const verdict = runGuards({ filePath: 'Web.config', language: 'config', original: WEB_CONFIG, fixed: broken, scopes: [scope], helperBlock: null });
    assert.equal(verdict.ok, false);
    assert.equal(verdict.guard, 'parse');
    const unclosed = WEB_CONFIG.replace('  </system.webServer>', '    <httpProtocol>\r\n  </system.webServer>');
    assert.equal(runGuards({ filePath: 'Web.config', language: 'config', original: WEB_CONFIG, fixed: unclosed, scopes: [scope], helperBlock: null }).ok, false);
  });
});

describe('the same protections in the application\'s C# code', () => {
  test('the MVC version header is switched off as the first line of Application_Start', () => {
    const { fixed } = fix(ctx(GLOBAL, 'code-mvc-version-header', '', undefined, 'cs'));
    assert.match(fixed, /protected void Application_Start\(\)\n        \{\n            System\.Web\.Mvc\.MvcHandler\.DisableMvcResponseHeader = true;\n            AreaRegistration\.RegisterAllAreas\(\);/);
    assert.equal(engine.propose(ctx(fixed, 'code-mvc-version-header', '', undefined, 'cs')).kind, 'no_safe_fix', 'not added twice');
  });

  test('the Server header is removed in a new Application_PreSendRequestHeaders; the commented one is ignored', () => {
    const { fixed } = fix(ctx(GLOBAL, 'code-server-header', '', undefined, 'cs'));
    assert.ok(fixed.includes('        // protected void Application_PreSendRequestHeaders'), 'the comment is untouched');
    assert.match(fixed, /\n        protected void Application_PreSendRequestHeaders\(object sender, System\.EventArgs e\)\n        \{\n            System\.Web\.HttpContext\.Current\?\.Response\.Headers\.Remove\("Server"\);\n        \}\n    \}\n\}/);
    assert.equal(engine.propose(ctx(fixed, 'code-server-header', '', undefined, 'cs')).kind, 'no_safe_fix', 'not added twice');
  });

  test('Web API CORS for "*" is narrowed to the named origins, and refused without them', () => {
    const code = 'public static class WebApiConfig {\n  public static void Register(HttpConfiguration config) {\n    config.EnableCors(new EnableCorsAttribute("*", "*", "*"));\n  }\n}\n';
    assert.equal(engine.propose(ctx(code, 'code-cors-any-origin', '', undefined, 'cs')).kind, 'no_safe_fix');
    const { fixed } = fix(ctx(code, 'code-cors-any-origin', '', { corsOrigins: 'https://a.example.org, https://b.example.org' }, 'cs'));
    assert.ok(fixed.includes('new EnableCorsAttribute("https://a.example.org,https://b.example.org", "*", "*")'));
  });
});

/**
 * web.config fixes (Remediate search, 4 Oct 2026): each strategy changes one attribute value on the
 * flagged element, refuses anything else, and the config parse guard rejects a change to the markup.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ScopedFixEngine, createDefaultRegistry, runGuards, type FixContext, type VulnClass } from '../src/scoped';
import { CONFIG_STRATEGIES } from '../src/scoped/strategies/config';

const engine = new ScopedFixEngine(createDefaultRegistry());

/** A context whose scope is the first start tag matching `tag`, and whose match is `attribute`'s value. */
function ctxFor(content: string, tag: RegExp, attribute: string, vulnClass: VulnClass): FixContext {
  const m = tag.exec(content);
  assert.ok(m, `${tag} not found`);
  const attr = new RegExp(`${attribute}\\s*=\\s*"([^"]*)"`, 'i').exec(m[0]);
  assert.ok(attr, `${attribute} not found`);
  const valueStart = m.index + attr.index + attr[0].length - 1 - attr[1].length;
  const line = content.slice(0, m.index).split('\n').length;
  return {
    filePath: 'web.config',
    language: 'config',
    content,
    scope: { start: m.index, end: m.index + m[0].length, startLine: line, endLine: line },
    vulnClass,
    match: { start: valueStart, end: valueStart + attr[1].length },
    project: { npmDependencies: new Set() },
  };
}

const apply = (content: string, edits: Array<{ start: number; end: number; text: string }>) =>
  [...edits].sort((a, b) => b.start - a.start).reduce((text, e) => text.slice(0, e.start) + e.text + text.slice(e.end), content);

const XML = [
  '<?xml version="1.0"?>',
  '<configuration>',
  '  <system.web>',
  '    <compilation debug="true" targetFramework="4.8" />',
  '    <customErrors mode="Off" />',
  '    <httpCookies httpOnlyCookies="false" requireSSL="false" />',
  '    <authentication mode="Forms">',
  '      <forms protection="None" requireSSL="false" />',
  '    </authentication>',
  '    <machineKey validation="SHA1" />',
  '    <trace enabled="true" localOnly="false" />',
  '  </system.web>',
  '  <system.webServer>',
  '    <directoryBrowse enabled="true" />',
  '  </system.webServer>',
  '</configuration>',
  '',
].join('\n');

const CASES: Array<{ vulnClass: VulnClass; tag: RegExp; attribute: string; before: string; after: string }> = [
  { vulnClass: 'config-compilation-debug', tag: /<compilation\b[^>]*>/, attribute: 'debug', before: 'debug="true"', after: 'debug="false"' },
  { vulnClass: 'config-custom-errors', tag: /<customErrors\b[^>]*>/, attribute: 'mode', before: 'mode="Off"', after: 'mode="RemoteOnly"' },
  { vulnClass: 'config-cookie-httponly', tag: /<httpCookies\b[^>]*>/, attribute: 'httpOnlyCookies', before: 'httpOnlyCookies="false"', after: 'httpOnlyCookies="true"' },
  { vulnClass: 'config-cookie-secure', tag: /<forms\b[^>]*>/, attribute: 'requireSSL', before: 'protection="None" requireSSL="false"', after: 'protection="None" requireSSL="true"' },
  { vulnClass: 'config-forms-protection', tag: /<forms\b[^>]*>/, attribute: 'protection', before: 'protection="None"', after: 'protection="All"' },
  { vulnClass: 'config-machinekey-validation', tag: /<machineKey\b[^>]*>/, attribute: 'validation', before: 'validation="SHA1"', after: 'validation="HMACSHA256"' },
  { vulnClass: 'config-trace', tag: /<trace\b[^>]*>/, attribute: 'enabled', before: 'trace enabled="true"', after: 'trace enabled="false"' },
  { vulnClass: 'config-directory-browse', tag: /<directoryBrowse\b[^>]*>/, attribute: 'enabled', before: 'directoryBrowse enabled="true"', after: 'directoryBrowse enabled="false"' },
];

describe('web.config fixes', () => {
  for (const c of CASES) {
    test(`${c.vulnClass}: changes only that value, and passes the guards`, () => {
      const ctx = ctxFor(XML, c.tag, c.attribute, c.vulnClass);
      const result = engine.propose(ctx);
      assert.equal(result.kind, 'fix', result.kind === 'no_safe_fix' ? result.reason : '');
      if (result.kind !== 'fix') return;
      const fixed = apply(XML, result.proposal.edits);
      assert.ok(fixed.includes(c.after), fixed);
      assert.ok(!fixed.includes(c.before) || c.before === c.after);
      // Exactly one line differs, the flagged one.
      const changed = XML.split('\n').filter((line, i) => line !== fixed.split('\n')[i]);
      assert.equal(changed.length, 1);
      assert.deepEqual(runGuards({ filePath: 'web.config', language: 'config', original: XML, fixed, scopes: [ctx.scope], helperBlock: null }), { ok: true, guard: 'all' });
    });
  }

  test('a value that is already safe is left alone, with the reason', () => {
    const safe = XML.replace('debug="true"', 'debug="false"');
    const result = engine.propose(ctxFor(safe, /<compilation\b[^>]*>/, 'debug', 'config-compilation-debug'));
    assert.equal(result.kind, 'no_safe_fix');
    assert.match(result.kind === 'no_safe_fix' ? result.reason : '', /not the weak setting|No automatic fix/);
  });

  test('a scope that is not the right element is refused', () => {
    // Pretend the debug finding points at the customErrors tag.
    const ctx = ctxFor(XML, /<customErrors\b[^>]*>/, 'mode', 'config-compilation-debug');
    assert.equal(engine.propose(ctx).kind, 'no_safe_fix');
  });

  test('the parse guard rejects a change to the XML markup itself', () => {
    const broken = XML.replace('<customErrors mode="Off" />', '<customErrors mode="Off />');
    const verdict = runGuards({ filePath: 'web.config', language: 'config', original: XML, fixed: broken, scopes: [{ start: 0, end: XML.length, startLine: 1, endLine: 17 }], helperBlock: null });
    assert.equal(verdict.ok, false);
    assert.equal(verdict.guard, 'parse');
  });

  test('every config strategy has its own id and only applies to config files', () => {
    const ids = CONFIG_STRATEGIES.map((s) => s.id);
    assert.equal(new Set(ids).size, ids.length);
    const ctx = ctxFor(XML, /<compilation\b[^>]*>/, 'debug', 'config-compilation-debug');
    for (const s of CONFIG_STRATEGIES) assert.equal(s.appliesTo({ ...ctx, language: 'cs' }), false, s.id);
  });
});

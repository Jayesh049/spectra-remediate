/**
 * Fixing web.config findings end to end (Remediate search, 4 Oct 2026), on the DotNetSecurityLab's
 * Vulnerable/web.config: the analyzer's finding is located in the file, the fix engine changes that
 * one setting, and the analyzer run again no longer reports it, while every other finding stays and
 * the file is still well-formed XML.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { SaxesParser } from 'saxes';
import { ScopedFixEngine, composeFile, createDefaultRegistry, runGuards, type ScopedProposal } from '@aisecurity/fix-adapters';
import { AnalyzerRegistry } from '../src/analyzers/registry';
import { DotNetConfigAnalyzer } from '../src/analyzers/dotnetConfig';
import { configTarget } from '../src/services/remediation/configTarget';
import { CONFIG_FIX_CLASSES } from '../src/services/remediation/search/fixability';

const repo = path.resolve(__dirname, '../../..');
const FILE = 'Vulnerable/web.config';
const original = fs.readFileSync(path.join(repo, 'labs/DotNetSecurityLab/Vulnerable/web.config'), 'utf8');
const engine = new ScopedFixEngine(createDefaultRegistry());

/** What the analyzer reports for one web.config, as setting key -> line. */
async function findings(content: string): Promise<Map<string, number>> {
  const registry = new AnalyzerRegistry().register(new DotNetConfigAnalyzer());
  const run = await registry.run({ tenantId: 't', projectId: 'p', files: { [FILE]: content }, rawFindings: [] });
  return new Map(run.detections.map((d) => [d.ruleId.replace('aise.dotnet.config.', ''), d.where.startLine ?? 0]));
}

function wellFormed(xml: string): boolean {
  const parser = new SaxesParser({ xmlns: false });
  try {
    parser.write(xml).close();
    return true;
  } catch {
    return false;
  }
}

describe('web.config findings, fixed and checked again', () => {
  test('the lab file has every setting the fixes cover, plus the two left to a person', async () => {
    const before = await findings(original);
    for (const key of Object.keys(CONFIG_FIX_CLASSES)) assert.ok(before.has(key), `${key} is reported`);
    assert.ok(before.has('connectionStrings'));
    assert.ok(before.has('requestLimits.maxAllowedContentLength'));
    assert.equal(wellFormed(original), true);
  });

  for (const key of Object.keys(CONFIG_FIX_CLASSES)) {
    test(`${key}: the fix removes exactly that finding`, async () => {
      const before = await findings(original);
      const target = configTarget(FILE, original, key, before.get(key)!);
      assert.equal(target.ok, true, target.ok ? '' : target.reason);
      if (!target.ok) return;
      const result = engine.propose(target.context);
      assert.equal(result.kind, 'fix', result.kind === 'no_safe_fix' ? result.reason : '');
      if (result.kind !== 'fix') return;

      const composed = composeFile({ language: 'config', original, proposals: [{ findingId: key, scope: target.context.scope, proposal: result.proposal }] });
      assert.equal(composed.ok, true);
      if (!composed.ok) return;
      assert.equal(runGuards({ filePath: FILE, language: 'config', original, fixed: composed.fixed, scopes: [target.context.scope], helperBlock: composed.helperBlock }).ok, true);
      assert.equal(wellFormed(composed.fixed), true, 'still well-formed XML');

      const after = await findings(composed.fixed);
      assert.equal(after.has(key), false, `${key} is no longer reported`);
      assert.deepEqual([...after.keys()].sort(), [...before.keys()].filter((k) => k !== key).sort(), 'every other finding is still there');
    });
  }

  test('all eight together leave only the two settings a person must decide', async () => {
    const before = await findings(original);
    const proposals: ScopedProposal[] = [];
    for (const key of Object.keys(CONFIG_FIX_CLASSES)) {
      const target = configTarget(FILE, original, key, before.get(key)!);
      assert.ok(target.ok);
      if (!target.ok) continue;
      const result = engine.propose(target.context);
      assert.equal(result.kind, 'fix');
      if (result.kind === 'fix') proposals.push({ findingId: key, scope: target.context.scope, proposal: result.proposal });
    }
    const composed = composeFile({ language: 'config', original, proposals });
    assert.equal(composed.ok, true, composed.ok ? '' : composed.reason);
    if (!composed.ok) return;
    assert.equal(wellFormed(composed.fixed), true);
    assert.deepEqual([...(await findings(composed.fixed)).keys()].sort(), ['connectionStrings', 'requestLimits.maxAllowedContentLength']);
  });

  test('requireSSL on two elements: the one nearest the finding is the one fixed', () => {
    const formsLine = original.split('\n').findIndex((l) => l.includes('<forms')) + 1;
    const cookiesLine = original.split('\n').findIndex((l) => l.includes('<httpCookies')) + 1;
    const nearForms = configTarget(FILE, original, 'cookies.requireSSL', formsLine);
    const nearCookies = configTarget(FILE, original, 'cookies.requireSSL', cookiesLine);
    assert.ok(nearForms.ok && nearCookies.ok);
    if (!nearForms.ok || !nearCookies.ok) return;
    assert.equal(nearForms.context.scope.startLine, formsLine);
    assert.equal(nearCookies.context.scope.startLine, cookiesLine);
  });

  test('a setting with no fix pattern, or one no longer in the file, is said plainly', () => {
    const conn = configTarget(FILE, original, 'connectionStrings', 23);
    assert.equal(conn.ok, false);
    assert.match(conn.ok ? '' : conn.reason, /no fix pattern/i);
    const gone = configTarget(FILE, original.replace(/<trace[^>]*>/, ''), 'trace.enabled', 6);
    assert.equal(gone.ok, false);
    assert.match(gone.ok ? '' : gone.reason, /no longer in/);
  });
});

/**
 * Static proof of a fix (Remediate search, 4 Oct 2026). A real fix passes; a fake one never does:
 * a change that leaves the weakness in place, one that trades it for another, and a configuration
 * change that breaks the XML are each refused, with the reason.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { ScopedFixEngine, composeFile, createDefaultRegistry, runGuards, type FixContext } from '@aisecurity/fix-adapters';
import { detectVulnerabilities } from '../src/services/remediation/detector';
import { proofBaseline, proveStatically, type ProofTarget } from '../src/services/remediation/fixProof';
import { configTarget } from '../src/services/remediation/configTarget';

const repo = path.resolve(__dirname, '../../..');
const engine = new ScopedFixEngine(createDefaultRegistry());

function readTree(dir: string, base = dir, out: Record<string, string> = {}): Record<string, string> {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name !== 'node_modules') readTree(full, base, out);
    } else out[path.relative(base, full).replace(/\\/g, '/')] = fs.readFileSync(full, 'utf8');
  }
  return out;
}

const mern = readTree(path.join(repo, 'samples', 'vulnerable-mern'));
const baseline = proofBaseline(mern);
const findings = detectVulnerabilities(mern);
const nosql = findings.find((f) => f.vulnClass === 'nosql-operator-injection')!;

function contextOf(f: typeof nosql, files: Record<string, string>): FixContext {
  const deps = new Set<string>();
  for (const [p, content] of Object.entries(files)) if (p.endsWith('package.json')) for (const d of Object.keys(JSON.parse(content).dependencies ?? {})) deps.add(d);
  return { filePath: f.file, language: f.language, content: files[f.file], scope: f.scope, vulnClass: f.vulnClass, match: f.match, project: { npmDependencies: deps } };
}

const targetOf = (f: typeof nosql): ProofTarget => ({ kind: 'code', vulnClass: f.vulnClass, cwe: [Number(f.cweId.replace('CWE-', ''))], startLine: f.scope.startLine, endLine: f.scope.endLine });
const status = (proof: Awaited<ReturnType<typeof proveStatically>>, check: string) => proof.checks.find((c) => c.check === check)?.status;

describe('static proof of a code fix', () => {
  test('the sample has the NoSQL injection the tests rely on', () => {
    assert.ok(nosql, 'a NoSQL operator injection in vulnerable-mern');
  });

  test('a real fix passes: the detector and the rule scan no longer see it, and nothing is new', async () => {
    const ctx = contextOf(nosql, mern);
    const result = engine.propose(ctx);
    assert.equal(result.kind, 'fix');
    if (result.kind !== 'fix') return;
    const composed = composeFile({ language: ctx.language, original: ctx.content, proposals: [{ findingId: 'n', scope: ctx.scope, proposal: result.proposal }] });
    assert.ok(composed.ok);
    if (!composed.ok) return;
    const guards = runGuards({ filePath: ctx.filePath, language: ctx.language, original: ctx.content, fixed: composed.fixed, scopes: [ctx.scope], helperBlock: composed.helperBlock });
    const proof = await proveStatically({ files: mern, baseline, file: nosql.file, fixed: composed.fixed, target: targetOf(nosql), guards });
    assert.equal(proof.passed, true, JSON.stringify(proof.checks, null, 1));
    assert.equal(status(proof, 'detector'), 'passed');
    assert.equal(status(proof, 'nothing-new'), 'passed');
    assert.notEqual(status(proof, 'rule-scan'), 'failed');
  });

  test('a fake fix that leaves the weakness in place is refused', async () => {
    const content = mern[nosql.file];
    // A comment added inside the statement: the code looks touched, the query is just as open.
    const fake = content.slice(0, nosql.match.start) + '/* sanitised */ ' + content.slice(nosql.match.start);
    const proof = await proveStatically({ files: mern, baseline, file: nosql.file, fixed: fake, target: targetOf(nosql), guards: { ok: true, guard: 'all' } });
    assert.equal(proof.passed, false);
    assert.equal(status(proof, 'detector'), 'failed');
  });

  test('a fix that trades the weakness for another is refused by "nothing new"', async () => {
    const ctx = contextOf(nosql, mern);
    const result = engine.propose(ctx);
    assert.equal(result.kind, 'fix');
    if (result.kind !== 'fix') return;
    const composed = composeFile({ language: ctx.language, original: ctx.content, proposals: [{ findingId: 'n', scope: ctx.scope, proposal: result.proposal }] });
    assert.ok(composed.ok);
    if (!composed.ok) return;
    const worse = `${composed.fixed}\napp.get('/run', (req, res) => { require('child_process').exec(req.query.cmd); res.end(); });\n`;
    const proof = await proveStatically({ files: mern, baseline, file: nosql.file, fixed: worse, target: targetOf(nosql), guards: { ok: true, guard: 'all' } });
    assert.equal(proof.passed, false);
    assert.equal(status(proof, 'nothing-new'), 'failed');
    assert.match(proof.checks.find((c) => c.check === 'nothing-new')!.detail, /new finding/);
  });

  test("a refusal from the fix engine's guards is a failed proof, whatever else passes", async () => {
    const proof = await proveStatically({ files: mern, baseline, file: nosql.file, fixed: mern[nosql.file], target: targetOf(nosql), guards: { ok: false, guard: 'scope', reason: 'edited outside the flagged statement' } });
    assert.equal(proof.passed, false);
    assert.equal(status(proof, 'guards'), 'failed');
  });
});

describe('static proof of a configuration fix', () => {
  const FILE = 'Vulnerable/web.config';
  const config = fs.readFileSync(path.join(repo, 'labs/DotNetSecurityLab/Vulnerable/web.config'), 'utf8');
  const files = { [FILE]: config };
  const configBaseline = proofBaseline(files);

  test('a real setting fix passes, with well-formed XML and the analyzer silent on that setting', async () => {
    const target = configTarget(FILE, config, 'compilation.debug', 4);
    assert.ok(target.ok);
    if (!target.ok) return;
    const result = engine.propose(target.context);
    assert.equal(result.kind, 'fix');
    if (result.kind !== 'fix') return;
    const composed = composeFile({ language: 'config', original: config, proposals: [{ findingId: 'c', scope: target.context.scope, proposal: result.proposal }] });
    assert.ok(composed.ok);
    if (!composed.ok) return;
    const guards = runGuards({ filePath: FILE, language: 'config', original: config, fixed: composed.fixed, scopes: [target.context.scope], helperBlock: composed.helperBlock });
    const proof = await proveStatically({ files, baseline: configBaseline, file: FILE, fixed: composed.fixed, target: { kind: 'config', key: 'compilation.debug', cwe: [489] }, guards });
    assert.equal(proof.passed, true, JSON.stringify(proof.checks, null, 1));
    assert.deepEqual([status(proof, 'well-formed'), status(proof, 'config-analyzer'), status(proof, 'nothing-new')], ['passed', 'passed', 'passed']);
  });

  test('a change that breaks the XML is refused, even though the setting looks fixed', async () => {
    const broken = config.replace('<compilation debug="true"', '<compilation debug="false"').replace('</system.web>', '</system.webb>');
    const proof = await proveStatically({ files, baseline: configBaseline, file: FILE, fixed: broken, target: { kind: 'config', key: 'compilation.debug', cwe: [489] }, guards: { ok: true, guard: 'all' } });
    assert.equal(proof.passed, false);
    assert.equal(status(proof, 'well-formed'), 'failed');
  });

  test('fixing one setting while switching on another weak one is refused', async () => {
    // Debug fixed, but tracing (off before) switched on in the same change.
    const worse = config.replace('<compilation debug="true"', '<compilation debug="false"');
    const tracingWasOff = worse.replace('<trace enabled="true"', '<trace enabled="false"');
    const before = { [FILE]: tracingWasOff.replace('<compilation debug="false"', '<compilation debug="true"') };
    const fixed = tracingWasOff.replace('<trace enabled="false"', '<trace enabled="true"');
    const proof = await proveStatically({ files: before, baseline: proofBaseline(before), file: FILE, fixed, target: { kind: 'config', key: 'compilation.debug', cwe: [489] }, guards: { ok: true, guard: 'all' } });
    assert.equal(status(proof, 'config-analyzer'), 'passed', 'debug itself is fixed');
    assert.equal(status(proof, 'nothing-new'), 'failed');
    assert.match(proof.checks.find((c) => c.check === 'nothing-new')!.detail, /trace\.enabled/);
    assert.equal(proof.passed, false);
  });
});

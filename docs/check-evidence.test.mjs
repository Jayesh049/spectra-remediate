// Offline checks for user-facing claims. Never execute the commands being documented.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
const json = path => JSON.parse(read(path));
const readme = read('README.md');
const guide = read('docs/evidence.md');

function resultCell(markdown, label) {
  const rows = markdown.split('\n')
    .filter(line => line.startsWith('|'))
    .map(line => line.split('|').map(cell => cell.trim()))
    .filter(cells => cells[1] === label);
  assert.equal(rows.length, 1, 'Expected exactly one table row for ' + label);
  return rows[0][2];
}

test('each README stage uses its own recorded denominator', () => {
  const report = json('benchmarks/out/fix-accuracy.json');
  const { detection, remediation, honestyShamRejection } = report.funnel;
  const { found, labelled } = detection;
  const { applicable, staticProofPassed } = remediation;
  const { tried, wronglyAccepted } = honestyShamRejection;

  assert.ok(readme.includes(report.generatedAt.slice(0, 10)), 'Check the benchmark date');
  const stages = [
    ['Labelled findings detected', found, labelled],
    ['Findings with a supported adapter', applicable, found],
    ['Eligible changes that passed static checks', staticProofPassed, applicable],
    ['Comment-only controls rejected', tried - wronglyAccepted, tried],
  ];
  for (const [label, count, total] of stages) {
    assert.equal(resultCell(readme, label), count + '/' + total, label);
  }
});

test('the evidence guide distinguishes unavailable adapters and static refusals', () => {
  const { remediation } = json('benchmarks/out/fix-accuracy.json').funnel;
  const { applicable, noPatternOrUnsupported, staticProofPassed, refused } = remediation;
  assert.equal(applicable - staticProofPassed, refused.length);
  assert.equal(resultCell(guide, 'Adapter available'),
    applicable + ' eligible for an edit, ' + noPatternOrUnsupported + ' unsupported');
  const checks = resultCell(guide, 'Static checks passed (`proveStatically`)');
  assert.ok(checks.startsWith(staticProofPassed + ' of ' + applicable + ' '), checks);
});

test('timings preserve the run count, percentile and transport boundary', () => {
  const { iterations, machine, stages } = json('benchmarks/out/time-to-fix.json');
  const { medianMs, p90Ms } = stages.endToEnd;
  const summary = readme.split('\n').find(line => line.includes('ms median'));
  assert.ok(summary, 'Missing timing summary');
  assert.match(machine.githubClient, /fake GitHub/i, 'Revisit measurement assumptions');
  for (const phrase of [medianMs + ' ms median', p90Ms + ' ms p90', iterations + ' runs',
    'GitHub transport was simulated']) {
    assert.ok(summary.includes(phrase), 'Expected timing context: ' + phrase);
  }
});

test('documented npm scripts exist in the selected workspace', () => {
  const root = json('package.json');
  const api = json('apps/api/package.json');
  const packages = new Map([[undefined, root], [api.name, api]]);
  const commands = [...readme.matchAll(/\bnpm run ([\w:.-]+)(?: -w ([\w@/.-]+))?/g)];
  assert.ok(commands.length > 0, 'Expected setup instructions');
  for (const [command, script, workspace] of commands) {
    const pkg = packages.get(workspace);
    assert.ok(pkg, 'Unknown workspace: ' + workspace);
    assert.ok(Object.hasOwn(pkg.scripts, script), 'Unknown script: ' + command);
  }
});

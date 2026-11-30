/**
 * Reachability in the risk engine and the source reader (Phase 2, WP-2.3, T-P2-RSK-01..06).
 *
 * The rule under test: a stored answer counts only with ALG_REACH_ENABLED on. With it off, every
 * dependency stays "unknown" exactly as before, so no current score moves. With it on, the answer is the
 * engine's reach input, and every reason says only what the analysis showed.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import { loadRiskConfig } from '../src/services/risk/config';
import { assessFinding, projectExposureOf, reachNote, type FindingFacts, type ReachFact, type ThreatIntel } from '../src/services/risk/inputs';
import { projectSource, readSourceFile } from '../src/services/reach/read';

const base = loadRiskConfig();
const WEB = projectExposureOf(['src/routes/users.js', 'src/routes/orders.js', 'lib/util.js'], 0);
const NO_INTEL: ThreatIntel = { advisories: new Map(), epss: new Map(), kev: new Map() };
const ON = { ...base, reachEnabled: true };
const OFF = { ...base, reachEnabled: false };

function dependency(reach: ReachFact | null): FindingFacts {
  return {
    id: 'f-dep',
    projectId: 'p1',
    kind: 'dependency',
    ruleId: 'aise.dependency.known-vulnerability',
    severity: 'high',
    confidence: 'high',
    cwe: [1395],
    path: 'requirements.txt',
    extra: { advisoryId: 'GHSA-test', aliases: [], cvss: 7.5, malicious: false },
    inHistoryOnly: null,
    declaredRoute: false,
    evidenceCves: [],
    probed: false,
    criticality: 2,
    reach,
  };
}

const REACHABLE: ReachFact = {
  status: 'reachable',
  path: ['app.views.import_config', 'yaml.load'],
  locations: [
    { qualname: 'app.views.import_config', path: 'app/views.py', line: 7 },
    { qualname: 'yaml.load', path: null, line: null },
  ],
  approximate: false,
  note: '',
};

describe('T-P2-RSK reachability in the risk engine', () => {
  test('RSK-01 flag off: a stored answer is ignored, and the dependency stays unknown as before', () => {
    const r = assessFinding(dependency({ ...REACHABLE, status: 'not_reachable', path: [] }), NO_INTEL, WEB, OFF);
    assert.equal(r.inputs.reach, 'unknown');
    assert.ok(r.notes.some((n) => n.startsWith('Reach unknown:')));
  });

  test('RSK-02 flag on, reachable: the path is in the reason, with a clickable-ready hop list', () => {
    const r = assessFinding(dependency(REACHABLE), NO_INTEL, WEB, ON);
    assert.equal(r.inputs.reach, 'reachable');
    assert.ok(r.notes.includes('Reachable: app.views.import_config -> yaml.load.'));
  });

  test('RSK-03 flag on, not reachable: it scores lower than unknown, and says why', () => {
    const unknown = assessFinding(dependency(null), NO_INTEL, WEB, ON);
    const notReachable = assessFinding(dependency({ ...REACHABLE, status: 'not_reachable', path: [], locations: [] }), NO_INTEL, WEB, ON);
    assert.equal(notReachable.inputs.reach, 'not_reachable');
    assert.ok(notReachable.score < unknown.score, `${notReachable.score} < ${unknown.score}`);
    assert.ok(notReachable.reasons.includes('vulnerable code is not reachable from any entry point'));
  });

  test('RSK-04 reachable scores higher than unknown, which scores higher than not reachable', () => {
    const reachable = assessFinding(dependency(REACHABLE), NO_INTEL, WEB, ON).score;
    const unknown = assessFinding(dependency({ ...REACHABLE, status: 'unknown', path: [], note: 'dynamic code' }), NO_INTEL, WEB, ON).score;
    const notReachable = assessFinding(dependency({ ...REACHABLE, status: 'not_reachable', path: [] }), NO_INTEL, WEB, ON).score;
    assert.ok(reachable > unknown && unknown > notReachable, `${reachable} > ${unknown} > ${notReachable}`);
  });

  test('RSK-05 flag on, no answer yet: unknown, and the note says the analysis has not run', () => {
    const r = assessFinding(dependency(null), NO_INTEL, WEB, ON);
    assert.equal(r.inputs.reach, 'unknown');
    assert.ok(r.notes.includes('Reach unknown: no symbol data for this advisory yet.'));
  });

  test('RSK-06 an approximate path says so, and first-party findings are unaffected by the answer', () => {
    const approx = assessFinding(dependency({ ...REACHABLE, approximate: true }), NO_INTEL, WEB, ON);
    assert.ok(approx.notes.some((n) => n.includes('approximate: a method was matched by its name')));

    const sast: FindingFacts = { ...dependency(null), kind: 'sast', ruleId: 'aise.js.sqli', cwe: [89], path: 'src/routes/users.js', extra: {} };
    assert.equal(assessFinding({ ...sast, reach: REACHABLE }, NO_INTEL, WEB, ON).inputs.reach, 'n/a');
  });

  test('reachNote says only what the analysis showed for each status', () => {
    assert.equal(reachNote(REACHABLE), 'Reachable: app.views.import_config -> yaml.load.');
    assert.equal(reachNote({ ...REACHABLE, status: 'not_reachable', path: [] }), 'Not reachable: no entry point found by the analysis calls the vulnerable functions.');
    assert.equal(reachNote({ ...REACHABLE, status: 'unknown', path: [], note: 'dynamic code near the package' }), 'Reach unknown: dynamic code near the package.');
    assert.equal(reachNote({ ...REACHABLE, status: 'unknown', path: [], note: '' }), 'Reach unknown: the analysis could not decide.');
  });
});

describe('T-P2-RSK the source of a hop, read as plain text', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'reach-src-'));
  fs.mkdirSync(path.join(root, 'app'), { recursive: true });
  fs.writeFileSync(path.join(root, 'app', 'views.py'), 'import yaml\n<script>x</script>\n');
  fs.writeFileSync(path.join(root, '.env'), 'SECRET=1\n');
  fs.writeFileSync(path.join(root, 'notes.md'), '# notes\n');
  fs.writeFileSync(path.join(root, 'big.py'), 'x'.repeat(1_000_001));
  const outside = path.join(os.tmpdir(), `reach-outside-${process.pid}.py`);
  fs.writeFileSync(outside, 'SECRET = 2\n');

  test('RSK-07 a Python file in the project is returned as text, untouched', () => {
    const r = readSourceFile(root, 'app/views.py');
    assert.equal(r.ok, true);
    if (r.ok) assert.equal(r.text, 'import yaml\n<script>x</script>\n');
  });

  test('RSK-07 paths that leave the project, and files that are not Python, are refused', () => {
    for (const bad of ['../reach-outside-' + process.pid + '.py', '/etc/passwd', 'C:/x.py', '.env', 'notes.md', 'app\\views.py']) {
      const r = readSourceFile(root, bad);
      assert.equal(r.ok, false, bad);
    }
  });

  test('RSK-07 a file over the size limit and a missing file are refused with the right status', () => {
    const big = readSourceFile(root, 'big.py');
    assert.equal(big.ok === false && big.status, 413);
    const missing = readSourceFile(root, 'app/missing.py');
    assert.equal(missing.ok === false && missing.status, 404);
  });

  test('RSK-07 with the flag off, the project source endpoint serves nothing, before it looks at the database', async () => {
    const before = process.env.ALG_REACH_ENABLED;
    delete process.env.ALG_REACH_ENABLED;
    try {
      const r = await projectSource('00000000-0000-0000-0000-000000000000', '00000000-0000-0000-0000-000000000001', 'app/views.py');
      assert.equal(r.ok === false && r.status, 404);
    } finally {
      if (before !== undefined) process.env.ALG_REACH_ENABLED = before;
    }
  });

  test('RSK-07 a symlink that points outside the project is refused', (t) => {
    try {
      fs.symlinkSync(outside, path.join(root, 'link.py'));
    } catch {
      t.skip('symlinks are not permitted on this machine');
      return;
    }
    const r = readSourceFile(root, 'link.py');
    assert.equal(r.ok === false && r.status, 422);
  });
});

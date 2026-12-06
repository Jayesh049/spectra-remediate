/**
 * Phase 3 eng discovery recall on a labelled multi-framework fixture set.
 * Gate: recall ≥ 0.9. Does not claim live 5k-eps soak or partner collector validation.
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '../..');
const fixtures = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures.json'), 'utf8'));
const threshold = typeof fixtures.threshold === 'number' ? fixtures.threshold : 0.9;
const expected = fixtures.expected;
const files = fixtures.files;

if (!Array.isArray(expected) || expected.length < 10) {
  console.error('discovery fixtures need ≥10 expected routes');
  process.exit(1);
}

const mlRoot = path.join(root, 'apps', 'ml-python');
const venvPy = path.join(
  mlRoot,
  '.venv',
  process.platform === 'win32' ? 'Scripts' : 'bin',
  process.platform === 'win32' ? 'python.exe' : 'python',
);
const py = fs.existsSync(venvPy) ? venvPy : 'python';

const script = `
import json, sys
from spectra_analysis.routes import discover_routes
files = json.loads(sys.stdin.read())
rows = discover_routes(files)
print(json.dumps(rows))
`;

const child = spawnSync(py, ['-c', script], {
  cwd: mlRoot,
  encoding: 'utf8',
  input: JSON.stringify(files),
  env: { ...process.env, PYTHONIOENCODING: 'utf-8' },
});

if (child.status !== 0) {
  console.error('discover_routes failed:', child.stderr || child.stdout);
  process.exit(1);
}

let found;
try {
  found = JSON.parse((child.stdout || '').trim());
} catch (e) {
  console.error('discover_routes JSON parse failed', e, child.stdout);
  process.exit(1);
}

function key(r) {
  return `${String(r.framework).toLowerCase()}|${String(r.method).toUpperCase()}|${r.path}`;
}

const foundKeys = new Set(found.map(key));
const hits = [];
const misses = [];
for (const exp of expected) {
  const k = key(exp);
  if (foundKeys.has(k)) hits.push(k);
  else misses.push(k);
}
const recall = hits.length / expected.length;
const report = {
  id: fixtures.id,
  expected: expected.length,
  found: found.length,
  hits: hits.length,
  misses,
  recall,
  threshold,
  exitClaim: recall >= threshold,
  note: 'Labelled eng fixture recall only — not live traffic match or 5k-eps soak.',
};

console.log(JSON.stringify(report, null, 2));
if (!report.exitClaim) {
  console.error(`discovery eval failed: recall ${recall} < ${threshold}`);
  process.exit(1);
}
console.log('Phase 3 discovery labelled recall ok');

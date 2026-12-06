/**
 * Spawn Python export_dual_packets.py to refresh on-disk REA packets.
 */
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const venvPy = path.join(repoRoot, 'apps/ml-python/.venv/Scripts/python.exe');
const py = process.env.SPECTRA_PYTHON || (fs.existsSync(venvPy) ? venvPy : 'python');

const r = spawnSync(py, ['benchmarks/reach/export_dual_packets.py'], {
  cwd: repoRoot,
  encoding: 'utf8',
  shell: process.platform === 'win32',
});
if (r.stdout) process.stdout.write(r.stdout);
if (r.stderr) process.stderr.write(r.stderr);
process.exit(r.status ?? 1);

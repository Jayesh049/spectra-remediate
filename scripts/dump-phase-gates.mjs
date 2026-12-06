/**
 * Runner for dump-phase-gates.ts (tsx). Never flips badges.
 */
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const r = spawnSync(
  process.execPath,
  ['--import', 'tsx', path.join(root, 'scripts/dump-phase-gates.ts')],
  { cwd: root, encoding: 'utf8' },
);
if (r.status !== 0) {
  console.error(r.stderr || r.stdout || 'dump-phase-gates failed');
  process.exit(r.status || 1);
}
process.stdout.write((r.stdout || '').trim() + '\n');

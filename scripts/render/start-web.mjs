/**
 * Start the Next console on Render's PORT (or 3000 locally).
 * Invoked as: node scripts/render/start-web.mjs
 *
 * npm workspaces may hoist `next` to the repo root or leave it under apps/web.
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const webDir = path.join(root, 'apps', 'web');
const port = process.env.PORT || '3000';

const nextCandidates = [
  path.join(webDir, 'node_modules', 'next', 'dist', 'bin', 'next'),
  path.join(root, 'node_modules', 'next', 'dist', 'bin', 'next'),
];

const nextCli = nextCandidates.find((p) => fs.existsSync(p));
if (!nextCli) {
  console.error('FATAL: next CLI not found. Looked in:');
  for (const p of nextCandidates) console.error(`  - ${p}`);
  process.exit(1);
}

console.log(`Starting Next from ${nextCli} on 0.0.0.0:${port}`);

const child = spawn(process.execPath, [nextCli, 'start', '-H', '0.0.0.0', '-p', port], {
  cwd: webDir,
  stdio: 'inherit',
  env: process.env,
});

child.on('exit', (code, signal) => {
  if (signal) process.kill(process.pid, signal);
  process.exit(code ?? 1);
});

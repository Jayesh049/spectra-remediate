/**
 * Start the Next console on Render's PORT (or 3000 locally).
 * Invoked as: node scripts/render/start-web.mjs
 */
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const port = process.env.PORT || '3000';
const nextCli = path.join(root, 'node_modules', 'next', 'dist', 'bin', 'next');

const child = spawn(process.execPath, [nextCli, 'start', '-H', '0.0.0.0', '-p', port], {
  cwd: path.join(root, 'apps', 'web'),
  stdio: 'inherit',
  env: process.env,
});

child.on('exit', (code, signal) => {
  if (signal) process.kill(process.pid, signal);
  process.exit(code ?? 1);
});

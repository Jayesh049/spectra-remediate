#!/usr/bin/env node
/**
 * Phase 8 diligence hook: corporate isolation negative + finance positive probes.
 * Exits 0 when grants and probes pass; prints JSON transcript (booleans only, no MRR).
 */
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const probeCli = path.join(repo, 'apps', 'api', 'src', 'services', 'exit', 'probeCli.ts');
const r = spawnSync('npx', ['tsx', probeCli], {
  cwd: path.join(repo, 'apps', 'api'),
  encoding: 'utf8',
  stdio: ['ignore', 'pipe', 'inherit'],
  shell: process.platform === 'win32',
});
if (r.stdout) process.stdout.write(r.stdout);
process.exit(r.status ?? 1);
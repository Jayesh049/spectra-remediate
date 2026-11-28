/**
 * Starts the real Python sidecar for a test (P1, QUARANTINE-GATE): uvicorn on a free loopback port,
 * with a token made for this run. The process is this test's own and is stopped by it.
 *
 * The interpreter is SPECTRA_PYTHON, else apps/ml-python/.venv when it exists, else `python` on
 * the PATH. It needs fastapi, uvicorn and scikit-learn (apps/ml-python/requirements.txt); CI installs
 * them before npm test.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

export function sidecarInterpreter(cwd: string): string {
  if (process.env.SPECTRA_PYTHON) return process.env.SPECTRA_PYTHON;
  const venv = path.join(cwd, '.venv', process.platform === 'win32' ? 'Scripts' : 'bin', process.platform === 'win32' ? 'python.exe' : 'python');
  return fs.existsSync(venv) ? venv : 'python';
}

export interface Sidecar {
  url: string;
  token: string;
  stop(): Promise<void>;
}

export async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as net.AddressInfo;
      server.close(() => resolve(port));
    });
  });
}

export async function startSidecar(): Promise<Sidecar> {
  const port = await freePort();
  const token = crypto.randomBytes(16).toString('hex');
  const cwd = path.resolve(process.cwd(), '../ml-python');
  const child: ChildProcess = spawn(sidecarInterpreter(cwd), ['-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', String(port), '--log-level', 'warning'], {
    cwd,
    env: { ...process.env, AI_PYTHON_TOKEN: token, PYTHONIOENCODING: 'utf-8' },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr?.on('data', (chunk) => (stderr += String(chunk)));
  const url = `http://127.0.0.1:${port}`;

  const deadline = Date.now() + 60_000;
  for (;;) {
    if (child.exitCode !== null) throw new Error(`the sidecar exited (${child.exitCode}): ${stderr.slice(-800)}`);
    try {
      const res = await fetch(`${url}/health`);
      if (res.ok) break;
    } catch {
      /* not listening yet */
    }
    if (Date.now() > deadline) {
      child.kill();
      throw new Error(`the sidecar did not start within 60 s: ${stderr.slice(-800)}`);
    }
    await new Promise((r) => setTimeout(r, 250));
  }

  return {
    url,
    token,
    stop: () =>
      new Promise<void>((resolve) => {
        if (child.exitCode !== null) return resolve();
        child.once('exit', () => resolve());
        child.kill();
      }),
  };
}

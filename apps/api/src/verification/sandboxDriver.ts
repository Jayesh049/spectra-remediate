/**
 * Build/test sandbox driver (Phase 2 Slice D, WP-2.6).
 *
 * Two stages:
 *   prepare — install deps via an internal package cache network (Verdaccio / devpi).
 *   verify  — run the build and tests with no network, read-only root, dropped capabilities.
 *
 * `SPECTRA_SANDBOX_DRIVER=fake` selects FakeSandboxDriver for local tests and Playwright.
 * `oci` selects the Docker/Podman driver (requires an engine; unit tests never call it).
 */
import { randomUUID } from 'node:crypto';

export type SandboxStage = 'prepare' | 'verify';

export type SandboxStatus = 'pending' | 'running' | 'passed' | 'failed' | 'cancelled';

export interface SandboxRequest {
  tenantId: string;
  projectId: string;
  attemptId: string;
  workDir: string;
  prepareCommand?: string;
  verifyCommand?: string;
}

export interface SandboxResult {
  stage: SandboxStage;
  status: SandboxStatus;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
}

export interface SandboxDriver {
  readonly kind: string;
  prepare(req: SandboxRequest): Promise<SandboxResult>;
  verify(req: SandboxRequest): Promise<SandboxResult>;
}

/** In-memory driver for tests and e2e: records calls, never touches Docker. */
export class FakeSandboxDriver implements SandboxDriver {
  readonly kind = 'fake';
  readonly calls: Array<{ stage: SandboxStage; req: SandboxRequest }> = [];
  failPrepare = false;
  failVerify = false;

  async prepare(req: SandboxRequest): Promise<SandboxResult> {
    this.calls.push({ stage: 'prepare', req });
    if (this.failPrepare) {
      return { stage: 'prepare', status: 'failed', exitCode: 1, stdout: '', stderr: 'fake prepare failed', durationMs: 1 };
    }
    return { stage: 'prepare', status: 'passed', exitCode: 0, stdout: 'fake prepare ok', stderr: '', durationMs: 1 };
  }

  async verify(req: SandboxRequest): Promise<SandboxResult> {
    this.calls.push({ stage: 'verify', req });
    if (this.failVerify) {
      return { stage: 'verify', status: 'failed', exitCode: 1, stdout: '', stderr: 'fake verify failed', durationMs: 2 };
    }
    return { stage: 'verify', status: 'passed', exitCode: 0, stdout: 'fake verify ok', stderr: '', durationMs: 2 };
  }
}

/**
 * Documents the OCI runtime flags SPECTRA uses in CI/production. Unit tests never invoke Docker.
 * Stage 1 (prepare): internal proxy network to Verdaccio (:4873) and devpi (:3141).
 * Stage 2 (verify): `--network=none --read-only --cap-drop=ALL` with limited tmpfs.
 */
export class OciSandboxDriver implements SandboxDriver {
  readonly kind = 'oci';

  prepareFlags(): string[] {
    return [
      '--network=spectra-pkg-cache',
      '--tmpfs=/tmp:rw,exec,nosuid,nodev',
      '--cpus=2',
      '--memory=4g',
      '--pids-limit=512',
    ];
  }

  verifyFlags(): string[] {
    return [
      '--network=none',
      '--read-only',
      '--cap-drop=ALL',
      '--tmpfs=/tmp:rw,noexec,nosuid,nodev',
      '--cpus=2',
      '--memory=4g',
      '--pids-limit=512',
    ];
  }

  async prepare(_req: SandboxRequest): Promise<SandboxResult> {
    throw new Error('OciSandboxDriver.prepare requires a container engine; use SPECTRA_SANDBOX_DRIVER=fake in tests');
  }

  async verify(_req: SandboxRequest): Promise<SandboxResult> {
    throw new Error('OciSandboxDriver.verify requires a container engine; use SPECTRA_SANDBOX_DRIVER=fake in tests');
  }
}

export function createSandboxDriver(env: NodeJS.ProcessEnv = process.env): SandboxDriver {
  const kind = (env.SPECTRA_SANDBOX_DRIVER ?? 'fake').toLowerCase();
  if (kind === 'oci' || kind === 'docker' || kind === 'podman') return new OciSandboxDriver();
  return new FakeSandboxDriver();
}

/** Helper for tests that need a unique attempt id. */
export function newAttemptId(): string {
  return randomUUID();
}

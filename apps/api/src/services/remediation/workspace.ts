import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { getArtifactsDir } from '../../db/client';
import { walkFiles } from '../stack';

export function sha256(data: string | Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * Normalise a project-relative path, or null if it could escape the project:
 * absolute paths, drive letters, `..` segments and NUL bytes are all refused.
 */
export function safeRelativePath(input: string): string | null {
  const unified = input.replace(/\\/g, '/').replace(/^(\.\/)+/, '');
  if (!unified || unified.startsWith('/') || /^[A-Za-z]:/.test(unified) || unified.includes('\0')) return null;
  const parts = unified.split('/').filter((p) => p && p !== '.');
  if (!parts.length || parts.some((p) => p === '..')) return null;
  return parts.join('/');
}

const DELIVERY_ID = /^[A-Za-z0-9_-]{8,64}$/;

/**
 * File access for one project.
 *
 * Originals under `src/` are exposed read-only: this class has no method that
 * writes there, and every delivery write is resolved and checked to land inside
 * `deliveries/<id>/`. That is how "originals are never touched" is enforced by
 * construction rather than by convention.
 */
export class ProjectWorkspace {
  readonly root: string;
  private readonly srcDir: string;
  private readonly deliveriesDir: string;

  constructor(
    readonly tenantId: string,
    readonly projectId: string,
    artifactsDir: string = getArtifactsDir()
  ) {
    this.root = path.join(artifactsDir, tenantId, projectId);
    this.srcDir = path.join(this.root, 'src');
    this.deliveriesDir = path.join(this.root, 'deliveries');
  }

  hasSource(): boolean {
    return fs.existsSync(this.srcDir);
  }

  /** Every scannable original file, keyed by project-relative path. */
  readSources(): Record<string, string> {
    return walkFiles(this.srcDir);
  }

  /** One original file, or null if the path is unsafe or missing. */
  readSource(relative: string): string | null {
    const abs = this.resolveInside(this.srcDir, relative);
    if (!abs || !fs.existsSync(abs) || !fs.statSync(abs).isFile()) return null;
    return fs.readFileSync(abs, 'utf8');
  }

  /** sha256 of every file under src/, used to prove a delivery never wrote there. */
  sourceManifest(): Record<string, string> {
    const manifest: Record<string, string> = {};
    const walk = (dir: string) => {
      if (!fs.existsSync(dir)) return;
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.isFile()) manifest[path.relative(this.srcDir, full).replace(/\\/g, '/')] = sha256(fs.readFileSync(full));
      }
    };
    walk(this.srcDir);
    return manifest;
  }

  /** Writes one fixed file to deliveries/<id>/fixed/<relative>; returns the stored relative path. */
  writeFixedFile(deliveryId: string, relative: string, content: string): string {
    const fixedDir = path.join(this.deliveryDir(deliveryId), 'fixed');
    const abs = this.resolveInside(fixedDir, relative);
    if (!abs) throw new Error(`Refusing to write outside the delivery folder: ${relative}`);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
    return safeRelativePath(relative)!;
  }

  /** Writes a top-level delivery artifact such as CHANGELOG.md. */
  writeDeliveryArtifact(deliveryId: string, name: string, content: string | Buffer): string {
    if (!/^[\w.-]+$/.test(name)) throw new Error(`Invalid artifact name: ${name}`);
    const dir = this.deliveryDir(deliveryId);
    fs.mkdirSync(dir, { recursive: true });
    const abs = path.join(dir, name);
    fs.writeFileSync(abs, content);
    return abs;
  }

  /** Absolute path of a fixed file inside a delivery, or null if unsafe or missing. */
  fixedFilePath(deliveryId: string, relative: string): string | null {
    const abs = this.resolveInside(path.join(this.deliveryDir(deliveryId), 'fixed'), relative);
    return abs && fs.existsSync(abs) ? abs : null;
  }

  /** Absolute path of a top-level delivery artifact, or null if missing. */
  deliveryArtifactPath(deliveryId: string, name: string): string | null {
    if (!/^[\w.-]+$/.test(name)) return null;
    const abs = path.join(this.deliveryDir(deliveryId), name);
    return fs.existsSync(abs) ? abs : null;
  }

  /** Artifact key relative to the artifacts root, as stored in fix_bundles. */
  artifactKey(deliveryId: string, name: string): string {
    return [this.tenantId, this.projectId, 'deliveries', deliveryId, name].join('/');
  }

  deliveryDir(deliveryId: string): string {
    if (!DELIVERY_ID.test(deliveryId)) throw new Error('Invalid delivery id');
    return path.join(this.deliveriesDir, deliveryId);
  }

  private resolveInside(base: string, relative: string): string | null {
    const safe = safeRelativePath(relative);
    if (!safe) return null;
    const abs = path.resolve(base, safe);
    return abs.startsWith(path.resolve(base) + path.sep) ? abs : null;
  }
}

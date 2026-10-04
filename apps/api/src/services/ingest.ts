import fs from 'fs';
import path from 'path';
import AdmZip from 'adm-zip';
import { nanoid } from 'nanoid';
import { exec, getArtifactsDir } from '../db/client';
import { writeAudit } from './audit';
import { safeRelativePath } from './remediation/workspace';
import { uploadLimits } from './scan/limits';
import { safeExtractZip, type ZipExtractResult } from './scan/safeExtractZip';
import { detectStack, walkFiles } from './stack';

interface IngestCommon {
  tenantId: string;
  actorUserId: string;
  name: string;
  stagingUrl?: string | null;
}

/** What unpacking an upload left out, kept beside it so every later scan can report it. */
export interface ExtractionRecord {
  vendored: string[];
  skippedReasons: Record<string, number>;
  files: number;
  members: number;
  bytes: number;
}

/**
 * A place on the artifacts disk to stream an upload into while it arrives. The same disk as the
 * projects, so moving it into place is a rename, not a copy.
 */
export function uploadStagingDir(tenantId: string): string {
  const dir = path.join(getArtifactsDir(), tenantId, '.uploads', nanoid());
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

/**
 * Saves an uploaded ZIP, already on disk, as a new project: the upload itself kept whole as
 * original.zip, and its contents unpacked into src/ by the hardened extractor (vendored and build
 * folders left out, see scan/safeExtractZip.ts). An archive refused as unsafe leaves nothing behind.
 * Shared by POST /projects/upload and the remediation workflow, so both behave identically.
 */
export async function ingestZipFile(opts: IngestCommon & { zipPath: string }): Promise<string> {
  const projectId = nanoid();
  const artifacts = getArtifactsDir();
  const projectDir = path.join(artifacts, opts.tenantId, projectId);
  const zipKey = path.join(opts.tenantId, projectId, 'original.zip');
  const zipPath = path.join(artifacts, zipKey);
  fs.mkdirSync(projectDir, { recursive: true });
  moveFile(opts.zipPath, zipPath);

  try {
    const result = await safeExtractZip(zipPath, path.join(projectDir, 'src'), uploadLimits());
    writeExtractionRecord(projectDir, {
      vendored: result.vendored,
      skippedReasons: result.skippedReasons,
      files: result.files,
      members: result.members,
      bytes: result.bytes,
    });
    await registerProject({ ...opts, projectId, zipKey, bytes: fs.statSync(zipPath).size, extraction: result });
  } catch (error) {
    removeTree(projectDir);
    throw error;
  }
  return projectId;
}

/** Saves an uploaded ZIP held in memory. For small archives and tests; uploads use ingestZipFile. */
export async function ingestZipProject(opts: IngestCommon & { buffer: Buffer }): Promise<string> {
  const staging = uploadStagingDir(opts.tenantId);
  try {
    const zipPath = path.join(staging, 'upload.zip');
    fs.writeFileSync(zipPath, opts.buffer);
    return await ingestZipFile({ ...opts, zipPath });
  } finally {
    removeTree(staging);
  }
}

/** A folder upload up to this size also gets an original.zip; past it, src/ is the original. */
const FOLDER_ARCHIVE_LIMIT_BYTES = 512 * 1024 ** 2;

/**
 * Saves an uploaded folder, already streamed file by file into `stagingDir` (paths checked, vendored
 * folders left out, see routes/remediation.ts), as a new project. An original.zip is produced when
 * the folder is small enough to zip in memory, so the project looks the same as a ZIP upload.
 */
export async function ingestFolderStaged(opts: IngestCommon & { stagingDir: string; files: number; bytes: number; vendored?: string[] }): Promise<string> {
  const projectId = nanoid();
  const artifacts = getArtifactsDir();
  const projectDir = path.join(artifacts, opts.tenantId, projectId);
  fs.mkdirSync(projectDir, { recursive: true });
  const srcDir = path.join(projectDir, 'src');
  moveFile(opts.stagingDir, srcDir);

  try {
    let zipKey = path.join(opts.tenantId, projectId, 'src');
    if (opts.bytes <= FOLDER_ARCHIVE_LIMIT_BYTES) {
      const zip = new AdmZip();
      zip.addLocalFolder(srcDir);
      zipKey = path.join(opts.tenantId, projectId, 'original.zip');
      zip.writeZip(path.join(artifacts, zipKey));
    }
    writeExtractionRecord(projectDir, { vendored: opts.vendored ?? [], skippedReasons: {}, files: opts.files, members: opts.files, bytes: opts.bytes });
    await registerProject({ ...opts, projectId, zipKey, bytes: opts.bytes });
  } catch (error) {
    removeTree(projectDir);
    throw error;
  }
  return projectId;
}

/**
 * Saves a folder held in memory (one entry per file, each with its relative path). Paths that could
 * escape the project folder are refused outright. For small folders and tests; uploads stream.
 */
export async function ingestFolderProject(opts: IngestCommon & { files: ReadonlyArray<{ path: string; data: Buffer }> }): Promise<string> {
  const safeFiles = opts.files.map((f) => {
    const rel = safeRelativePath(f.path);
    if (!rel) throw new Error(`Unsafe file path in upload: ${f.path}`);
    return { rel, data: f.data };
  });
  const staging = uploadStagingDir(opts.tenantId);
  let bytes = 0;
  for (const f of safeFiles) {
    const dest = path.join(staging, f.rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, f.data);
    bytes += f.data.length;
  }
  try {
    return await ingestFolderStaged({ ...opts, stagingDir: staging, files: safeFiles.length, bytes });
  } finally {
    removeTree(staging);
  }
}

/** What unpacking a project left out, or an empty record for projects uploaded before it was kept. */
export function readExtractionRecord(tenantId: string, projectId: string): ExtractionRecord | null {
  try {
    return JSON.parse(fs.readFileSync(path.join(getArtifactsDir(), tenantId, projectId, 'extraction.json'), 'utf8')) as ExtractionRecord;
  } catch {
    return null;
  }
}

function writeExtractionRecord(projectDir: string, record: ExtractionRecord): void {
  fs.writeFileSync(path.join(projectDir, 'extraction.json'), `${JSON.stringify(record, null, 1)}\n`);
}

/**
 * Delete a directory tree. Windows, and OneDrive in particular, often answers the first attempt
 * with EPERM while a handle from the write or the rename is still open; Node retries those.
 * A leftover staging folder must not fail an upload that already landed, so a last lock error
 * is left behind instead of thrown.
 */
export function removeTree(dir: string): void {
  try {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 8, retryDelay: 100 });
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'EPERM' || code === 'EBUSY' || code === 'EACCES') return;
    throw error;
  }
}

/** A rename, or a copy and delete when the disk refuses the rename (another volume, or OneDrive holding the folder). */
function moveFile(from: string, to: string): void {
  try {
    fs.renameSync(from, to);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code !== 'EXDEV' && code !== 'EPERM' && code !== 'EBUSY' && code !== 'EACCES') throw error;
    fs.cpSync(from, to, { recursive: true });
    removeTree(from);
  }
}

async function registerProject(opts: IngestCommon & { projectId: string; zipKey: string; bytes: number; extraction?: ZipExtractResult }): Promise<void> {
  const files = walkFiles(path.join(getArtifactsDir(), opts.tenantId, opts.projectId, 'src'));
  const stack = detectStack(files);
  const now = new Date().toISOString();

  await exec(
    `INSERT INTO projects (
      id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend,
      staging_url, original_artifact_key, created_at, updated_at
    ) VALUES ($1, $2, $3, 'upload', 'folder_bundle', $4, $5, $6, $7, $8, $9)`,
    [opts.projectId, opts.tenantId, opts.name, stack.backend, stack.frontend, opts.stagingUrl ?? null, opts.zipKey, now, now]
  );

  await writeAudit({
    tenantId: opts.tenantId,
    actorUserId: opts.actorUserId,
    action: 'project.uploaded',
    resourceType: 'project',
    resourceId: opts.projectId,
    metadata: {
      name: opts.name,
      bytes: opts.bytes,
      stack,
      ...(opts.extraction
        ? { unpacked: { files: opts.extraction.files, bytes: opts.extraction.bytes, skipped: opts.extraction.skippedReasons, vendored: opts.extraction.vendored.length } }
        : {}),
    },
  });
}

/**
 * What the console checks before sending an upload (28 Sep 2026). The API enforces all of this
 * itself (services/uploadIntake.ts); checking here means a person learns in a second, not after
 * sending gigabytes, and a folder upload does not send the node_modules the API would throw away.
 */

/** The API's default upload limit (AISE_MAX_UPLOAD_BYTES). The API's answer wins if it differs. */
export const MAX_UPLOAD_BYTES = 10 * 1024 ** 3;

/** Folder uploads: files the API accepts in one folder, vendored folders not counted. */
export const MAX_FOLDER_FILES = 100_000;

/** Folders of other people's code and build output: the same list as the API's inventory.ts. */
const VENDORED_SEGMENTS = new Set([
  'node_modules',
  'bower_components',
  'jspm_packages',
  'vendor',
  '.git',
  '.hg',
  '.svn',
  'target',
  'obj',
  'dist',
  'build',
  'out',
  '.next',
  '.nuxt',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  'site-packages',
  '.gradle',
  '.terraform',
  'Pods',
]);

/** Same rule as the API's isVendored: a vendored folder anywhere in the path, or a minified bundle. */
export function isVendoredPath(relPath: string): boolean {
  const segments = relPath.replace(/\\/g, '/').split('/');
  const name = segments[segments.length - 1];
  if (/\.min\.(js|css)$/i.test(name) || /\.(js|css)\.map$/i.test(name)) return true;
  for (let i = 0; i < segments.length - 1; i++) {
    if (VENDORED_SEGMENTS.has(segments[i])) return true;
    if (segments[i] === 'bin' && /^(debug|release)$/i.test(segments[i + 1] ?? '')) return true;
  }
  return false;
}

export function formatBytes(bytes: number): string {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(bytes % 1024 ** 3 === 0 ? 0 : 1)} GB`;
  if (bytes >= 1024 ** 2) return `${Math.round(bytes / 1024 ** 2)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

/** Why this upload cannot be sent, or null when it can. */
export function uploadProblem(bytes: number): string | null {
  if (bytes > MAX_UPLOAD_BYTES) return `This upload is ${formatBytes(bytes)}; uploads are limited to ${formatBytes(MAX_UPLOAD_BYTES)}.`;
  return null;
}

/** What the API can take right now (GET /uploads/capacity). */
export interface UploadCapacity {
  maxUploadBytes: number;
  freeBytes: number | null;
  acceptsUpTo: number;
  maxFolderFiles: number;
}

/**
 * Why the server cannot take an upload of this size right now, or null when it can (or cannot say).
 * Asked before sending, so a full disk is reported in a second, not after gigabytes have gone.
 */
export async function capacityProblem(bytes: number, fetchCapacity: () => Promise<UploadCapacity>): Promise<string | null> {
  let capacity: UploadCapacity;
  try {
    capacity = await fetchCapacity();
  } catch {
    return null; // an older API, or a network hiccup: let the upload itself find out
  }
  if (bytes <= capacity.acceptsUpTo) return null;
  if (bytes > capacity.maxUploadBytes) return uploadProblem(bytes);
  const free = capacity.freeBytes === null ? 'too little' : formatBytes(capacity.freeBytes);
  return `The server has ${free} of disk free. Receiving and unpacking a ${formatBytes(bytes)} upload needs about ${formatBytes(bytes * 2 + 512 * 1024 ** 2)}. Free up space on the server, or upload a smaller ZIP (without build output or data files).`;
}

/** A folder's files without the vendored ones, and how many were left out. */
export function withoutVendored(files: readonly File[]): { files: File[]; leftOut: number; leftOutBytes: number } {
  const kept: File[] = [];
  let leftOut = 0;
  let leftOutBytes = 0;
  for (const file of files) {
    const rel = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
    if (isVendoredPath(rel)) {
      leftOut += 1;
      leftOutBytes += file.size;
    } else {
      kept.push(file);
    }
  }
  return { files: kept, leftOut, leftOutBytes };
}

/** "Uploading… 42% (210 MB of 497 MB)" */
export function uploadLabel(sent: number, total: number): string {
  if (!total) return 'Uploading…';
  if (sent >= total) return 'Uploaded. Unpacking and analyzing…';
  return `Uploading… ${Math.floor((sent / total) * 100)}% (${formatBytes(sent)} of ${formatBytes(total)})`;
}

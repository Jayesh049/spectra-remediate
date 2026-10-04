/**
 * Where the feeds come from and where their copies are kept.
 *
 * The network is used only when the import is asked to download (`--download`), after the sizes have
 * been seen with `--sizes`. Otherwise everything is read from the local copies: OSV's zips in the
 * folder osv:refresh already uses, EPSS and KEV in a sibling folder. Both are local application data,
 * outside the repository, which may be in a synced folder.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Ecosystem } from '../scan/dependencies';
import { osvDataDir } from '../scan/osv';

export const OSV_BUCKET = 'https://osv-vulnerabilities.storage.googleapis.com';
export const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

export const EPSS_FILE = 'epss_scores-current.csv.gz';
export const KEV_FILE = 'known_exploited_vulnerabilities.json';

export function feedsDataDir(): string {
  if (process.env.AISE_FEEDS_DIR) return process.env.AISE_FEEDS_DIR;
  if (process.env.LOCALAPPDATA) return path.join(process.env.LOCALAPPDATA, 'spectra', 'feeds');
  return path.join(os.homedir(), '.cache', 'spectra', 'feeds');
}

export function osvZipUrl(ecosystem: Ecosystem): string {
  return `${OSV_BUCKET}/${encodeURIComponent(ecosystem)}/all.zip`;
}

export function osvCachedZip(ecosystem: Ecosystem): string {
  return path.join(osvDataDir(), 'cache', `${ecosystem}.zip`);
}

/** The size the server reports, from a HEAD request; nothing is downloaded. */
export async function headSize(url: string): Promise<number | null> {
  const response = await fetch(url, { method: 'HEAD' });
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  const length = response.headers.get('content-length');
  return length ? Number(length) : null;
}

/** Download to a temporary file and rename it into place, so a failed download leaves the old copy. */
export async function download(url: string, file: string): Promise<Buffer> {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  const buffer = Buffer.from(await response.arrayBuffer());
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(`${file}.tmp`, buffer);
  fs.renameSync(`${file}.tmp`, file);
  return buffer;
}

export function readCopy(file: string, hint: string): Buffer {
  if (!fs.existsSync(file)) throw new Error(`${file} is not there yet. ${hint}`);
  return fs.readFileSync(file);
}

export function megabytes(bytes: number | null): string {
  return bytes === null ? 'unknown size' : `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

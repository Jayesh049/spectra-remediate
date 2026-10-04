/**
 * The EPSS daily scores file (Phase 2, WP-2.3): for every scored CVE, the probability of exploitation
 * activity in the next 30 days and where that ranks among all CVEs.
 *
 * The file starts with a comment line naming the model and the day it scored:
 *
 *   #model_version:v2026.06.15,score_date:2026-09-19T12:55:00Z
 *   cve,epss,percentile
 *   CVE-2020-14343,0.01234,0.84210
 *
 * A file without that line is refused: a percentile is only meaningful against the model that made it,
 * and the model changes a few times a year.
 */
import zlib from 'node:zlib';

export interface EpssRow {
  cve: string;
  epss: number;
  percentile: number;
}

export interface EpssFile {
  modelVersion: string;
  /** YYYY-MM-DD, the day the scores were computed. */
  scoreDate: string;
  rows: EpssRow[];
  /** Rows left out because the id or a number was not valid. */
  skipped: number;
}

const CVE_ID = /^CVE-\d{4}-\d{4,}$/;

/** Gzip starts with 1f 8b; the published file is gzipped, a saved copy may not be. */
function textOf(data: Buffer): string {
  const gzipped = data.length >= 2 && data[0] === 0x1f && data[1] === 0x8b;
  return (gzipped ? zlib.gunzipSync(data) : data).toString('utf8');
}

function probability(value: string | undefined): number | null {
  if (value === undefined || value.trim() === '') return null;
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 && n <= 1 ? n : null;
}

export function parseEpss(data: Buffer): EpssFile {
  const text = textOf(data);
  const lines = text.split(/\r?\n/);
  const first = lines[0] ?? '';
  if (!first.startsWith('#')) {
    throw new Error('EPSS file has no model_version/score_date header; not importing scores whose model is unknown');
  }
  const meta = new Map<string, string>();
  for (const part of first.slice(1).split(',')) {
    const at = part.indexOf(':');
    if (at > 0) meta.set(part.slice(0, at).trim(), part.slice(at + 1).trim());
  }
  const modelVersion = meta.get('model_version');
  const scoreDate = meta.get('score_date')?.slice(0, 10);
  if (!modelVersion || !scoreDate || !/^\d{4}-\d{2}-\d{2}$/.test(scoreDate)) {
    throw new Error('EPSS file has no model_version/score_date header; not importing scores whose model is unknown');
  }

  const header = (lines[1] ?? '').trim().split(',');
  const cveAt = header.indexOf('cve');
  const epssAt = header.indexOf('epss');
  const percentileAt = header.indexOf('percentile');
  if (cveAt < 0 || epssAt < 0 || percentileAt < 0) throw new Error('EPSS file has no cve,epss,percentile column header');

  const rows: EpssRow[] = [];
  let skipped = 0;
  for (let i = 2; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    const cells = line.split(',');
    const cve = cells[cveAt]?.trim() ?? '';
    const epss = probability(cells[epssAt]);
    const percentile = probability(cells[percentileAt]);
    if (!CVE_ID.test(cve) || epss === null || percentile === null) {
      skipped += 1;
      continue;
    }
    rows.push({ cve, epss, percentile });
  }
  return { modelVersion, scoreDate, rows, skipped };
}

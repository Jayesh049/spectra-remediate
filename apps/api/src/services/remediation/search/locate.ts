/**
 * Is the finding still where the scanner recorded it? (Remediate search, 4 Oct 2026)
 *
 * A search result points at a file and a line; this checks that pointer against the file as it is now,
 * using whatever the scan kept: the exact bytes of the analysed file, the lines around the flagged
 * one, the hash of a secret, a package and version in a lockfile, a configuration setting. When the
 * code has moved, the new line is given; when it has changed, the result says so instead of pointing
 * at the wrong place. Nothing here guesses: if the evidence cannot be compared, it says that too.
 */
import crypto from 'node:crypto';
import { MISSING_ANCHORS } from '../../../analyzers/dotnetConfigMissing';
import type { ProjectWorkspace } from '../workspace';
import { sha256 } from '../workspace';

export type LocationStatus = 'verified' | 'moved' | 'changed' | 'file_missing' | 'file_level' | 'not_comparable';

export interface LocationCheck {
  status: LocationStatus;
  /** The line the code is on now, when it could be found. */
  line: number | null;
  detail: string;
}

type Reader = Pick<ProjectWorkspace, 'readSource'>;

const linesOf = (content: string) => content.split('\n').map((l) => l.replace(/\r$/, ''));
const same = (a: string, b: string) => a.trimEnd() === b.trimEnd();

/** A finding of the remediation session: its offsets are only valid for the exact bytes analysed. */
export function locateFixable(ws: Reader, f: { file: string; lineStart: number; sourceSha256: string }): LocationCheck {
  const content = ws.readSource(f.file);
  if (content === null) return { status: 'file_missing', line: null, detail: `${f.file} is no longer in the upload.` };
  if (sha256(content) === f.sourceSha256) {
    return { status: 'verified', line: f.lineStart, detail: 'The file is byte for byte the one that was analysed.' };
  }
  return { status: 'changed', line: null, detail: `${f.file} changed after it was analysed. Analyze again so the finding matches the code.` };
}

export interface ScanEvidence {
  kind: string;
  ruleId: string;
  file: string | null;
  line: number | null;
  snippet: string | null;
  /** sha256 of the secret, for a secret finding. */
  secretSha256?: string | null;
  /** The configuration key an analyzer named, for a configuration finding. */
  configKey?: string | null;
  package?: { name: string; version: string | null } | null;
}

export function locateScanFinding(ws: Reader, e: ScanEvidence): LocationCheck {
  if (!e.file) return { status: 'not_comparable', line: null, detail: 'The scan recorded no file for this finding.' };
  const content = ws.readSource(e.file);
  if (content === null) {
    return e.kind === 'hygiene'
      ? { status: 'file_level', line: null, detail: 'This finding is about the project as a whole.' }
      : { status: 'file_missing', line: null, detail: `${e.file} is no longer in the upload.` };
  }
  const lines = linesOf(content);

  if (e.kind === 'dependency' && e.package) return locatePackage(lines, e.file, e.package);
  if (e.kind === 'hygiene' || !e.line) return { status: 'file_level', line: null, detail: `This finding is about ${e.file} as a whole.` };
  if (e.kind === 'secret' && e.secretSha256 && e.snippet) return locateSecret(lines, e.line, e.snippet, e.secretSha256);
  if (e.configKey) return locateSetting(lines, e.line, e.configKey);
  if (e.snippet && e.snippet.includes('\n')) return locateWindow(lines, e.line, e.snippet);
  if (e.snippet) return locateLine(lines, e.line, e.snippet);
  return { status: 'not_comparable', line: e.line, detail: 'The scan kept no code for this finding, so only the file is checked.' };
}

/**
 * The rule scanner keeps the flagged line with up to two lines either side (sast.ts snippetOf). The
 * window must match line for line where it was; otherwise the one place it now appears, if any.
 */
function locateWindow(lines: string[], line: number, snippet: string): LocationCheck {
  const window = snippet.split('\n').map((l) => l.replace(/\r$/, ''));
  const offset = Math.min(2, line - 1); // where the flagged line sits inside the window
  const matchesAt = (start: number) => window.every((w, i) => lines[start + i] !== undefined && same(lines[start + i], w));
  const start = line - 1 - offset;
  if (start >= 0 && matchesAt(start)) return { status: 'verified', line, detail: 'The code at this line is exactly what the scan recorded.' };
  const found: number[] = [];
  for (let i = 0; i + window.length <= lines.length; i++) if (matchesAt(i)) found.push(i + offset + 1);
  if (found.length === 1) return { status: 'moved', line: found[0], detail: `The same code is now at line ${found[0]}.` };
  if (found.length > 1) return { status: 'moved', line: nearest(found, line), detail: `The same code appears ${found.length} times; the nearest is line ${nearest(found, line)}.` };
  return { status: 'changed', line: null, detail: 'The code at this line is no longer what the scan recorded. Scan again.' };
}

/** Template and SQL-script findings keep the flagged line itself. */
function locateLine(lines: string[], line: number, snippet: string): LocationCheck {
  const wanted = snippet.split('\n')[0];
  if (lines[line - 1] !== undefined && same(lines[line - 1], wanted)) {
    return { status: 'verified', line, detail: 'The code at this line is exactly what the scan recorded.' };
  }
  const found = lines.map((l, i) => (same(l, wanted) ? i + 1 : 0)).filter(Boolean);
  if (found.length) return { status: 'moved', line: nearest(found, line), detail: `The same code is now at line ${nearest(found, line)}.` };
  return { status: 'changed', line: null, detail: 'The code at this line is no longer what the scan recorded. Scan again.' };
}

/**
 * A secret is never stored, only its hash and a masked line (`AKIA****MPLE`). The text between the
 * visible head and tail on the line is hashed and compared, so a match proves it is the same secret.
 */
function locateSecret(lines: string[], line: number, evidence: string, secretSha256: string): LocationCheck {
  // maskSecret (secrets.ts): a value of 8 characters or fewer is all stars; a longer one keeps its
  // first and last 4 characters around min(16, length - 8) stars. Both readings are tried.
  const stars = /\*{1,}/.exec(evidence)?.[0].length ?? 0;
  const hashOf = (text: string) => crypto.createHash('sha256').update(text).digest('hex');
  const holds = (text: string) => {
    if (!stars) return false;
    if (stars <= 8) {
      for (let i = 0; i + stars <= text.length; i++) if (hashOf(text.slice(i, i + stars)) === secretSha256) return true;
    }
    const at = evidence.indexOf('*'.repeat(stars));
    const head = evidence.slice(Math.max(0, at - 4), at);
    const tail = evidence.slice(at + stars, at + stars + 4);
    if (head.length !== 4 || tail.length !== 4) return false;
    const minLength = 8 + stars;
    const maxLength = stars === 16 ? text.length : minLength;
    for (let i = text.indexOf(head); i >= 0; i = text.indexOf(head, i + 1)) {
      for (let length = minLength; length <= maxLength && i + length <= text.length; length++) {
        const candidate = text.slice(i, i + length);
        if (candidate.endsWith(tail) && hashOf(candidate) === secretSha256) return true;
      }
    }
    return false;
  };
  if (lines[line - 1] !== undefined && holds(lines[line - 1])) {
    return { status: 'verified', line, detail: 'The same secret is still on this line (checked by its hash; the secret itself is never stored).' };
  }
  const found = lines.map((l, i) => (holds(l) ? i + 1 : 0)).filter(Boolean);
  if (found.length) return { status: 'moved', line: nearest(found, line), detail: `The same secret is now at line ${nearest(found, line)}.` };
  return { status: 'changed', line: null, detail: 'That secret is no longer in this file.' };
}

// The element (or JSON key) each configuration finding is about; see analyzers/dotnetConfig.ts.
const CONFIG_MARKERS: Record<string, RegExp> = {
  'compilation.debug': /<compilation\b/i,
  'customErrors.mode': /<customErrors\b/i,
  'httpCookies.httpOnlyCookies': /<httpCookies\b/i,
  'cookies.requireSSL': /<(httpCookies|forms)\b/i,
  'forms.protection': /<forms\b/i,
  'machineKey.validation': /<machineKey\b/i,
  connectionStrings: /<add\b[^>]*connectionString/i,
  directoryBrowse: /<directoryBrowse\b/i,
  'trace.enabled': /<trace\b/i,
  'requestLimits.maxAllowedContentLength': /<requestLimits\b/i,
};

function locateSetting(lines: string[], line: number, key: string): LocationCheck {
  // A missing protection has no line of its own: it is anchored where the setting belongs.
  const missing = MISSING_ANCHORS[key];
  const marker = missing ?? CONFIG_MARKERS[key] ?? new RegExp(`"${escape(key.split('.').pop() ?? key)}"\\s*:`);
  const what = missing ? `The place for ${key}` : `The ${key} setting`;
  if (lines[line - 1] !== undefined && marker.test(lines[line - 1])) {
    return { status: 'verified', line, detail: `${what} is on this line.` };
  }
  const found = lines.map((l, i) => (marker.test(l) ? i + 1 : 0)).filter(Boolean);
  if (found.length) return { status: 'moved', line: nearest(found, line), detail: `${what} is now at line ${nearest(found, line)}.` };
  return { status: 'changed', line: null, detail: `${what} is no longer in this file.` };
}

function locatePackage(lines: string[], file: string, pkg: { name: string; version: string | null }): LocationCheck {
  const nameAt = lines.findIndex((l) => l.includes(pkg.name));
  if (nameAt < 0) return { status: 'changed', line: null, detail: `${file} no longer lists ${pkg.name}.` };
  if (pkg.version) {
    const both = lines.findIndex((l, i) => l.includes(pkg.version!) && lines.slice(Math.max(0, i - 3), i + 4).some((near) => near.includes(pkg.name)));
    if (both < 0) return { status: 'changed', line: null, detail: `${file} no longer has ${pkg.name} at ${pkg.version}.` };
    return { status: 'verified', line: both + 1, detail: `${file} still lists ${pkg.name} ${pkg.version}.` };
  }
  return { status: 'verified', line: nameAt + 1, detail: `${file} still lists ${pkg.name}.` };
}

function nearest(lines: number[], to: number): number {
  return lines.reduce((best, l) => (Math.abs(l - to) < Math.abs(best - to) ? l : best), lines[0]);
}

function escape(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

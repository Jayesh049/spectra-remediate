/**
 * PATCHLENS: which functions a fix changed, read from the advisory's fix commit (Phase 2, WP-2.1,
 * T-P2-ADV-04).
 *
 * An advisory that links its fix commit (OSV `references` of type FIX, on GitHub) says where the
 * vulnerable code was. The lines the fix removed or changed, in the file as it was before the fix,
 * name the functions that were vulnerable. This module reads the commit, skips what cannot hold
 * the vulnerable code (tests, docs, setup scripts, files the fix added), and asks a mapper which
 * function each changed line sits in. The mapper is the tree-sitter helper in the Python sidecar,
 * passed in, so this file has no parser of its own and its tests run without the network.
 *
 * Python only for now: PyPI is the ecosystem reachability covers in this slice. A fix that touches
 * nothing Python is recorded as skipped, not guessed at.
 */

export interface FixRef {
  owner: string;
  repo: string;
  sha: string;
  url: string;
}

export interface PatchlensDeps {
  /** GitHub REST API JSON. */
  getJson(url: string): Promise<any>;
  /** Raw file content at a commit, or null when the file is not there. */
  getText(owner: string, repo: string, sha: string, filePath: string): Promise<string | null>;
  /** Qualified name of the function or class enclosing each line, null for module-level lines. */
  mapLines(source: string, lines: number[]): Promise<Array<{ line: number; qualname: string | null }>>;
}

export interface MiningReport {
  symbols: string[];
  /** Files the symbols came from, and why each skipped file was skipped. */
  files: Array<{ path: string; symbols: string[] }>;
  skipped: Array<{ path: string; reason: string }>;
}

const FIX_URL = /^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)\/commit\/([0-9a-fA-F]{7,40})(?:\.patch)?\/?$/;

/** The GitHub commits an advisory names as its fix. Other links (pull requests, release notes) are not commits. */
export function fixRefsOf(record: { references?: Array<{ type?: string; url?: string }> } | null | undefined): FixRef[] {
  const out: FixRef[] = [];
  for (const ref of record?.references ?? []) {
    if (ref.type !== 'FIX' || typeof ref.url !== 'string') continue;
    const m = FIX_URL.exec(ref.url);
    if (m) out.push({ owner: m[1], repo: m[2], sha: m[3].toLowerCase(), url: ref.url });
  }
  return out;
}

/** Whether a changed path can hold the vulnerable code: Python source that is not a test, doc, example or setup script. */
export function isVulnerableCandidate(filePath: string): { ok: boolean; reason?: string } {
  const parts = filePath.split('/');
  const base = parts[parts.length - 1];
  if (!base.endsWith('.py')) return { ok: false, reason: 'not Python' };
  if (base === 'setup.py' || base === 'conftest.py' || base === 'noxfile.py' || base === 'versioneer.py') return { ok: false, reason: 'setup or test harness' };
  if (base.startsWith('test_') || base.endsWith('_test.py')) return { ok: false, reason: 'test file' };
  const dirs = parts.slice(0, -1).map((p) => p.toLowerCase());
  if (dirs.some((d) => ['test', 'tests', 'testing', 'docs', 'doc', 'example', 'examples', 'benchmark', 'benchmarks', 'scripts', '.github'].includes(d))) {
    return { ok: false, reason: 'test, documentation or example folder' };
  }
  return { ok: true };
}

/** The dotted module a source path imports as: `src/requests/sessions.py` is `requests.sessions`. */
export function moduleOf(filePath: string): string {
  let p = filePath.replace(/\.py$/, '');
  let trimmed = true;
  while (trimmed) {
    trimmed = false;
    for (const prefix of ['src/', 'lib/', 'python/']) {
      if (p.startsWith(prefix)) {
        p = p.slice(prefix.length);
        trimmed = true;
      }
    }
  }
  if (p.endsWith('/__init__')) p = p.slice(0, -'/__init__'.length);
  return p.split('/').join('.');
}

const TRIVIAL = /^(?:#.*|import\s.*|from\s+\S+\s+import\s.*|)$/;

interface PatchLine {
  line: number;
  text: string;
}

/** The old-file line numbers a unified diff removes or changes, and the line before each pure insertion. */
export function changedOldLines(patch: string): PatchLine[] {
  const out: PatchLine[] = [];
  let old = 0;
  for (const raw of patch.split('\n')) {
    const header = /^@@ -(\d+)(?:,\d+)? \+\d+(?:,\d+)? @@/.exec(raw);
    if (header) {
      old = Number(header[1]);
      continue;
    }
    // A GitHub patch has no ---/+++ file headers, so every "-" and "+" line is a change.
    if (raw.startsWith('-')) {
      out.push({ line: old, text: raw.slice(1).trim() });
      old += 1;
    } else if (raw.startsWith('+')) {
      // An insertion belongs to the code just before it in the old file.
      out.push({ line: old - 1, text: raw.slice(1).trim() });
    } else if (raw.startsWith(' ')) {
      old += 1;
    }
  }
  // An insertion or a removal that is only a comment, blank or import says nothing about a function.
  return out.filter((l) => l.line > 0 && !TRIVIAL.test(l.text));
}

/** Mine one fix commit. Never throws for a single file; a failed commit read is thrown to the caller. */
export async function mineFixCommit(ref: FixRef, deps: PatchlensDeps): Promise<MiningReport> {
  const report: MiningReport = { symbols: [], files: [], skipped: [] };
  const commit = await deps.getJson(`https://api.github.com/repos/${ref.owner}/${ref.repo}/commits/${ref.sha}`);
  const parent: string | undefined = commit?.parents?.[0]?.sha;
  if (!parent) {
    report.skipped.push({ path: '*', reason: 'the commit has no parent to read the code before the fix' });
    return report;
  }
  const seen = new Set<string>();
  for (const file of commit.files ?? []) {
    const filePath: string = file.filename;
    const candidate = isVulnerableCandidate(filePath);
    if (!candidate.ok) {
      report.skipped.push({ path: filePath, reason: candidate.reason! });
      continue;
    }
    if (file.status === 'added') {
      report.skipped.push({ path: filePath, reason: 'added by the fix, so the vulnerable code was not in it' });
      continue;
    }
    if (typeof file.patch !== 'string') {
      report.skipped.push({ path: filePath, reason: 'GitHub gave no patch for this file' });
      continue;
    }
    const lines = changedOldLines(file.patch);
    if (!lines.length) {
      report.skipped.push({ path: filePath, reason: 'only comments, blank lines or imports changed' });
      continue;
    }
    const before = await deps.getText(ref.owner, ref.repo, parent, filePath);
    if (before === null) {
      report.skipped.push({ path: filePath, reason: 'file not found before the fix' });
      continue;
    }
    const mapped = await deps.mapLines(before, [...new Set(lines.map((l) => l.line))]);
    const names = new Set<string>();
    const module = moduleOf(filePath);
    for (const m of mapped) {
      if (!m.qualname) continue;
      const symbol = `${module}.${m.qualname}`;
      names.add(symbol);
      seen.add(symbol);
    }
    if (!names.size) {
      report.skipped.push({ path: filePath, reason: 'changed lines are at module level or inside docstrings' });
      continue;
    }
    report.files.push({ path: filePath, symbols: [...names].sort() });
  }
  report.symbols = [...seen].sort();
  return report;
}

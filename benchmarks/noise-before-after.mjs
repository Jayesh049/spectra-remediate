/**
 * Noise before and after the P2 algorithms, on the ten corpora (01 CLEANSE-INFER and 04 VERDICT-MEMORY).
 *
 * For every corpus it reads the code the way the product reads an upload (readRepository), runs the
 * frozen scanner, runs the Python ledger (the venv interpreter, as the API does), takes as confirmed
 * the ledger entries that benchmarks/corpora/sanitizers.labels.json marks as real sanitizers, and
 * runs the pure cleanse pass. It reports per corpus
 *   taint findings, ledger entries, labelled true and false, ledger precision,
 *   cleansed findings and the rate, each cleansed finding with the function it passed through,
 * and the verdict replay: every taint finding's signature after re-indentation, a move to another
 * path, a copy, and a rename of its local variables, as the share that stays exact.
 * The cleansed true positives (a cleansed finding that matches a labelled real weakness) are scored
 * by score_noise.py against the corpus labels, like bench:corpora.
 *
 *   npm run bench:noise                 writes benchmarks/out/noise-findings.json, then scores it
 *   npm run bench:noise -- --only dvwa  one corpus
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { CORPORA, corpusRoot } from './fetch-corpora.mjs';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
// Results are committed: paths inside the repository are written relative to it, paths under the home
// folder from ~ (the scorers expand it back), so the file names no one's machine.
const portable = (p) =>
  !path.relative(repo, p).startsWith('..') ? path.relative(repo, p) : p.startsWith(os.homedir()) ? `~${p.slice(os.homedir().length)}` : p;
const api = path.join(repo, 'apps', 'api');
const src = (file) => pathToFileURL(path.join(api, 'src', file)).href;
const args = process.argv.slice(2);
const only = args.includes('--only') ? args[args.indexOf('--only') + 1] : null;

const { readRepository } = await import(src('services/scan/inventory.ts'));
const { scanFiles } = await import(src('services/scan/sast.ts'));
const { cleanseFindings, sinkClassOf } = await import(src('services/algorithms/cleanse.ts'));
const { analysisInterpreter } = await import(src('services/algorithms/ledger.ts'));
const { signatureOf } = await import(src('services/algorithms/verdicts/signature.ts'));
const { loadVerdictMemorySettings, loadCleanseInferSettings } = await import(src('services/algorithms/settings.ts'));

const LABELS = path.join(repo, 'benchmarks', 'corpora', 'sanitizers.labels.json');
const labels = fs.existsSync(LABELS) ? JSON.parse(fs.readFileSync(LABELS, 'utf8')) : { corpora: {} };
const cleanseSettings = loadCleanseInferSettings();
const verdictSettings = loadVerdictMemorySettings();
const interpreter = analysisInterpreter();

function runLedger(root) {
  const out = path.join(os.tmpdir(), `spectra-ledger-${process.pid}-${Date.now()}.json`);
  try {
    execFileSync(interpreter, ['-m', 'spectra_analysis', 'sanitizers', root, '--out', out, '--settings', cleanseSettings.file], {
      cwd: path.join(repo, 'apps', 'ml-python'),
      stdio: ['ignore', 'ignore', 'pipe'],
      timeout: 10 * 60_000,
    });
    const data = JSON.parse(fs.readFileSync(out, 'utf8'));
    return Array.isArray(data) ? data : (data.entries ?? []);
  } finally {
    fs.rmSync(out, { force: true });
  }
}

/** The label for a ledger entry: the first labelled function with the same name whose path ends the entry's path. */
function labelOf(corpus, entry) {
  const list = labels.corpora?.[corpus] ?? [];
  return list.find((l) => l.name === entry.name && entry.path.replace(/\\/g, '/').endsWith(l.path)) ?? null;
}

/** The pure signature replay: the same finding after four mutations of its files. */
function replay(findings, files) {
  const size = verdictSettings.minhashSize;
  const sig = (f, fileSet) => signatureOf({ ruleId: f.ruleId, kind: f.kind, language: f.language, location: f.location, snippet: f.snippet, trace: f.trace }, fileSet, size)?.sigHash ?? null;
  const reindented = Object.fromEntries(Object.entries(files).map(([p, t]) => [p, t.split('\n').map((l) => (l.trim() ? `    ${l}` : l)).join('\n')]));
  const moved = Object.fromEntries(Object.entries(files).map(([p, t]) => [`moved/${p}`, t]));
  const copied = { ...files, ...Object.fromEntries(Object.entries(files).map(([p, t]) => [`copy/${p}`, t])) };
  // Local variables renamed: every `const|let|var|$name =` declaration and its uses in the file get a suffix.
  const renamed = Object.fromEntries(
    Object.entries(files).map(([p, t]) => {
      const names = new Set([...t.matchAll(/\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=/g)].map((m) => m[1]));
      let out = t;
      for (const n of names) out = out.replace(new RegExp(`(?<![\\w$.])${n}(?![\\w$])`, 'g'), `${n}Renamed`);
      return [p, out];
    })
  );
  const counts = { total: 0, reindented: 0, moved: 0, copied: 0, renamed: 0 };
  for (const f of findings) {
    const base = sig(f, files);
    if (!base) continue;
    counts.total += 1;
    if (sig(f, reindented) === base) counts.reindented += 1;
    if (sig({ ...f, location: { ...f.location, path: `moved/${f.location.path}` }, trace: f.trace.map((t) => ({ ...t, path: `moved/${t.path}` })) }, moved) === base) counts.moved += 1;
    if (sig({ ...f, location: { ...f.location, path: `copy/${f.location.path}` }, trace: f.trace.map((t) => ({ ...t, path: `copy/${t.path}` })) }, copied) === base) counts.copied += 1;
    if (sig(f, renamed) === base) counts.renamed += 1;
  }
  return counts;
}

const results = { generatedAt: new Date().toISOString(), settings: { cleanse: cleanseSettings.version, verdict: verdictSettings.version }, interpreter: portable(interpreter), corpora: {} };
for (const corpus of CORPORA) {
  if (only && corpus.id !== only) continue;
  const root = corpusRoot(corpus.id);
  if (!root) {
    console.log(`${corpus.id}: not fetched, skipped`);
    continue;
  }
  const started = Date.now();
  const { files } = readRepository(root);
  const raw = scanFiles(files).findings.map((f, i) => ({ ...f, fingerprint: `bench-${i}` }));
  const taint = raw.filter((f) => f.kind === 'sast' && f.trace.length > 0);
  const ledger = runLedger(root);
  const labelled = ledger.map((e) => ({ entry: e, label: labelOf(corpus.id, e) }));
  const confirmed = labelled
    .filter((l) => l.label?.sanitizer === true)
    .map(({ entry, label }, i) => ({
      id: `bench-${corpus.id}-${i}`,
      fnHash: entry.fnHash,
      name: entry.name,
      owner: entry.owner ?? null,
      language: entry.language,
      path: entry.path,
      lineStart: entry.lineStart,
      lineEnd: entry.lineEnd,
      classes: Object.fromEntries(Object.entries(entry.classes).filter(([cls]) => !label.classes || label.classes.includes(cls)).map(([cls, c]) => [cls, c.score])),
    }));
  const { cleansed, stats } = cleanseFindings({ rawSast: raw, files, confirmed });
  const trueCount = labelled.filter((l) => l.label?.sanitizer === true).length;
  const falseCount = labelled.filter((l) => l.label?.sanitizer === false).length;
  const unlabelled = labelled.filter((l) => !l.label).length;
  results.corpora[corpus.id] = {
    root: portable(root),
    files: Object.keys(files).length,
    findings: raw.length,
    taint: taint.length,
    ledger: ledger.map((e) => ({ name: e.name, owner: e.owner ?? null, path: e.path, line: e.lineStart, classes: Object.keys(e.classes), label: labelOf(corpus.id, e)?.sanitizer ?? null })),
    ledgerTrue: trueCount,
    ledgerFalse: falseCount,
    ledgerUnlabelled: unlabelled,
    ledgerPrecision: trueCount + falseCount ? trueCount / (trueCount + falseCount) : null,
    confirmed: confirmed.map((c) => `${c.name} (${Object.keys(c.classes).join(', ')})`),
    cleansed: cleansed.map((c) => {
      const f = raw[c.index];
      return { ruleId: f.ruleId, file: f.location.path, line: f.location.startLine, cwe: f.cwe, sinkClass: c.sinkClass, via: c.functions.map((fn) => fn.name) };
    }),
    cleansedRate: taint.length ? cleansed.length / taint.length : 0,
    passStats: stats,
    replay: replay(taint, files),
    ms: Date.now() - started,
  };
  const r = results.corpora[corpus.id];
  console.log(
    `${corpus.id}: ${r.taint} taint findings, ledger ${ledger.length} (${trueCount} true, ${falseCount} false, ${unlabelled} unlabelled), confirmed ${confirmed.length}, cleansed ${cleansed.length} (${(r.cleansedRate * 100).toFixed(1)}%), replay exact ${r.replay.reindented}/${r.replay.moved}/${r.replay.copied}/${r.replay.renamed} of ${r.replay.total}, ${r.ms} ms`
  );
}

fs.mkdirSync(path.join(repo, 'benchmarks', 'out'), { recursive: true });
fs.writeFileSync(path.join(repo, 'benchmarks', 'out', 'noise-findings.json'), `${JSON.stringify(results, null, 1)}\n`);
console.log('wrote benchmarks/out/noise-findings.json');

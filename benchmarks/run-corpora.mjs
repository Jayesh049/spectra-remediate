/**
 * Run our rules over the real-world corpora (Phase 1b, step 7).
 *
 * Reads each fetched corpus the way the product reads an upload (readRepository, so vendored code
 * and build output are left out the same way) and writes every rule finding to
 * benchmarks/out/corpora-findings.json. Nothing is scored here: that is score_corpora.py.
 *
 *   node --import tsx benchmarks/fetch-corpora.mjs      once, to download (asked about first)
 *   npm run bench:corpora                               this, then the scorer
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { CORPORA, corpusRoot } from './fetch-corpora.mjs';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
// Results are committed, so a path under the home folder is written from ~ (the scorers expand it back).
const portable = (p) => (p.startsWith(os.homedir()) ? `~${p.slice(os.homedir().length)}` : p);
const scan = (file) => pathToFileURL(path.join(repo, 'apps/api/src/services/scan', file)).href;

const { readRepository } = await import(scan('inventory.ts'));
const { scanFiles } = await import(scan('sast.ts'));

// `--only juice-shop,dvwa` runs just those; the findings file then holds only them.
const only = process.argv.includes('--only') ? process.argv[process.argv.indexOf('--only') + 1].split(',') : null;

const results = { generatedAt: new Date().toISOString(), corpora: {} };
for (const corpus of CORPORA.filter((c) => !only || only.includes(c.id))) {
  const root = corpusRoot(corpus.id);
  if (!root) {
    console.log(`${corpus.id.padEnd(15)} not fetched, skipped`);
    continue;
  }
  const started = Date.now();
  const { files } = readRepository(root);
  // The whole project at once, as the product scans an upload: every text file (the .properties the
  // code reads, templates and SQL scripts too), and calls into other files are followed.
  const result = scanFiles(files);
  const analysed = result.stats.files;
  const findings = result.findings.map((f) => ({ file: f.location.path, line: f.location.startLine, cwe: f.cwe[0], ruleId: f.ruleId }));
  results.corpora[corpus.id] = { root: portable(root), languages: corpus.languages, analysedFiles: analysed, findings };
  console.log(`${corpus.id.padEnd(15)} ${String(analysed).padStart(5)} files  ${String(findings.length).padStart(5)} findings  ${Date.now() - started} ms`);
}

fs.mkdirSync(path.join(repo, 'benchmarks/out'), { recursive: true });
fs.writeFileSync(path.join(repo, 'benchmarks/out/corpora-findings.json'), `${JSON.stringify(results, null, 1)}\n`);
console.log('wrote benchmarks/out/corpora-findings.json');

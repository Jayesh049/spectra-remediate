/**
 * Benchmark runner (Phase 0, WP-0.8).
 *
 * Scans every sample in the corpus with both code paths the product has today, and writes what each
 * reported to `benchmarks/out/`. Nothing is scored here: scoring is `score.py`, so the numbers come
 * from the same code the source documents specify.
 *
 *   npm run bench:security          (node --import tsx benchmarks/run.mjs, then score.py)
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const CWE_OF_TYPE = { sqli: 89, nosqli: 943, xss: 79 };

const SOURCE_EXTENSIONS = new Set(['.js', '.jsx', '.ts', '.tsx', '.cs', '.cshtml', '.mjs', '.cjs', '.py']);

// What each scanner can read. A scanner is only scored on files in the languages it supports, so a
// JavaScript-only tool is not marked down for the Python half of the corpus.
const SCANNER_EXTENSIONS = {
  sast: ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.cs', '.cshtml'],
  detector: ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.cs', '.cshtml'],
  rules: ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py'],
};

function readFiles(root) {
  const files = {};
  const walk = (dir, prefix) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue;
      const abs = path.join(dir, entry.name);
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(abs, rel);
      else if (SOURCE_EXTENSIONS.has(path.extname(entry.name))) files[rel] = fs.readFileSync(abs, 'utf8');
    }
  };
  walk(root, '');
  return files;
}

function cweNumber(cweId) {
  const m = /CWE-(\d+)/.exec(cweId ?? '');
  return m ? Number(m[1]) : 0;
}

async function main() {
  const manifest = JSON.parse(fs.readFileSync(path.join(repo, 'benchmarks/corpus/manifest.json'), 'utf8'));
  const { runSastScan } = await import(pathToFileURL(path.join(repo, 'apps/api/src/services/scanner.ts')).href);
  const { detectVulnerabilities } = await import(
    pathToFileURL(path.join(repo, 'apps/api/src/services/remediation/detector.ts')).href
  );
  const { scanFile } = await import(pathToFileURL(path.join(repo, 'apps/api/src/services/scan/sast.ts')).href);

  const results = { version: manifest.version, generatedAt: new Date().toISOString(), scanners: {} };
  const scanners = {
    sast: (files, stack) =>
      runSastScan(files, stack).map((f) => ({
        file: f.file,
        line: f.line,
        cwe: CWE_OF_TYPE[f.type] ?? 0,
        ruleId: f.title,
      })),
    detector: (files) =>
      detectVulnerabilities(files).map((d) => ({
        file: d.file,
        line: d.scope.startLine,
        cwe: cweNumber(d.cweId),
        ruleId: d.ruleIds.join('+'),
      })),
    // The Phase 1 rule pack: our own rules, with taint tracking inside a function.
    rules: (files) =>
      Object.entries(files).flatMap(([file, source]) =>
        scanFile(file, source).map((f) => ({
          file,
          line: f.location.startLine,
          cwe: f.cwe[0] ?? 0,
          ruleId: f.ruleId,
        }))
      ),
  };

  for (const [name, scan] of Object.entries(scanners)) {
    const perSample = [];
    let total = 0;
    const started = Date.now();
    for (const sample of manifest.samples) {
      const files = readFiles(path.join(repo, sample.root));
      const findings = scan(files, sample.stack);
      total += findings.length;
      perSample.push({ sample: sample.id, fileCount: Object.keys(files).length, findings });
    }
    results.scanners[name] = {
      durationMs: Date.now() - started,
      findingCount: total,
      extensions: SCANNER_EXTENSIONS[name] ?? [...SOURCE_EXTENSIONS],
      samples: perSample,
    };
    console.log(`${name}: ${total} findings across ${manifest.samples.length} samples in ${Date.now() - started} ms`);
  }

  const outDir = path.join(repo, 'benchmarks/out');
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, 'findings.json'), `${JSON.stringify(results, null, 2)}\n`, 'utf8');
  console.log(`wrote ${path.relative(repo, path.join(outDir, 'findings.json'))}`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});

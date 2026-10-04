#!/usr/bin/env node
/**
 * Self-written scorer for the .NET lab (Phase 14 / Checkpoint 9).
 *
 * Scans Vulnerable and Secure with the same TypeScript engine the API uses, compares detections
 * to labs/labels.json, and prints TP/FP/FN/TN, detection accuracy, and process time / memory.
 * Verification accuracy is filled in when lab:test has just been run (SPECTRA_LAB_TEST_LOG).
 */
import { readFileSync, readdirSync, statSync, writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const labRoot = path.join(root, 'labs', 'DotNetSecurityLab');
const labels = JSON.parse(readFileSync(path.join(root, 'labs', 'labels.json'), 'utf8'));

function tree(dir, base = dir, out = {}) {
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) {
      if (name === 'bin' || name === 'obj') continue;
      tree(full, base, out);
    } else out[path.relative(base, full).replace(/\\/g, '/')] = readFileSync(full, 'utf8');
  }
  return out;
}

const { scanFiles } = await import(pathToFileURL(path.join(root, 'apps/api/src/services/scan/sast.ts')).href);
const analyzers = await import(pathToFileURL(path.join(root, 'apps/api/src/analyzers/index.ts')).href);

function fingerprinted(findings) {
  return findings.map((f, i) => ({ ...f, fingerprint: `fp-${i}-${f.ruleId}-${f.location.startLine}` }));
}

async function scanTwin(name) {
  const files = tree(path.join(labRoot, name));
  const raw = fingerprinted(scanFiles(files).findings);
  const registry = analyzers.buildDefaultRegistry();
  const run = await registry.run({ tenantId: 'lab', projectId: 'lab', files, rawFindings: raw });
  return run.detections.map((d) => ({
    weakness: d.weakness ?? d.analyzer,
    file: (d.where?.file ?? '').replace(/\\/g, '/'),
    ruleId: d.ruleId,
    cwe: Array.isArray(d.cwe) ? d.cwe[0] : undefined,
    line: d.where?.startLine ?? 1,
  }));
}

const started = performance.now();
const mem0 = process.memoryUsage().heapUsed;
const vulnerable = await scanTwin('Vulnerable');
const secure = await scanTwin('Secure');
const durationMs = performance.now() - started;
const memoryBytes = Math.max(0, process.memoryUsage().heapUsed - mem0);

function hit(detections, label) {
  const needle = label.path.replace(/^Vulnerable\//, '').replace(/^Secure\//, '');
  const leaf = needle.split('/').pop();
  return detections.some((d) => d.weakness === label.weakness && (d.file === needle || d.file.endsWith(leaf) || d.file.endsWith(needle)));
}

let tp = 0, fp = 0, fn = 0, tn = 0;
const rows = [];
for (const label of labels.labels) {
  const detections = label.twin === 'vulnerable' ? vulnerable : secure;
  const found = hit(detections, label);
  let bucket;
  if (label.expected === 'tp') {
    if (found) { tp += 1; bucket = 'tp'; } else { fn += 1; bucket = 'fn'; }
  } else {
    if (found) { fp += 1; bucket = 'fp'; } else { tn += 1; bucket = 'tn'; }
  }
  rows.push({ ...label, found, bucket });
}

const detectionAccuracy = (tp + tn) / Math.max(1, tp + tn + fp + fn);
const verificationLog = process.env.SPECTRA_LAB_TEST_LOG;
let verificationAccuracy = null;
if (verificationLog) {
  try {
    const log = JSON.parse(readFileSync(verificationLog, 'utf8'));
    verificationAccuracy = log.passed / Math.max(1, log.passed + log.failed);
  } catch {
    verificationAccuracy = null;
  }
}

const report = {
  generatedAt: new Date().toISOString(),
  counts: { tp, fp, fn, tn },
  detectionAccuracy,
  verificationAccuracy,
  processingTimeMs: Math.round(durationMs),
  memoryBytes,
  throughputDetectionsPerSec: (vulnerable.length + secure.length) / Math.max(0.001, durationMs / 1000),
  vulnerableDetections: vulnerable.length,
  secureDetections: secure.length,
  rows,
  detections: { vulnerable, secure },
  intelligence: 'offline OSV snapshot plus static analyzers; not a live advisory check unless SPECTRA_OSV_REFRESHED=1',
};

const outDir = path.join(root, 'benchmarks', 'out');
mkdirSync(outDir, { recursive: true });
const outFile = path.join(outDir, 'dotnet-lab-score.json');
writeFileSync(outFile, JSON.stringify(report, null, 2));
console.log(`TP ${tp}  FP ${fp}  FN ${fn}  TN ${tn}  accuracy ${(detectionAccuracy * 100).toFixed(1)}%  time ${report.processingTimeMs}ms`);
console.log(`wrote ${outFile}`);
if (fn || fp) process.exitCode = 1;

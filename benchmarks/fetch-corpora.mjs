/**
 * Fetch the real-world corpora (Phase 1b, step 7).
 *
 * Each corpus is a public, deliberately vulnerable application, pinned to one commit and fetched as a
 * source tarball from GitHub. Nothing is stored in the repository: the tarballs and their unpacked
 * source live in local application data (outside OneDrive), and only the pins and checksums are
 * committed, in benchmarks/corpora.lock.json. The first fetch records each tarball's SHA-256; every
 * later fetch must match it, so the scores always come from the same code.
 *
 * Only applications whose licence allows copying and running tools over them are listed.
 *
 *   node --import tsx benchmarks/fetch-corpora.mjs            fetch what is missing, verify the rest
 *   node --import tsx benchmarks/fetch-corpora.mjs --only dvwa
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const LOCK = path.join(repo, 'benchmarks/corpora.lock.json');

/** Approved on 27 Sep 2026: one application per language. */
export const CORPORA = [
  { id: 'benchmark-java', repo: 'OWASP-Benchmark/BenchmarkJava', sha: '20cbf3d11123347e47ed89541e6942836def53f7', licence: 'GPL-2.0', languages: ['java'] },
  { id: 'nodegoat', repo: 'OWASP/NodeGoat', sha: 'c5cb68a7084e4ae7dcc60e6a98768720a81841e8', licence: 'Apache-2.0', languages: ['js'] },
  { id: 'dvwa', repo: 'digininja/DVWA', sha: 'b496a5d3de6b967410155e1b7d3e51e9d035eb22', licence: 'GPL-3.0', languages: ['php'] },
  { id: 'railsgoat', repo: 'OWASP/railsgoat', sha: 'f5951f13089d85c979de09e7da3c8c0fb982f94a', licence: 'MIT', languages: ['ruby'] },
  { id: 'pygoat', repo: 'adeyosemanputra/pygoat', sha: '19d17cc8874861142b330636d068bbde54e86b85', licence: 'MIT', languages: ['python'] },
  { id: 'dvcsharp-api', repo: 'appsecco/dvcsharp-api', sha: '76c1de3c9d8d9c2e8ec0b50abe3b198a4330d7fc', licence: 'MIT', languages: ['csharp'] },
  { id: 'go-test-bench', repo: 'Contrast-Security-OSS/go-test-bench', sha: '92445700823205281369911a72b7127f18c8c9ed', licence: 'MIT', languages: ['go'] },
  // Approved on 28 Sep 2026: a second application for PHP and for Go.
  { id: 'mutillidae', repo: 'webpwnized/mutillidae', sha: '126a1fdb4ff977f87e980d018f0def477afc3d5d', licence: 'GPL-3.0', languages: ['php'] },
  { id: 'go-dvwa', repo: 'sqreen/go-dvwa', sha: '822f4bf8d04972fc7af221e713726174a4ef10f4', licence: 'MIT', languages: ['go'] },
  // Approved on 28 Sep 2026: Angular and Express, for the framework coverage (React, Express, .NET, Angular).
  { id: 'juice-shop', repo: 'juice-shop/juice-shop', sha: '1618a611b173b4bf114028e6e02549950606e29d', licence: 'MIT', languages: ['js'] },
];

/** Where the corpora live: local application data, unless AISE_CORPORA_DIR says otherwise. */
export function corporaDir() {
  if (process.env.AISE_CORPORA_DIR) return process.env.AISE_CORPORA_DIR;
  if (process.env.LOCALAPPDATA) return path.join(process.env.LOCALAPPDATA, 'spectra', 'corpora');
  return path.join(os.homedir(), '.cache', 'spectra', 'corpora');
}

/** The unpacked source of a corpus, or null when it has not been fetched. */
export function corpusRoot(id) {
  const marker = path.join(corporaDir(), id, 'root.txt');
  return fs.existsSync(marker) ? fs.readFileSync(marker, 'utf8').trim() : null;
}

function readLock() {
  return fs.existsSync(LOCK) ? JSON.parse(fs.readFileSync(LOCK, 'utf8')) : {};
}

async function fetchOne(corpus, lock) {
  const dir = path.join(corporaDir(), corpus.id);
  const tarball = path.join(dir, `${corpus.sha}.tar.gz`);
  fs.mkdirSync(dir, { recursive: true });

  if (!fs.existsSync(tarball)) {
    const url = `https://codeload.github.com/${corpus.repo}/tar.gz/${corpus.sha}`;
    const response = await fetch(url);
    if (!response.ok) throw new Error(`${corpus.id}: ${url} answered ${response.status}`);
    fs.writeFileSync(tarball, Buffer.from(await response.arrayBuffer()));
  }

  const bytes = fs.readFileSync(tarball);
  const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
  const pinned = lock[corpus.id];
  if (pinned && (pinned.sha !== corpus.sha || pinned.sha256 !== sha256)) {
    throw new Error(`${corpus.id}: the tarball does not match benchmarks/corpora.lock.json (expected ${pinned.sha256}, got ${sha256})`);
  }
  lock[corpus.id] = { repo: corpus.repo, sha: corpus.sha, licence: corpus.licence, sha256, bytes: bytes.length, ...(pinned ? { recorded: pinned.recorded } : { recorded: new Date().toISOString() }) };

  if (!corpusRoot(corpus.id)) {
    // Unpacked with the same extractor the product uses for uploads: no links, no escaping paths.
    const { safeExtract } = await import(pathToFileURL(path.join(repo, 'apps/api/src/services/scan/safeExtract.ts')).href);
    const { DEFAULT_LIMITS } = await import(pathToFileURL(path.join(repo, 'apps/api/src/services/scan/limits.ts')).href);
    const dest = path.join(dir, 'src');
    const result = await safeExtract(tarball, dest, { ...DEFAULT_LIMITS, maxMembers: 400_000, unpackDeadlineMs: 10 * 60_000 });
    fs.writeFileSync(path.join(dir, 'root.txt'), result.rootPrefix ? path.join(dest, result.rootPrefix) : dest);
    console.log(`${corpus.id.padEnd(15)} ${String(result.files).padStart(6)} files  ${(bytes.length / 1024 / 1024).toFixed(1)} MB  unpacked`);
  } else {
    console.log(`${corpus.id.padEnd(15)} already unpacked, checksum verified`);
  }
}

async function main() {
  const only = process.argv.includes('--only') ? process.argv[process.argv.indexOf('--only') + 1].split(',') : null;
  const lock = readLock();
  for (const corpus of CORPORA) {
    if (only && !only.includes(corpus.id)) continue;
    await fetchOne(corpus, lock);
  }
  fs.writeFileSync(LOCK, `${JSON.stringify(lock, null, 2)}\n`);
  console.log(`corpora in ${corporaDir()}; pins and checksums in benchmarks/corpora.lock.json`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    console.error(error.message);
    process.exit(1);
  });
}

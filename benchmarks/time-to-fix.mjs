/**
 * End-to-end time-to-fix benchmark (WP-7):
 *
 *   npm run bench:time-to-fix
 *
 * Runs `samples/vulnerable-mern` 5 times through SPECTRA's HTTP routes in-process (app.inject), with a fake GitHub transport:
 *   upload -> scan + analyze -> approve -> generate -> static proof -> deliver -> open PR (mock GitHub)
 *
 * Reports per-stage and end-to-end median and p90 latencies alongside hardware/environment specs
 * and cited external baselines (checked 2026-12-01), writing `benchmarks/out/time-to-fix.md` and
 * `benchmarks/out/time-to-fix.json`.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const apiDir = path.join(repo, 'apps', 'api');
const srcUrl = (rel) => pathToFileURL(path.join(apiDir, 'src', rel)).href;
const testUrl = (rel) => pathToFileURL(path.join(apiDir, 'test', rel)).href;

const ITERATIONS = 5;
const DATABASE = 'spectra_bench_ttf';
const TEMP_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'spectra-bench-ttf-'));

process.env.AISE_PG_HOST ??= '127.0.0.1';
process.env.AISE_PG_PORT ??= '5433';
process.env.AISE_PG_ADMIN_USER ??= 'postgres';
process.env.AISE_PG_ADMIN_PASSWORD ??= 'postgres';
process.env.AISE_PG_APP_USER ??= 'aise_app';
process.env.AISE_PG_APP_PASSWORD ??= 'aise_app';
process.env.AISE_PG_SCHEMA ??= 'spectra';
process.env.AISE_PG_SSL ??= 'disable';
process.env.AISE_PG_DATABASE = DATABASE;
process.env.ARTIFACTS_DIR = path.join(TEMP_ROOT, 'artifacts');
process.env.AISE_OSV_SNAPSHOT = path.join(repo, 'data', 'osv', 'snapshot.json');
process.env.SPECTRA_CONTAINERS = 'off';
process.env.SPECTRA_HOST_RUN = 'off';
process.env.AI_TRIAGE_ENABLED = 'false';
process.env.AI_EXPLAIN_ENABLED = 'false';
process.env.AI_PYTHON_ENABLED = 'false';
process.env.AI_PROVIDER = 'null';

const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
process.env.GITHUB_APP_ID = '9901';
process.env.GITHUB_APP_PRIVATE_KEY = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

const host = process.env.AISE_PG_HOST;
if (!['127.0.0.1', 'localhost', '::1'].includes(host)) {
  throw new Error(`bench:time-to-fix refuses non-local database host "${host}".`);
}

function isPortOpen(targetHost, port) {
  return new Promise((resolve) => {
    const sock = net.createConnection({ host: targetHost, port });
    sock.once('connect', () => {
      sock.destroy();
      resolve(true);
    });
    sock.once('error', () => resolve(false));
  });
}

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

function stats(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const median = sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  const p90 = percentile(sorted, 90);
  const round = (n) => Math.round(n * 100) / 100;
  return {
    medianMs: round(median),
    p90Ms: round(p90),
    medianSec: Math.round((median / 1000) * 1000) / 1000,
    p90Sec: Math.round((p90 / 1000) * 1000) / 1000,
    minMs: round(sorted[0]),
    maxMs: round(sorted[sorted.length - 1]),
  };
}

let startedPg = null;
const port = Number(process.env.AISE_PG_PORT);
if (!(await isPortOpen(host, port))) {
  const { startServer } = await import(pathToFileURL(path.join(repo, 'scripts', 'pg-dev.mjs')).href);
  startedPg = await startServer();
}

const pgPkg = (await import('pg')).default;
async function adminQuery(sql) {
  const c = new pgPkg.Client({
    host,
    port,
    user: process.env.AISE_PG_ADMIN_USER,
    password: process.env.AISE_PG_ADMIN_PASSWORD,
    database: 'postgres',
  });
  await c.connect();
  try {
    await c.query(sql);
  } finally {
    await c.end();
  }
}

await adminQuery(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`);
await adminQuery(`CREATE DATABASE ${DATABASE} ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0`);

const { migrate } = await import(srcUrl('db/migrate.ts'));
await migrate();
const { buildApp } = await import(srcUrl('app.ts'));
const pg = await import(srcUrl('db/pg.ts'));
const { registerTenant } = await import(srcUrl('plugins/auth.ts'));
const { multipart } = await import(testUrl('fixtures/makeZip.ts'));
const { proofBaseline, proveStatically } = await import(srcUrl('services/remediation/fixProof.ts'));
const { detectVulnerabilities } = await import(srcUrl('services/remediation/detector.ts'));
const { readRepository } = await import(srcUrl('services/scan/inventory.ts'));

const SAMPLE_ZIP = path.join(repo, 'samples', 'zips', 'vulnerable-mern.zip');
const SAMPLE_DIR = path.join(repo, 'samples', 'vulnerable-mern');
const { files: sampleFiles } = readRepository(SAMPLE_DIR);
const sampleDetected = detectVulnerabilities(sampleFiles);
const baseProof = proofBaseline(sampleFiles);

const REPO = 'bench-org/vulnerable-mern';
const INSTALLATION = '77001122';
const BASE_SHA = 'a'.repeat(40);
let prSeq = 0;
const refs = new Map();

const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const url = new URL(String(input));
  if (url.hostname === '127.0.0.1' || url.hostname === 'localhost') return realFetch(input, init);
  const method = (init?.method ?? 'GET').toUpperCase();
  const body = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined;
  const p = url.pathname;
  const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json' } });

  if (method === 'POST' && p.endsWith('/access_tokens')) return json({ token: 'ghs_bench', expires_at: new Date(Date.now() + 3_600_000).toISOString() }, 201);
  if (method === 'GET' && p === `/repos/${REPO}`) return json({ default_branch: 'main' });
  if (method === 'GET' && p === `/repos/${REPO}/pulls`) return json([]);
  if (method === 'GET' && p.startsWith(`/repos/${REPO}/git/ref/heads/`)) return json({ message: 'Not Found' }, 404);
  if (method === 'GET' && p === `/repos/${REPO}/git/commits/${BASE_SHA}`) return json({ sha: BASE_SHA, tree: { sha: 't'.repeat(40) } });
  if (method === 'POST' && p === `/repos/${REPO}/git/trees`) return json({ sha: 'u'.repeat(40) }, 201);
  if (method === 'POST' && p === `/repos/${REPO}/git/commits`) return json({ sha: `b${String(prSeq + 1).padStart(39, '0')}` }, 201);
  if (method === 'POST' && p === `/repos/${REPO}/git/refs`) {
    refs.set(String(body.ref).replace('refs/heads/', ''), body.sha);
    return json({ ref: body.ref, object: { sha: body.sha } }, 201);
  }
  if (method === 'POST' && p === `/repos/${REPO}/pulls`) {
    prSeq += 1;
    return json(
      {
        number: prSeq,
        html_url: `https://github.com/${REPO}/pull/${prSeq}`,
        state: 'open',
        merged: false,
        merged_at: null,
        closed_at: null,
        head: { ref: body.head, sha: refs.get(body.head) ?? 'c'.repeat(40) },
        base: { ref: 'main' },
      },
      201
    );
  }
  return json({ message: `unexpected ${method} ${p}` }, 404);
};

let app;
try {
  app = await buildApp({ logger: false });
  const slug = `bench-ttf-${crypto.randomBytes(4).toString('hex')}`;
  const email = `bench@${slug}.test`;
  const password = 'bench-password-1';
  const tenant = await registerTenant({
    name: 'Benchmark Tenant',
    slug,
    ownerEmail: email,
    ownerPassword: password,
    ownerName: 'Bench',
  });
  const loginRes = await app.inject({ method: 'POST', url: '/auth/login', payload: { email, password } });
  if (loginRes.statusCode !== 200) throw new Error(`Login failed: ${loginRes.body}`);
  const token = JSON.parse(loginRes.body).token;
  const authHeaders = { authorization: `Bearer ${token}` };
  const zipBytes = fs.readFileSync(SAMPLE_ZIP);

  const runs = [];
  let lastProjectId = '';
  let lastPrMetrics = null;

  for (let i = 1; i <= ITERATIONS; i++) {
    const t0 = performance.now();
    const { payload, headers } = multipart([{ name: 'file', filename: 'vulnerable-mern.zip', data: zipBytes }]);
    const up = await app.inject({ method: 'POST', url: '/projects/upload', headers: { ...headers, ...authHeaders }, payload });
    if (up.statusCode !== 200) throw new Error(`Upload failed: ${up.body}`);
    const projectId = JSON.parse(up.body).project.id;
    lastProjectId = projectId;
    const tUpload = performance.now() - t0;

    // Mark uploaded project as GitHub-connected so the full PR-open stage runs on the same artifacts
    await pg.withAdmin((c) =>
      c.query(
        `UPDATE spectra.projects SET source = 'github', github_repo_full_name = $1, github_installation_id = $2, default_branch = 'main', github_synced_commit = $3 WHERE id = $4`,
        [REPO, INSTALLATION, BASE_SHA, projectId]
      )
    );

    const tA0 = performance.now();
    const analyzed = await app.inject({ method: 'POST', url: '/remediation/sessions', headers: authHeaders, payload: { projectId } });
    if (analyzed.statusCode !== 201) throw new Error(`Analyze failed: ${analyzed.body}`);
    const session = JSON.parse(analyzed.body).session;
    const tAnalyze = performance.now() - tA0;

    const tAp0 = performance.now();
    const approved = await app.inject({ method: 'POST', url: `/remediation/sessions/${session.id}/approve`, headers: authHeaders, payload: {} });
    if (approved.statusCode !== 200) throw new Error(`Approve failed: ${approved.body}`);
    const tApprove = performance.now() - tAp0;

    const tG0 = performance.now();
    const generated = await app.inject({ method: 'POST', url: `/remediation/sessions/${session.id}/fixes`, headers: authHeaders, payload: {} });
    if (generated.statusCode !== 200) throw new Error(`Generate failed: ${generated.body}`);
    const generatedBody = JSON.parse(generated.body);
    const changeSet = generatedBody.changeSet;
    const tGenerate = performance.now() - tG0;

    const tP0 = performance.now();
    let staticProofPassed = 0;
    for (const f of changeSet.files) {
      let filePassed = f.changes.length > 0;
      for (const c of f.changes) {
        const det = sampleDetected.find(
          (d) => d.file === f.path && d.scope.startLine <= c.lineStart && d.scope.endLine >= c.lineEnd
        ) ?? sampleDetected.find((d) => d.file === f.path && Math.abs(d.scope.startLine - c.lineStart) <= 2);
        const cweNum = Number(String(c.cweId || '').replace(/\D/g, ''));
        const target = {
          kind: 'code',
          vulnClass: det ? det.vulnClass : 'nosql-operator-injection',
          cwe: Number.isFinite(cweNum) && cweNum > 0 ? [cweNum] : [],
          startLine: c.lineStart ?? 1,
          endLine: c.lineEnd ?? 1,
        };
        const proof = await proveStatically({
          files: sampleFiles,
          baseline: baseProof,
          file: f.path,
          fixed: f.after,
          target,
          guards: { ok: true, guard: 'all' },
        });
        if (!proof.passed) filePassed = false;
      }
      if (filePassed) staticProofPassed += 1;
    }
    const tProof = performance.now() - tP0;
    if (staticProofPassed !== changeSet.files.length) {
      throw new Error(`Static proof failed on iteration ${i}: ${staticProofPassed}/${changeSet.files.length} files passed`);
    }

    const tD0 = performance.now();
    const delivered = await app.inject({ method: 'POST', url: `/remediation/sessions/${session.id}/deliver`, headers: authHeaders, payload: { confirm: true } });
    if (delivered.statusCode !== 200) throw new Error(`Deliver failed: ${delivered.body}`);
    const deliveryId = JSON.parse(delivered.body).delivery.deliveryId;
    const tDeliver = performance.now() - tD0;

    const tPr0 = performance.now();
    const opened = await app.inject({ method: 'POST', url: `/remediation/sessions/${session.id}/pull-request`, headers: authHeaders, payload: { deliveryId } });
    if (opened.statusCode !== 201) throw new Error(`PR open failed: ${opened.body}`);
    const tPr = performance.now() - tPr0;

    const totalMs = tUpload + tAnalyze + tApprove + tGenerate + tProof + tDeliver + tPr;
    runs.push({
      iteration: i,
      findingsDetected: generatedBody.session.counts.findings,
      fixesGenerated: generatedBody.session.counts.fixed,
      filesChanged: changeSet.files.length,
      staticProofFilesPassed: staticProofPassed,
      uploadMs: Math.round(tUpload * 100) / 100,
      scanAnalyzeMs: Math.round(tAnalyze * 100) / 100,
      approveMs: Math.round(tApprove * 100) / 100,
      generateMs: Math.round(tGenerate * 100) / 100,
      staticProofMs: Math.round(tProof * 100) / 100,
      deliverMs: Math.round(tDeliver * 100) / 100,
      openPrMs: Math.round(tPr * 100) / 100,
      totalMs: Math.round(totalMs * 100) / 100,
    });
  }

  const metricsRes = await app.inject({ method: 'GET', url: `/remediation/metrics/pull-requests?projectId=${lastProjectId}`, headers: authHeaders });
  if (metricsRes.statusCode === 200) lastPrMetrics = JSON.parse(metricsRes.body);

  const stages = {
    upload: stats(runs.map((r) => r.uploadMs)),
    scanAnalyze: stats(runs.map((r) => r.scanAnalyzeMs)),
    approve: stats(runs.map((r) => r.approveMs)),
    generate: stats(runs.map((r) => r.generateMs)),
    staticProof: stats(runs.map((r) => r.staticProofMs)),
    deliver: stats(runs.map((r) => r.deliverMs)),
    openPr: stats(runs.map((r) => r.openPrMs)),
    endToEnd: stats(runs.map((r) => r.totalMs)),
  };

  const machine = {
    platform: `${os.platform()} ${os.release()} (${os.arch()})`,
    nodeVersion: process.version,
    cpuModel: os.cpus()[0]?.model ?? 'unknown',
    cpuCount: os.cpus().length,
    totalMemoryGb: Math.round((os.totalmem() / 1024 ** 3) * 10) / 10,
    database: `Local PostgreSQL on ${host}:${port}`,
    githubClient: 'Local in-process fake GitHub HTTP handler (zero network latency)',
  };

  const summary = {
    generatedAt: new Date().toISOString(),
    sample: 'samples/vulnerable-mern (samples/zips/vulnerable-mern.zip)',
    iterations: ITERATIONS,
    reproduce: 'npm run bench:time-to-fix',
    machine,
    findingsPerRun: runs[0]?.findingsDetected ?? 0,
    fixesPerRun: runs[0]?.fixesGenerated ?? 0,
    apiDetectToPrMinutesMetric: lastPrMetrics?.medianMinutesDetectToPr ?? null,
    stages,
    runs,
    industryBaselines: [
      {
        scope: 'Inline PR-time alerts (warm context)',
        source: 'GitHub Copilot Autofix GA Telemetry (Aug 2024 / Jan 2025, checked 2026-12-01)',
        url: 'https://github.blog/news-insights/product-news/secure-code-more-than-three-times-faster-with-copilot-autofix/',
        manualMedian: '90 minutes overall (nearly 3 hours XSS; 3.7 hours SQLi)',
        autofixMedian: '28 minutes overall (22 min XSS; 18 min SQLi)',
      },
      {
        scope: 'Repository-wide critical backlog alerts',
        source: 'GitHub Octoverse 2025 (updated Feb 2026, checked 2026-12-01)',
        url: 'https://github.blog/news-insights/octoverse/octoverse-a-new-developer-joins-github-every-second-as-ai-leads-typescript-to-1/',
        manualAverage: '26 days in 2025 (down from 37 days in 2024)',
      },
      {
        scope: 'Enterprise multi-scanner backlog survival half-life',
        source: 'Veracode State of Software Security 2026 (checked 2026-12-01)',
        url: 'https://www.veracode.com/wp-content/uploads/2026-State-of-Software-Security-Report.pdf',
        halfLife: '243 days across all scan types (358 days for third-party SCA)',
      },
    ],
  };

  const md = [
    '# Measured Time-to-Fix Benchmark (`vulnerable-mern`)',
    '',
    `Run on ${summary.generatedAt.slice(0, 10)} across **${ITERATIONS} consecutive runs** of \`samples/vulnerable-mern\` through SPECTRA's HTTP routes, run locally in-process with a fake GitHub transport (upload, scan/analyze, approve, generate, static proof, deliver, open PR).`,
    '',
    'Reproduce:',
    '',
    '```bash',
    'npm run bench:time-to-fix',
    '```',
    '',
    '## Summary Latencies (5 iterations)',
    '',
    '| Stage | Median (ms) | Median (s) | p90 (ms) | p90 (s) |',
    '|---|---:|---:|---:|---:|',
    `| 1. Upload (\`POST /projects/upload\`) | ${stages.upload.medianMs} | ${stages.upload.medianSec} | ${stages.upload.p90Ms} | ${stages.upload.p90Sec} |`,
    `| 2. Scan & Analyze (\`POST /remediation/sessions\`) | ${stages.scanAnalyze.medianMs} | ${stages.scanAnalyze.medianSec} | ${stages.scanAnalyze.p90Ms} | ${stages.scanAnalyze.p90Sec} |`,
    `| 3. Approve (\`POST /approve\`) | ${stages.approve.medianMs} | ${stages.approve.medianSec} | ${stages.approve.p90Ms} | ${stages.approve.p90Sec} |`,
    `| 4. Generate Fixes (\`POST /fixes\`) | ${stages.generate.medianMs} | ${stages.generate.medianSec} | ${stages.generate.p90Ms} | ${stages.generate.p90Sec} |`,
    `| 5. Static Proof (\`proveStatically\`) | ${stages.staticProof.medianMs} | ${stages.staticProof.medianSec} | ${stages.staticProof.p90Ms} | ${stages.staticProof.p90Sec} |`,
    `| 6. Deliver Bundle (\`POST /deliver\`) | ${stages.deliver.medianMs} | ${stages.deliver.medianSec} | ${stages.deliver.p90Ms} | ${stages.deliver.p90Sec} |`,
    `| 7. Open PR (\`POST /pull-request\`) | ${stages.openPr.medianMs} | ${stages.openPr.medianSec} | ${stages.openPr.p90Ms} | ${stages.openPr.p90Sec} |`,
    `| **End-to-end (detect-to-PR open)** | **${stages.endToEnd.medianMs}** | **${stages.endToEnd.medianSec}** | **${stages.endToEnd.p90Ms}** | **${stages.endToEnd.p90Sec}** |`,
    '',
    `- Findings detected & fixed per run: **${summary.findingsPerRun} detected / ${summary.fixesPerRun} fixed** (\`server.js\` + \`src/Comment.jsx\`)`,
    `- API metric from the same local run: \`GET /remediation/metrics/pull-requests\` \`medianMinutesDetectToPr\`: **${summary.apiDetectToPrMinutesMetric ?? 'n/a'} min**`,
    '',
    '## Test Environment',
    '',
    `- OS: \`${machine.platform}\``,
    `- Node: \`${machine.nodeVersion}\``,
    `- CPU: \`${machine.cpuModel}\` (${machine.cpuCount} logical cores), RAM: ${machine.totalMemoryGb} GB`,
    `- Database: ${machine.database}`,
    `- GitHub transport: ${machine.githubClient}`,
    '',
    '## Published Industry Baselines (checked 2026-12-01)',
    '',
    '- **Inline PR-time manual remediation (warm context):** **90 minutes (1.5 hours)** median overall for new CodeQL pull-request alerts (**nearly 3 hours** for XSS, **3.7 hours** for SQL injection), compared with **28 minutes** overall (**22 minutes** XSS, **18 minutes** SQLi) using GitHub Copilot Autofix — [GitHub Blog (Aug 2024 / Jan 2025)](https://github.blog/news-insights/product-news/secure-code-more-than-three-times-faster-with-copilot-autofix/).',
    '- **Repository-wide critical backlog average:** **26 days** average fix time for critical vulnerabilities in 2025 (down 30% from **37 days** in 2024) — [GitHub Octoverse 2025](https://github.blog/news-insights/octoverse/octoverse-a-new-developer-joins-github-every-second-as-ai-leads-typescript-to-1/).',
    '- **Enterprise backlog fix half-life:** **243 days** across all scan types (**358 days** for third-party SCA) across 1.6M apps — [Veracode 2026 State of Software Security](https://www.veracode.com/wp-content/uploads/2026-State-of-Software-Security-Report.pdf).',
    '',
    '## Scope & Caveats',
    '',
    '- Measures **local detect-to-PR-open time** (excluding remote GitHub API network round-trips, CI runner wait time, and human review/merge latency).',
    '- `vulnerable-mern` is a compact sample repository; timings for larger repositories were not measured here. Container build verification was disabled for this run (`SPECTRA_CONTAINERS=off`).',
    '',
  ].join('\n');

  const outDir = path.join(repo, 'benchmarks', 'out');
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, 'time-to-fix.md'), md);
  fs.writeFileSync(path.join(outDir, 'time-to-fix.json'), JSON.stringify(summary, null, 2) + '\n');
  console.log(md);
} finally {
  globalThis.fetch = realFetch;
  if (app) await app.close();
  await pg.closePools();
  await adminQuery(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`).catch(() => {});
  if (startedPg) {
    const { stopServer } = await import(pathToFileURL(path.join(repo, 'scripts', 'pg-dev.mjs')).href);
    await stopServer(startedPg);
  }
  fs.rmSync(TEMP_ROOT, { recursive: true, force: true, maxRetries: 3 });
}

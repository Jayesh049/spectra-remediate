/**
 * Risk v1 against risk v2 on real code (Phase 2, WP-2.3): how many findings each says to look at now.
 *
 * Phase 2's exit gate asks for at least 60% fewer findings that must be looked at. This is a proxy
 * for it: every corpus and sample is scanned the way the product scans an upload (all analyzers on),
 * and per project it counts
 *   v1  findings in the critical or high band (the Phase 1 score), and by severity, for reference
 *   v2  findings in Act and Attend (the buckets that mean "fix now" and "fix this sprint")
 * The real gate needs partner repositories and WP-2.2's "not reachable" verdicts; without them the
 * reduction comes only from exploit data, the weakness class and exposure, so expect less than 60%.
 *
 *   npm run bench:risk                    exploit feeds from the test fixtures
 *   npm run bench:risk -- --feeds real    the EPSS and KEV copies feeds:import downloaded
 *   npm run bench:risk -- --keep          keep the database afterwards, to look at it
 *
 * It works in a database of its own (spectra_bench) on the local server, created in UTF8 and dropped
 * at the end, and refuses any other host. The scanner reads the advisory snapshot it always reads.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { CORPORA, corpusRoot } from './fetch-corpora.mjs';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const api = path.join(repo, 'apps', 'api');
const src = (file) => pathToFileURL(path.join(api, 'src', file)).href;
const DATABASE = 'spectra_bench';
const args = process.argv.slice(2);
const feeds = args.includes('--feeds') ? args[args.indexOf('--feeds') + 1] : 'fixtures';
if (!['fixtures', 'real'].includes(feeds)) throw new Error('--feeds must be fixtures or real');

process.env.AISE_PG_DATABASE = DATABASE;
process.env.ARTIFACTS_DIR = path.join(repo, '.tmp', 'bench-risk', 'artifacts');

const pgModule = await import(src('db/pg.ts'));
const settings = pgModule.pgSettings();
if (!['127.0.0.1', 'localhost'].includes(settings.host)) {
  throw new Error(`bench:risk only runs against the local PostgreSQL; AISE_PG_HOST is ${settings.host}`);
}

const pg = (await import('pg')).default;
async function adminQuery(sql) {
  const client = new pg.Client({ host: settings.host, port: settings.port, user: settings.adminUser, password: settings.adminPassword, database: 'postgres' });
  await client.connect();
  try {
    await client.query(sql);
  } finally {
    await client.end();
  }
}

await adminQuery(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`);
await adminQuery(`CREATE DATABASE ${DATABASE} ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0`);

const { migrate } = await import(src('db/migrate.ts'));
await migrate();
const { registerTenant } = await import(src('plugins/auth.ts'));
const { readRepository } = await import(src('services/scan/inventory.ts'));
const { runScan } = await import(src('services/scan/pipeline.ts'));
const { registerDefaultAnalyzers } = await import(src('analyzers/index.ts'));
const { runImport, parseArgs } = await import(src('services/feeds/cli.ts'));
const { loadSnapshot } = await import(src('services/scan/osv.ts'));

const feedArgs = feeds === 'fixtures' ? ['--fixtures', path.join(api, 'test', 'fixtures', 'feeds')] : [];
await runImport(parseArgs(['--only', 'symbols,epss,kev', '--no-snapshot', '--no-rescore', ...feedArgs]));
const snapshot = loadSnapshot();

const projects = [
  ...CORPORA.map((c) => ({ id: c.id, root: corpusRoot(c.id), kind: 'corpus' })),
  { id: 'vulnerable-mern', root: path.join(repo, 'samples', 'vulnerable-mern'), kind: 'sample' },
  { id: 'vulnerable-mean', root: path.join(repo, 'samples', 'vulnerable-mean'), kind: 'sample' },
  { id: 'vulnerable-dotnet', root: path.join(repo, 'samples', 'vulnerable-dotnet'), kind: 'sample' },
  { id: 'benchmark-corpus', root: path.join(repo, 'benchmarks', 'corpus', 'vulnerable'), kind: 'sample' },
];

const tenant = await registerTenant({ name: 'Risk benchmark', slug: `bench-${Date.now().toString(36)}`, ownerEmail: 'bench@risk.bench', ownerPassword: `bench-${Date.now()}`, ownerName: 'Bench' });
const registry = registerDefaultAnalyzers();
const results = [];

for (const project of projects) {
  if (!project.root || !fs.existsSync(project.root)) {
    console.log(`${project.id.padEnd(18)} not on this machine, skipped`);
    continue;
  }
  const started = Date.now();
  const projectId = `bench-${project.id}`;
  const { files, inventory } = readRepository(project.root);
  const skipped = inventory.filter((entry) => entry.kind === 'skipped');
  const now = new Date().toISOString();
  const row = await pgModule.withTenant(tenant.tenantId, tenant.userId, async () => {
    await pgModule.exec(
      `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
       VALUES ($1, $2, $3, 'upload', 'folder_bundle', 'unknown', 'unknown', 'main', $4, $4)`,
      [projectId, tenant.tenantId, project.id, now]
    );
    const summary = await runScan({
      tenantId: tenant.tenantId,
      projectId,
      projectName: project.id,
      commitSha: 'b'.repeat(40),
      trigger: 'manual',
      isDefaultBranch: true,
      files,
      skipped,
      actorUserId: tenant.userId,
      analyzers: registry,
    });
    const counts = await pgModule.q(
      `SELECT
         count(*)::int AS total,
         count(*) FILTER (WHERE f.risk ? 'band')::int AS scored_v1,
         count(*) FILTER (WHERE f.risk->>'band' IN ('critical','high'))::int AS v1_band,
         count(*) FILTER (WHERE f.risk ? 'band' AND f.severity IN ('critical','high'))::int AS v1_severity,
         count(*) FILTER (WHERE f.risk ? 'band' AND r.bucket = 'act')::int AS act,
         count(*) FILTER (WHERE f.risk ? 'band' AND r.bucket = 'attend')::int AS attend,
         count(*) FILTER (WHERE f.risk ? 'band' AND r.bucket = 'track_star')::int AS track_star,
         count(*) FILTER (WHERE f.risk ? 'band' AND r.bucket = 'track')::int AS track,
         count(*) FILTER (WHERE NOT f.risk ? 'band')::int AS analyzer_only,
         count(*) FILTER (WHERE NOT f.risk ? 'band' AND r.bucket IN ('act','attend'))::int AS analyzer_only_act_attend,
         count(*) FILTER (WHERE r.finding_id IS NULL)::int AS unscored
       FROM scan_findings f
       LEFT JOIN finding_risk r ON r.tenant_id = f.tenant_id AND r.finding_id = f.id
      WHERE f.tenant_id = $1 AND f.project_id = $2 AND f.status IN ('open','confirmed')`,
      [tenant.tenantId, projectId]
    );
    return { counts: counts[0], riskV2: summary.stats.riskV2 };
  });
  const c = row.counts;
  const lookNow = c.act + c.attend;
  const reduction = c.v1_band ? 1 - lookNow / c.v1_band : null;
  results.push({ project: project.id, kind: project.kind, files: Object.keys(files).length, ...c, lookNow, reduction, projectExposure: row.riskV2?.projectExposure?.exposure ?? null, ok: row.riskV2?.ok ?? false, seconds: Math.round((Date.now() - started) / 100) / 10 });
  console.log(
    `${project.id.padEnd(18)} v1 critical+high ${String(c.v1_band).padStart(4)}  v2 act ${String(c.act).padStart(3)} attend ${String(c.attend).padStart(4)}  ` +
      `reduction ${reduction === null ? '  n/a' : `${(reduction * 100).toFixed(0).padStart(4)}%`}  (${((Date.now() - started) / 1000).toFixed(1)} s)`
  );
}

const sum = (key) => results.reduce((n, r) => n + (r[key] ?? 0), 0);
const totals = {
  v1_band: sum('v1_band'),
  v1_severity: sum('v1_severity'),
  act: sum('act'),
  attend: sum('attend'),
  track_star: sum('track_star'),
  track: sum('track'),
  analyzer_only: sum('analyzer_only'),
  analyzer_only_act_attend: sum('analyzer_only_act_attend'),
  unscored: sum('unscored'),
};
totals.lookNow = totals.act + totals.attend;
totals.reduction = totals.v1_band ? 1 - totals.lookNow / totals.v1_band : null;

const report = {
  generatedAt: new Date().toISOString(),
  feeds: feeds === 'fixtures' ? 'fixtures (test/fixtures/feeds): not real exploit data, only Log4Shell is in KEV' : 'real EPSS and KEV copies from feeds:import',
  advisorySnapshot: snapshot ? { generatedAt: snapshot.generatedAt, advisories: snapshot.advisories.length } : null,
  engine: results.find((r) => r.ok) ? 'risk v2 (apps/api/src/services/risk)' : 'risk v2 did not run',
  caveat:
    'A proxy for the exit gate, not the gate: these are deliberately vulnerable applications, reachability (WP-2.2) is not built so dependency reach is unknown, and exposure is estimated from the code.',
  totals,
  projects: results,
};

const outDir = path.join(repo, 'benchmarks', 'out');
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, 'risk-before-after.json'), `${JSON.stringify(report, null, 1)}\n`);

const pct = (x) => (x === null ? 'n/a' : `${(x * 100).toFixed(0)}%`);
const md = [
  '# Risk v1 against risk v2',
  '',
  `Generated ${report.generatedAt}. Exploit feeds: ${report.feeds}. Advisory snapshot: ${report.advisorySnapshot ? `${report.advisorySnapshot.advisories} advisories, ${report.advisorySnapshot.generatedAt}` : 'none'}.`,
  '',
  `${report.caveat}`,
  '',
  '"Look at now" is Act plus Attend under v2, against the critical and high band under v1. Findings only the analyzers create have no v1 score and are counted separately.',
  '',
  '| Project | v1 critical+high | v1 by severity | Act | Attend | Track* | Track | Look at now | Reduction | Analyzer-only (Act+Attend) |',
  '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|',
  ...results.map(
    (r) => `| ${r.project} | ${r.v1_band} | ${r.v1_severity} | ${r.act} | ${r.attend} | ${r.track_star} | ${r.track} | ${r.lookNow} | ${pct(r.reduction)} | ${r.analyzer_only} (${r.analyzer_only_act_attend}) |`
  ),
  `| **Total** | **${totals.v1_band}** | **${totals.v1_severity}** | **${totals.act}** | **${totals.attend}** | **${totals.track_star}** | **${totals.track}** | **${totals.lookNow}** | **${pct(totals.reduction)}** | **${totals.analyzer_only} (${totals.analyzer_only_act_attend})** |`,
  '',
];
fs.writeFileSync(path.join(outDir, 'risk-before-after.md'), md.join('\n'));
console.log(`total: v1 critical+high ${totals.v1_band}, v2 act+attend ${totals.lookNow}, reduction ${pct(totals.reduction)}`);
console.log('wrote benchmarks/out/risk-before-after.json and .md');

await pgModule.closePools();
if (!args.includes('--keep')) await adminQuery(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`);

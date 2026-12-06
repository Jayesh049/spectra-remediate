/**
 * B12: corporate isolation negative (aise_app) + positive (aise_finance) probes.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import {
  assertCorporateIsolation,
  assertFinanceRoleAccess,
  CORPORATE_TABLE_PROBES,
  diligenceScriptHooks,
  grantCatalogue,
  hydrateChecklist,
  runExitIsolationProbe,
} from '../src/services/exit/metricsGate';
import { closeDatabase, prepareDatabase } from './helpers/db';

describe('T-P8-ISO exit isolation (B12)', () => {
  before(async () => {
    await prepareDatabase();
  });

  after(async () => {
    await closeDatabase();
  });

  test('T-P8-ISO-01 unified probe list covers both 0038 table vocabularies', () => {
    assert.ok(CORPORATE_TABLE_PROBES.includes('metrics.customer'));
    assert.ok(CORPORATE_TABLE_PROBES.includes('metrics.saas_snapshots'));
    assert.ok(CORPORATE_TABLE_PROBES.includes('legal.contract'));
    assert.ok(CORPORATE_TABLE_PROBES.includes('legal.ip_assignments'));
    assert.equal(CORPORATE_TABLE_PROBES.length, 10);
  });

  test('T-P8-ISO-02 aise_app cannot read metrics or legal tables', async () => {
    const isolation = await assertCorporateIsolation();
    assert.equal(isolation.ok, true, isolation.detail);
    assert.equal(isolation.metricsReadable, false);
    assert.equal(isolation.legalReadable, false);
    assert.ok(isolation.probes.every((p) => !p.readable));
  });

  test('T-P8-ISO-03 aise_finance can read all corporate tables (positive probe)', async () => {
    const finance = await assertFinanceRoleAccess();
    assert.notEqual(finance.skipped, true, finance.detail);
    assert.equal(finance.ok, true, finance.detail);
    assert.ok(finance.probes.filter((p) => p.table.startsWith('metrics.')).every((p) => p.readable));
    assert.ok(finance.probes.filter((p) => p.table.startsWith('legal.')).every((p) => p.readable));
  });

  test('T-P8-ISO-04 grant catalogue: app denied, finance allowed', async () => {
    const grants = await grantCatalogue();
    assert.equal(grants.appDeniedOnMetrics, true);
    assert.equal(grants.appDeniedOnLegal, true);
    assert.equal(grants.financeSelectOnMetrics, true);
    assert.equal(grants.financeSelectOnLegal, true);
  });

  test('T-P8-ISO-05 runExitIsolationProbe aggregates green', async () => {
    const summary = await runExitIsolationProbe();
    assert.equal(summary.ok, true);
  });

  test('T-P8-CHK-01 hydrateChecklist marks engineering probes pass when isolation green', () => {
    const items = hydrateChecklist(true, true);
    const eng = items.filter((c) => c.owner === 'engineering');
    assert.ok(eng.length >= 3);
    assert.ok(eng.every((c) => c.status === 'pass'));
  });

  test('T-P8-CHK-02 founder diligence rows stay planned', () => {
    const items = hydrateChecklist(true, true);
    const founder = items.filter((c) => c.owner === 'founder');
    assert.ok(founder.length >= 2);
    assert.ok(founder.every((c) => c.status === 'planned'));
  });

  test('T-P8-DIL-01 diligence hooks expose exit-isolation-probe for engineering', async () => {
    const hooks = diligenceScriptHooks();
    const probe = hooks.find((h) => h.id === 'exit-isolation-probe');
    assert.ok(probe);
    assert.equal(probe?.owner, 'engineering');
    assert.equal(probe?.status, 'hook');
    assert.ok(probe?.command.includes('exit_isolation_probe'));
    // npm script + CLI entry stay wired for Bar B / diligence (T-P8-ISO-05 covers the probe body).
    const fs = await import('node:fs');
    const { spawnSync } = await import('node:child_process');
    const { fileURLToPath, pathToFileURL } = await import('node:url');
    const pkgPath = fileURLToPath(new URL('../package.json', import.meta.url));
    const cliPath = fileURLToPath(new URL('../src/services/exit/probeCli.ts', import.meta.url));
    const gateUrl = pathToFileURL(fileURLToPath(new URL('../src/services/exit/metricsGate.ts', import.meta.url))).href;
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    assert.equal(pkg.scripts?.['exit:probe'], 'tsx src/services/exit/probeCli.ts');
    assert.ok(fs.existsSync(cliPath));
    // Smoke-load the probe implementation module (not probeCli — that runs main() against PG).
    const smoke = spawnSync(
      process.execPath,
      ['--import', 'tsx', '--eval', `await import(${JSON.stringify(gateUrl)})`],
      { encoding: 'utf8', timeout: 20_000, cwd: fileURLToPath(new URL('..', import.meta.url)) },
    );
    assert.equal(smoke.status, 0, `metricsGate import failed: ${smoke.stderr || smoke.stdout}`);

    // Diligence CLI exit 0 + keys-only transcript (no MRR) — eng proof inside test:exit.
    const repoRoot = fileURLToPath(new URL('../../..', import.meta.url));
    const probeScript = fileURLToPath(new URL('../../../scripts/exit_isolation_probe.mjs', import.meta.url));
    assert.ok(fs.existsSync(probeScript), probeScript);
    const cli = spawnSync(process.execPath, [probeScript], {
      encoding: 'utf8',
      timeout: 60_000,
      cwd: repoRoot,
      env: { ...process.env },
    });
    assert.equal(cli.status, 0, `exit_isolation_probe failed: ${cli.stderr || cli.stdout}`);
    const transcript = JSON.parse((cli.stdout || '').trim());
    assert.equal(transcript.ok, true, JSON.stringify(transcript));
    // Keys-only diligence transcript: booleans/structure, no commercial amount fields.
    assert.equal(Object.hasOwn(transcript, 'mrr'), false);
    assert.equal(Object.hasOwn(transcript, 'arr'), false);
    assert.equal(Object.hasOwn(transcript, 'revenue'), false);
    assert.equal(typeof transcript.ok, 'boolean');
  });
});
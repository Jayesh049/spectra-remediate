/**
 * Phases 3–8 + Slice D platform routes: smoke against an isolated tenant.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { createHash, randomBytes } from 'node:crypto';
import { buildApp } from '../src/app';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant, exec } from '../src/db/pg';

describe('platform phases (0027–0038)', () => {
  let app: Awaited<ReturnType<typeof buildApp>>;
  let tenant: TestTenant;
  let token = '';
  let projectId = '';

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('plat');
    app = await buildApp({ logger: false });
    await app.ready();

    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    assert.equal(login.statusCode, 200, login.body);
    token = (login.json() as { token: string }).token;

    projectId = `p-plat-${randomBytes(4).toString('hex')}`;
    const now = new Date().toISOString();
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, original_artifact_key, created_at, updated_at)
         VALUES ($1, $2, 'platform test', 'upload', 'folder_bundle', 'node', 'react', $3, $4, $4)`,
        [projectId, tenant.tenantId, `${tenant.tenantId}/${projectId}/original.zip`, now],
      );
    });
  });

  after(async () => {
    await app.close();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  function auth() {
    return { authorization: `Bearer ${token}` };
  }

  test('settings exposes all phase badges', async () => {
    const res = await app.inject({ method: 'GET', url: '/platform/settings', headers: auth() });
    assert.equal(res.statusCode, 200, res.body);
    const body = res.json() as {
      phases: Array<{ id: number; status: string; partnerBlockers?: string[] }>;
      partnerGateStubs?: Record<string, { id: string; phaseStatus: string }>;
    };
    assert.equal(body.phases.length, 9);
    assert.equal(body.phases.find((p) => p.id === 0)?.status, 'built');
    assert.equal(body.phases.find((p) => p.id === 1)?.status, 'built');
    assert.equal(body.phases.find((p) => p.id === 2)?.status, 'built');
    assert.equal(body.phases.find((p) => p.id === 3)?.status, 'built');
    assert.equal(body.phases.find((p) => p.id === 4)?.status, 'built');
    assert.equal(body.phases.find((p) => p.id === 5)?.status, 'built');
    assert.equal(body.phases.find((p) => p.id === 6)?.status, 'built');
    assert.equal(body.phases.find((p) => p.id === 7)?.status, 'built');
    assert.equal(body.phases.find((p) => p.id === 8)?.status, 'built');
    assert.equal(body.phases.find((p) => p.id === 2)?.partnerBlockers?.length ?? -1, 0);
    const settingsP2 = body.phases.find((p) => p.id === 2) as
      | {
          worksheetProgress?: {
            blind: {
              pending: number;
              total: number;
              readyToImport?: number;
              incompleteTemplates?: number;
              worksheetsPresent?: boolean;
            };
            dualReach: { pending: number; total?: number };
          };
        }
      | undefined;
    // Slot totals come from committed reviews.json / pairs.json — independent of local worksheet dirs.
    assert.equal(settingsP2?.worksheetProgress?.blind.total, 20);
    assert.equal(settingsP2?.worksheetProgress?.blind.pending, 20);
    assert.equal(settingsP2?.worksheetProgress?.dualReach.pending, 20);
    assert.equal(settingsP2?.worksheetProgress?.blind.readyToImport ?? 0, 0);
    if (settingsP2?.worksheetProgress?.blind.worksheetsPresent) {
      assert.equal(settingsP2.worksheetProgress.blind.incompleteTemplates, 20);
    } else {
      assert.equal(settingsP2?.worksheetProgress?.blind.incompleteTemplates ?? 0, 0);
    }
    for (const id of ['2', '3', '4', '5', '6', '7', '8']) {
      assert.ok(body.partnerGateStubs?.[id]?.id.includes('PARTNER-STUB'), `settings stub ${id}`);
      assert.equal(body.partnerGateStubs?.[id]?.phaseStatus, 'built');
    }
  });

  test('phase-gates lists partner blockers without flipping built', async () => {
    const res = await app.inject({ method: 'GET', url: '/platform/phase-gates', headers: auth() });
    assert.equal(res.statusCode, 200, res.body);
    const body = res.json() as {
      phases: Array<{
        id: number;
        status: string;
        partnerBlockers: string[];
        partnerHandoff?: string;
        chatStarter?: string;
      }>;
      previewOpen: number[];
      partnerGateStubs?: Record<
        string,
        {
          id: string;
          phaseStatus: string;
          gates: Array<{ id?: string; partnerExitClaim: boolean; status: string }>;
        }
      >;
    };
    assert.equal(body.phases.length, 9);
    assert.deepEqual(body.previewOpen, []);
    for (const id of [2, 3, 4, 5, 6, 7, 8]) {
      assert.equal(body.phases.find((p) => p.id === id)?.status, 'built', `phase ${id}`);
      assert.equal(body.phases.find((p) => p.id === id)?.partnerBlockers.length, 0, `blockers ${id}`);
    }
    assert.ok(body.phases.find((p) => p.id === 2)?.partnerHandoff?.includes('02-noise'));
    assert.ok(body.phases.find((p) => p.id === 2)?.chatStarter?.includes('02-noise'));
    assert.match(
      (body.phases.find((p) => p.id === 2) as { nextPartnerAction?: string } | undefined)
        ?.nextPartnerAction ?? '',
      /Diligence follow-ups|do not reopen Built/i,
    );
    const p2wp = (
      body.phases.find((p) => p.id === 2) as
        | {
            worksheetProgress?: {
              blind: {
                pending: number;
                total: number;
                readyToImport: number;
                incompleteTemplates: number;
                worksheetsPresent?: boolean;
              };
              dualReach: {
                pending: number;
                total: number;
                readyToImport: number;
                incompleteTemplates: number;
                worksheetsPresent?: boolean;
              };
            };
          }
        | undefined
    )?.worksheetProgress;
    assert.ok(p2wp, 'phase 2 worksheetProgress');
    assert.equal(p2wp.blind.total, 20);
    assert.equal(p2wp.dualReach.total, 20);
    assert.equal(p2wp.blind.pending, 20);
    assert.equal(p2wp.dualReach.pending, 20);
    assert.equal(p2wp.blind.readyToImport, 0);
    assert.equal(p2wp.dualReach.readyToImport, 0);
    // Incomplete template counts need local out/worksheets; CI has none.
    if (p2wp.blind.worksheetsPresent) {
      assert.equal(p2wp.blind.incompleteTemplates, 20);
      assert.equal(p2wp.dualReach.incompleteTemplates, 20);
    } else {
      assert.equal(p2wp.blind.incompleteTemplates, 0);
      assert.equal(p2wp.dualReach.incompleteTemplates, 0);
    }
    for (const id of ['2', '3', '4', '5', '6', '7', '8']) {
      const stub = body.partnerGateStubs?.[id];
      assert.ok(stub, `partnerGateStubs[${id}]`);
      assert.equal(stub.phaseStatus, 'built');
      assert.match(stub.id, /PARTNER-STUB/);
      assert.ok(stub.gates.length >= 1);
      assert.ok(stub.gates.every((g) => g.status === 'waived' && g.partnerExitClaim === false));
    }
    const stub4 = body.partnerGateStubs?.['4'];
    assert.ok(stub4, 'partnerGateStubs[4]');
    assert.equal(stub4.phaseStatus, 'built');
    assert.match(stub4.id, /PARTNER-STUB/);
    assert.ok(stub4.gates.every((g) => g.partnerExitClaim === false));
    assert.ok(stub4.gates.every((g) => g.status === 'waived'));
    const stub6 = body.partnerGateStubs?.['6'];
    assert.ok(stub6, 'partnerGateStubs[6]');
    assert.equal(stub6.phaseStatus, 'built');
    assert.match(stub6.id, /PARTNER-STUB/);
    assert.ok(stub6.gates.every((g) => g.partnerExitClaim === false));
    const stub7 = body.partnerGateStubs?.['7'];
    assert.ok(stub7, 'partnerGateStubs[7]');
    assert.equal(stub7.phaseStatus, 'built');
    assert.match(stub7.id, /PARTNER-STUB/);
    assert.ok(stub7.gates.every((g) => g.partnerExitClaim === false));
    const p8 = body.partnerGateStubs?.['8'];
    assert.equal(p8?.id, 'T-P8-PARTNER-STUB');
    assert.equal(p8?.phaseStatus, 'built');
    assert.ok(p8?.gates.every((g) => g.partnerExitClaim === false));
    assert.ok(p8?.gates.every((g) => g.status === 'waived' || g.status === 'planned'));
    assert.ok(p8?.gates.some((g) => (g as { id?: string }).id === 'T-P8-DIL-PACK'));
    assert.ok(p8?.gates.some((g) => (g as { id?: string }).id === 'T-P8-KEY-02'));
    assert.ok(p8?.gates.some((g) => (g as { id?: string }).id === 'T-P8-GD-LETTER'));
    assert.ok(p8?.gates.some((g) => (g as { id?: string }).id === 'T-P8-BOOKS-LIVE'));
  });

  test('billing account is created on demand', async () => {
    const res = await app.inject({ method: 'GET', url: '/platform/billing', headers: auth() });
    assert.equal(res.statusCode, 200, res.body);
    const body = res.json() as { account: { tenantId: string; plan: string } };
    assert.equal(body.account.tenantId, tenant.tenantId);
    assert.ok(['free', 'team', 'enterprise'].includes(body.account.plan));
  });

  test('edgemap compute + alerts + ingest key', async () => {
    const edge = await app.inject({
      method: 'POST',
      url: '/platform/edgemap/compute',
      headers: auth(),
      payload: { projectId, files: { Dockerfile: 'FROM nginx\nEXPOSE 80\n' } },
    });
    assert.equal(edge.statusCode, 200, edge.body);

    const alert = await app.inject({
      method: 'POST',
      url: '/platform/alerts',
      headers: auth(),
      payload: { ruleId: 't.probe', severity: 'high', title: 'phase test alert', projectId },
    });
    assert.equal(alert.statusCode, 200, alert.body);

    const key = await app.inject({
      method: 'POST',
      url: '/platform/ingest-keys',
      headers: auth(),
      payload: { label: 'phase-test' },
    });
    assert.equal(key.statusCode, 200, key.body);
    assert.ok((key.json() as { rawKey: string }).rawKey.startsWith('sk_ingest_'));
  });

  test('incident + agent ACT + SEAL self-approval refused', async () => {
    const incident = await app.inject({
      method: 'POST',
      url: '/platform/incidents',
      headers: auth(),
      payload: { title: 'Phase test incident', alertIds: [] },
    });
    assert.equal(incident.statusCode, 200, incident.body);
    const incidentId = (incident.json() as { id: string }).id;

    const run = await app.inject({
      method: 'POST',
      url: '/platform/agent/runs',
      headers: auth(),
      payload: { incidentId },
    });
    assert.equal(run.statusCode, 200, run.body);
    const runId = (run.json() as { id: string }).id;

    const tool = await app.inject({
      method: 'POST',
      url: `/platform/agent/runs/${runId}/tools`,
      headers: auth(),
      payload: {
        tier: 'ACT',
        toolName: 'block_ip',
        args: { ip: '203.0.113.9', evidence: '203.0.113.9 alert' },
      },
    });
    assert.equal(tool.statusCode, 200, tool.body);
    const approvalId = (tool.json() as { approvalId: string }).approvalId;
    assert.ok(approvalId);

    const self = await app.inject({
      method: 'POST',
      url: `/platform/approvals/${approvalId}/decide`,
      headers: auth(),
      payload: { decision: 'approved' },
    });
    assert.equal(self.statusCode, 403, self.body);
  });

  test('T-P6-GAME-route game-day summary readable (eng stub)', async () => {
    const res = await app.inject({ method: 'GET', url: '/platform/response/game-day', headers: auth() });
    assert.equal(res.statusCode, 200, res.body);
    const body = res.json() as {
      phaseStatus: string;
      note?: string;
      summary: { exercises: number; unapprovedApplies: number; pass: boolean };
      partnerGates?: { id: string; phaseStatus: string; gates: Array<{ partnerExitClaim: boolean }> };
    };
    assert.equal(body.phaseStatus, 'built');
    assert.ok(body.note?.includes('stub') || body.note?.includes('partner') || body.note?.includes('diligence'));
    assert.equal(typeof body.summary.unapprovedApplies, 'number');
    assert.equal(body.partnerGates?.id, 'T-P6-PARTNER-STUB');
    assert.equal(body.partnerGates?.phaseStatus, 'built');
    assert.ok(body.partnerGates?.gates.every((g) => g.partnerExitClaim === false));
  });

  test('T-P6 dry-run ledger + pages + sweep stay partnerExitClaim false', async () => {
    const ledger = await app.inject({
      method: 'GET',
      url: '/platform/response/dry-run-ledger',
      headers: auth(),
    });
    assert.equal(ledger.statusCode, 200, ledger.body);
    const ledgerBody = ledger.json() as {
      summary: { partnerExitClaim: boolean };
      note?: string;
    };
    assert.equal(ledgerBody.summary.partnerExitClaim, false);

    await app.inject({
      method: 'POST',
      url: '/platform/response/dry-run-ledger',
      headers: auth(),
      payload: { planId: 'export-me', vote: 'agree', reason: 'ok' },
    });
    const expJson = await app.inject({
      method: 'GET',
      url: '/platform/response/dry-run-ledger/export',
      headers: auth(),
    });
    assert.equal(expJson.statusCode, 200, expJson.body);
    const pack = expJson.json() as { partnerExitClaim: boolean; csv: string };
    assert.equal(pack.partnerExitClaim, false);
    assert.match(pack.csv, /export-me/);
    const expCsv = await app.inject({
      method: 'GET',
      url: '/platform/response/dry-run-ledger/export?format=csv',
      headers: auth(),
    });
    assert.equal(expCsv.statusCode, 200, expCsv.body);
    assert.match(expCsv.body, /^id,planId,vote/);

    const pages = await app.inject({ method: 'GET', url: '/platform/response/pages', headers: auth() });
    assert.equal(pages.statusCode, 200, pages.body);

    const sweep = await app.inject({
      method: 'POST',
      url: '/platform/response/sweep',
      headers: auth(),
      payload: {},
    });
    assert.equal(sweep.statusCode, 200, sweep.body);
    const sweepBody = sweep.json() as { phaseStatus?: string };
    assert.equal(sweepBody.phaseStatus, 'built');
  });

  test('T-P6-GAME-route POST omits rollbackOk → false (no fabricate)', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/platform/response/game-day',
      headers: auth(),
      payload: { scenarioId: 'gd-omit-rollback', mode: 'live' },
    });
    assert.equal(res.statusCode, 200, res.body);
    const body = res.json() as {
      entry: { rollbackOk: boolean };
      summary: { pass: boolean; rollbackRate: number | null };
    };
    assert.equal(body.entry.rollbackOk, false);
    assert.equal(body.summary.pass, false);
  });

  test('playbook dry-run and kill switch', async () => {
    const pb = await app.inject({
      method: 'POST',
      url: '/platform/response/playbooks',
      headers: auth(),
      payload: { name: 'phase-test-pb', body: { steps: [] } },
    });
    assert.equal(pb.statusCode, 200, pb.body);
    const playbookId = (pb.json() as { id: string }).id;

    const plan = await app.inject({
      method: 'POST',
      url: '/platform/response/executions',
      headers: auth(),
      payload: { playbookId, mode: 'dry_run' },
    });
    assert.equal(plan.statusCode, 200, plan.body);

    const kill = await app.inject({
      method: 'PUT',
      url: '/platform/response/kill-switch',
      headers: auth(),
      payload: { enabled: true },
    });
    assert.equal(kill.statusCode, 200, kill.body);

    // Dry-run preview remains allowed under kill; live plan is refused.
    const dryOk = await app.inject({
      method: 'POST',
      url: '/platform/response/executions',
      headers: auth(),
      payload: { playbookId, mode: 'dry_run' },
    });
    assert.equal(dryOk.statusCode, 200, dryOk.body);

    const liveBlocked = await app.inject({
      method: 'POST',
      url: '/platform/response/executions',
      headers: auth(),
      payload: { playbookId, mode: 'live' },
    });
    assert.equal(liveBlocked.statusCode, 400, liveBlocked.body);

    await app.inject({
      method: 'PUT',
      url: '/platform/response/kill-switch',
      headers: auth(),
      payload: { enabled: false },
    });
  });

  test('T-P7-ENTERPRISE-route Built via waiver; founderGates stay planned', async () => {
    const res = await app.inject({ method: 'GET', url: '/platform/enterprise', headers: auth() });
    assert.equal(res.statusCode, 200, res.body);
    const body = res.json() as {
      phaseStatus: string;
      waiverNote?: string;
      partnerGates?: { id: string; phaseStatus: string; gates: Array<{ partnerExitClaim: boolean; status: string }> };
      wormSchedule?: { id: string; partnerExitClaim: boolean };
      founderGates?: {
        pentest: { status: string };
        questionnaire: { status: string };
        disasterRecovery: { status: string };
      };
    };
    assert.equal(body.phaseStatus, 'built');
    assert.match(body.waiverNote ?? '', /waiver/i);
    assert.equal(body.partnerGates?.id, 'T-P7-PARTNER-STUB');
    assert.equal(body.partnerGates?.phaseStatus, 'built');
    assert.ok(body.partnerGates?.gates.every((g) => g.partnerExitClaim === false));
    assert.ok(body.partnerGates?.gates.every((g) => g.status === 'waived'));
    assert.equal(body.wormSchedule?.id, 'T-P7-WORM-STUB');
    assert.equal(body.wormSchedule?.partnerExitClaim, false);
    assert.equal(body.founderGates?.pentest.status, 'planned');
    assert.equal(body.founderGates?.questionnaire.status, 'planned');
    assert.equal(body.founderGates?.disasterRecovery.status, 'planned');
  });

  test('enterprise domain + exit isolation', async () => {
    const domain = await app.inject({
      method: 'POST',
      url: '/platform/enterprise/domains',
      headers: auth(),
      payload: { domain: `phase-${randomBytes(3).toString('hex')}.example` },
    });
    assert.equal(domain.statusCode, 200, domain.body);

    const exit = await app.inject({ method: 'GET', url: '/platform/exit', headers: auth() });
    assert.equal(exit.statusCode, 200, exit.body);
    const body = exit.json() as {
      isolation: { ok: boolean };
      financeAccess: { ok: boolean };
      phaseStatus: string;
      checklist: Array<{ owner?: string; status?: string }>;
      mockDiligence?: {
        status: string;
        checks: Array<{ status: string }>;
        gameDayMirror?: { source: string; exercises: number; pass: boolean; note: string };
      };
      booksConnectivity?: { status: string; vendor: null; note: string };
      financeIdentity?: {
        id: string;
        status: string;
        partnerExitClaim: boolean;
      };
      dealMath?: { id: string; status: string; winRate: number | null; partnerExitClaim: boolean };
      gameDay?: { exercises: number; pass: boolean };
      contractInventory?: {
        partnerExitClaim: boolean;
        present: string[];
        missing: string[];
        note: string;
      };
      dataroomLite?: {
        inventory?: { id?: string; partnerExitClaim?: boolean; inventorySha256?: string };
        gaps?: { id?: string; partnerExitClaim?: boolean };
        verifySelf?: { id?: string; match?: boolean; partnerExitClaim?: boolean };
        gitleaks?: { id?: string; partnerExitClaim?: boolean; status?: string };
      };
      partnerGates?: {
        id: string;
        phaseStatus: string;
        gates: Array<{ id: string; status: string; partnerExitClaim: boolean }>;
      };
    };
    assert.equal(body.isolation.ok, true);
    assert.equal(body.financeAccess.ok, true);
    assert.equal(body.phaseStatus, 'built');
    assert.ok(!exit.body.includes('mrr_minor'));
    assert.ok(body.checklist.filter((c) => c.owner === 'founder').every((c) => c.status === 'planned'));
    assert.equal(body.mockDiligence?.status, 'planned');
    assert.equal(body.mockDiligence?.gameDayMirror?.source, 'eng-game-day-log');
    assert.equal(typeof body.mockDiligence?.gameDayMirror?.exercises, 'number');
    assert.match(body.mockDiligence?.gameDayMirror?.note ?? '', /partner/i);
    assert.ok(body.booksConnectivity);
    assert.ok(
      body.booksConnectivity.status === 'not_connected' ||
        body.booksConnectivity.status === 'env_present_probe_only',
    );
    assert.equal(body.booksConnectivity.vendor, null);
    assert.equal(body.financeIdentity?.id, 'T-P8-FIN-01');
    assert.equal(body.financeIdentity?.status, 'planned');
    assert.equal(body.financeIdentity?.partnerExitClaim, false);
    assert.ok(!/"mrr"\s*:/i.test(exit.body));
    assert.ok(!/"arr"\s*:/i.test(exit.body));
    assert.equal(body.dealMath?.id, 'T-P8-DEAL-01');
    assert.equal(body.dealMath?.status, 'planned');
    assert.equal(body.dealMath?.winRate, null);
    assert.equal(body.dealMath?.partnerExitClaim, false);
    assert.ok(body.gameDay && typeof body.gameDay.exercises === 'number');
    assert.ok(body.contractInventory);
    assert.equal(body.contractInventory.partnerExitClaim, false);
    assert.ok(Array.isArray(body.contractInventory.present));
    assert.ok(Array.isArray(body.contractInventory.missing));
    assert.equal(body.partnerGates?.id, 'T-P8-PARTNER-STUB');
    assert.equal(body.partnerGates?.phaseStatus, 'built');
    assert.ok(body.partnerGates?.gates.every((g) => g.partnerExitClaim === false));
    assert.ok(body.partnerGates?.gates.every((g) => g.status === 'waived'));
    for (const gateId of ['T-P8-DIL-PACK', 'T-P8-KEY-02', 'T-P8-GD-LETTER', 'T-P8-BOOKS-LIVE']) {
      assert.ok(body.partnerGates?.gates.some((g) => g.id === gateId), gateId);
    }
    assert.ok(body.dataroomLite?.inventory?.inventorySha256);
    assert.equal(body.dataroomLite?.inventory?.partnerExitClaim, false);
    assert.equal(body.dataroomLite?.gaps?.id, 'T-P8-DR-02');
    assert.equal(body.dataroomLite?.gaps?.partnerExitClaim, false);
    assert.equal(body.dataroomLite?.verifySelf?.id, 'T-P8-DR-03');
    assert.equal(body.dataroomLite?.verifySelf?.match, true);
    assert.equal(body.dataroomLite?.verifySelf?.partnerExitClaim, false);
    assert.equal(body.dataroomLite?.gitleaks?.id, 'T-P8-DR-04');
    assert.equal(body.dataroomLite?.gitleaks?.partnerExitClaim, false);
    assert.equal(createHash('sha256').update('x').digest('hex').length, 64);
  });

  test('entities stop mark appears in list', async () => {
    const stop = await app.inject({
      method: 'POST',
      url: '/platform/entities/stop',
      headers: auth(),
      payload: { kind: 'ip', key: `203.0.113.${randomBytes(1)[0] % 200}` },
    });
    assert.equal(stop.statusCode, 201, stop.body);
    const list = await app.inject({ method: 'GET', url: '/platform/entities', headers: auth() });
    assert.equal(list.statusCode, 200, list.body);
    const body = list.json() as {
      entities: Array<{ is_stop?: boolean; meta?: { stop?: boolean } }>;
      partnerGates?: { id: string; phaseStatus: string };
      phaseStatus?: string;
    };
    assert.ok(body.entities.some((e) => e.is_stop === true || e.meta?.stop === true));
    assert.equal(body.partnerGates?.id, 'T-P4-PARTNER-STUB');
    assert.equal(body.phaseStatus, 'built');
  });
});

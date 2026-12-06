/**
 * Phase 8: prove aise_app cannot read metrics/legal schemas (corporate isolation),
 * and aise_finance can — without surfacing finance numbers on tenant JWT routes.
 */
import { q1 } from '../../db/client';
import { withAdmin, withFinanceClient } from '../../db/pg';

/** Unified probe set across both 0038 migrations (corporate + saas_snapshots vocab). */
export const CORPORATE_TABLE_PROBES = [
  'metrics.customer',
  'metrics.subscription_line',
  'metrics.mrr_month',
  'metrics.fx_rate',
  'metrics.missing_fx_rate',
  'metrics.saas_snapshots',
  'legal.contract',
  'legal.ip_agreement',
  'legal.contract_red_flags',
  'legal.ip_assignments',
] as const;

function probeSql(qualified: string): string {
  return `SELECT 1 FROM ${qualified} LIMIT 1`;
}

async function probeReadableAsApp(sql: string): Promise<boolean> {
  try {
    await q1(sql);
    return true;
  } catch {
    return false;
  }
}

async function probeReadableAsFinance(sql: string): Promise<boolean> {
  try {
    await withFinanceClient(async (client) => {
      await client.query(sql);
    });
    return true;
  } catch {
    return false;
  }
}

export type IsolationProbe = { table: string; sql: string; readable: boolean };

export async function assertCorporateIsolation(): Promise<{
  ok: boolean;
  metricsReadable: boolean;
  legalReadable: boolean;
  probes: IsolationProbe[];
  detail: string;
}> {
  const probes: IsolationProbe[] = [];
  for (const table of CORPORATE_TABLE_PROBES) {
    const sql = probeSql(table);
    probes.push({ table, sql, readable: await probeReadableAsApp(sql) });
  }

  const metricsReadable = probes.some((p) => p.table.startsWith('metrics.') && p.readable);
  const legalReadable = probes.some((p) => p.table.startsWith('legal.') && p.readable);
  const ok = !metricsReadable && !legalReadable;
  return {
    ok,
    metricsReadable,
    legalReadable,
    probes,
    detail: ok
      ? 'aise_app cannot read metrics or legal schemas'
      : 'aise_app unexpectedly can read corporate schemas',
  };
}

async function financeProbes(): Promise<IsolationProbe[]> {
  const probes: IsolationProbe[] = [];
  for (const table of CORPORATE_TABLE_PROBES) {
    const sql = probeSql(table);
    probes.push({ table, sql, readable: await probeReadableAsFinance(sql) });
  }
  return probes;
}

export async function assertFinanceRoleAccess(): Promise<{
  ok: boolean;
  metricsReadable: boolean;
  legalReadable: boolean;
  probes: IsolationProbe[];
  detail: string;
  skipped?: boolean;
}> {
  let probes = await financeProbes();
  let skipped = probes.every((p) => !p.readable);

  if (skipped) {
    const { ensureFinanceRoleReady } = await import('../../db/migrate');
    await ensureFinanceRoleReady();
    probes = await financeProbes();
    skipped = probes.every((p) => !p.readable);
  }

  const metricsReadable =
    probes.filter((p) => p.table.startsWith('metrics.')).length > 0 &&
    probes.filter((p) => p.table.startsWith('metrics.')).every((p) => p.readable);
  const legalReadable =
    probes.filter((p) => p.table.startsWith('legal.')).length > 0 &&
    probes.filter((p) => p.table.startsWith('legal.')).every((p) => p.readable);

  const ok = metricsReadable && legalReadable;
  if (skipped) {
    return {
      ok: false,
      metricsReadable: false,
      legalReadable: false,
      probes,
      skipped: true,
      detail:
        'aise_finance probes could not connect or lack grants — set AISE_PG_FINANCE_PASSWORD and run db:migrate',
    };
  }
  return {
    ok,
    metricsReadable,
    legalReadable,
    probes,
    detail: ok
      ? 'aise_finance can read all corporate tables (no row data exposed here)'
      : 'aise_finance missing SELECT on one or more metrics/legal tables',
  };
}

/** Grant catalogue for diligence: app deny vs finance allow on corporate schemas. */
export async function grantCatalogue(): Promise<{
  appDeniedOnMetrics: boolean;
  appDeniedOnLegal: boolean;
  financeSelectOnMetrics: boolean;
  financeSelectOnLegal: boolean;
}> {
  return withAdmin(async (client) => {
    const q = async (sql: string, params: string[]) => {
      const r = await client.query<{ ok: boolean }>(sql, params);
      return Boolean(r.rows[0]?.ok);
    };
    const appDeniedOnMetrics = await q(
      `SELECT NOT has_schema_privilege($1, 'metrics', 'USAGE') AS ok`,
      ['aise_app'],
    );
    const appDeniedOnLegal = await q(
      `SELECT NOT has_schema_privilege($1, 'legal', 'USAGE') AS ok`,
      ['aise_app'],
    );
    const financeSelectOnMetrics = await q(
      `SELECT has_table_privilege($1, 'metrics.customer', 'SELECT') AS ok`,
      ['aise_finance'],
    );
    const financeSelectOnLegal = await q(
      `SELECT has_table_privilege($1, 'legal.contract', 'SELECT') AS ok`,
      ['aise_finance'],
    );
    return { appDeniedOnMetrics, appDeniedOnLegal, financeSelectOnMetrics, financeSelectOnLegal };
  });
}

export type DiligenceHook = {
  id: string;
  title: string;
  command: string;
  owner: 'engineering' | 'founder';
  status: 'hook' | 'planned';
};

export function diligenceScriptHooks(): DiligenceHook[] {
  return [
    {
      id: 'exit-isolation-probe',
      title: 'Corporate isolation probe (app deny + finance allow)',
      command: 'node scripts/exit_isolation_probe.mjs',
      owner: 'engineering',
      status: 'hook',
    },
    {
      id: 'licence-policy',
      title: 'Licence SPDX policy check',
      command: 'python apps/ml-python/scripts/licence_policy.py --self-test --json',
      owner: 'engineering',
      status: 'hook',
    },
  ];
}

export type ChecklistItem = {
  id: string;
  title: string;
  phase: number;
  owner: 'engineering' | 'founder';
  status?: 'planned' | 'pass' | 'fail';
};

/** Exit readiness checklist (no finance numbers in product API). */
export function exitChecklist(): ChecklistItem[] {
  return [
    {
      id: 'metrics-isolation',
      title: 'Corporate metrics isolated from product role',
      phase: 8,
      owner: 'engineering',
    },
    {
      id: 'legal-isolation',
      title: 'Legal / IP tables unreachable by aise_app',
      phase: 8,
      owner: 'engineering',
    },
    {
      id: 'finance-role-probe',
      title: 'aise_finance can read corporate tables (positive probe)',
      phase: 8,
      owner: 'engineering',
    },
    {
      id: 'data-room',
      title: 'Data room index prepared for diligence',
      phase: 8,
      owner: 'founder',
      status: 'planned',
    },
    {
      id: 'mock-diligence',
      title: 'Mock diligence runbook',
      phase: 8,
      owner: 'founder',
      status: 'planned',
    },
    {
      id: 'chain-of-title',
      title: 'Chain of title for code and models',
      phase: 8,
      owner: 'founder',
      status: 'planned',
    },
    {
      id: 'books-reconcile',
      title: 'Metrics packs reconciled to ledger (≤2%)',
      phase: 8,
      owner: 'founder',
      status: 'planned',
    },
  ];
}

export function hydrateChecklist(
  isolationOk: boolean,
  financeOk: boolean,
): ChecklistItem[] {
  return exitChecklist().map((item) => {
    if (item.status === 'planned') return item;
    if (item.id === 'metrics-isolation' || item.id === 'legal-isolation') {
      return { ...item, status: isolationOk ? 'pass' : 'fail' };
    }
    if (item.id === 'finance-role-probe') {
      return { ...item, status: financeOk ? 'pass' : 'fail' };
    }
    return item;
  });
}

/** CLI / diligence: full probe transcript (booleans only). */
export async function runExitIsolationProbe(): Promise<{
  ok: boolean;
  isolation: Awaited<ReturnType<typeof assertCorporateIsolation>>;
  financeAccess: Awaited<ReturnType<typeof assertFinanceRoleAccess>>;
  grants: Awaited<ReturnType<typeof grantCatalogue>>;
}> {
  const isolation = await assertCorporateIsolation();
  const financeAccess = await assertFinanceRoleAccess();
  const grants = await grantCatalogue();
  const ok =
    isolation.ok &&
    financeAccess.ok &&
    grants.appDeniedOnMetrics &&
    grants.appDeniedOnLegal &&
    grants.financeSelectOnMetrics &&
    grants.financeSelectOnLegal;
  return { ok, isolation, financeAccess, grants };
}
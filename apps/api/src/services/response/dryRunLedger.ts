/**
 * Phase 6 eng stub — partner dry-run agree/disagree ledger.
 * Records console/API entries without claiming T-P6-DR-01 exit (partner two-week run).
 */
export type DryRunVote = 'agree' | 'disagree';

export type DryRunLedgerEntry = {
  id: string;
  planId: string;
  vote: DryRunVote;
  reason: string;
  recordedAt: string;
  source: 'eng-console' | 'eng-api';
};

const entries: DryRunLedgerEntry[] = [];

export function resetDryRunLedger(): void {
  entries.length = 0;
}

export function recordDryRunVote(input: {
  planId: string;
  vote: DryRunVote;
  reason?: string;
  source?: DryRunLedgerEntry['source'];
}): DryRunLedgerEntry {
  const planId = String(input.planId ?? '').trim();
  if (!planId) throw Object.assign(new Error('planId required'), { status: 400, code: 'plan_required' });
  if (input.vote !== 'agree' && input.vote !== 'disagree') {
    throw Object.assign(new Error('vote must be agree|disagree'), { status: 400, code: 'vote_invalid' });
  }
  const row: DryRunLedgerEntry = {
    id: `drv_${Date.now().toString(36)}_${entries.length}`,
    planId,
    vote: input.vote,
    reason: String(input.reason ?? '').slice(0, 500),
    recordedAt: new Date().toISOString(),
    source: input.source ?? 'eng-api',
  };
  entries.unshift(row);
  if (entries.length > 500) entries.length = 500;
  return row;
}

export function dryRunLedgerSummary(rows: readonly DryRunLedgerEntry[] = entries): {
  entries: number;
  agree: number;
  disagree: number;
  last7DaysDisagree: number;
  note: string;
} {
  const weekAgo = Date.now() - 7 * 24 * 3_600_000;
  const agree = rows.filter((r) => r.vote === 'agree').length;
  const disagree = rows.filter((r) => r.vote === 'disagree').length;
  const last7DaysDisagree = rows.filter(
    (r) => r.vote === 'disagree' && Date.parse(r.recordedAt) >= weekAgo,
  ).length;
  return {
    entries: rows.length,
    agree,
    disagree,
    last7DaysDisagree,    note: 'Eng ledger stub only — Phase 6 Built via scorecard; T-P6-DR-01 two-week partner dry run remains follow-up evidence recommended.',
  };
}

export function listDryRunLedger(limit = 50): DryRunLedgerEntry[] {
  return entries.slice(0, Math.max(1, Math.min(200, limit)));
}

/** CSV export for partner dry-run archives — does not satisfy T-P6-DR-01 on its own. */
export function dryRunLedgerCsv(rows: readonly DryRunLedgerEntry[] = entries): string {
  const header = 'id,planId,vote,reason,recordedAt,source';
  const escape = (v: string) => `"${String(v).replace(/"/g, '""')}"`;
  const lines = rows.map((r) =>
    [r.id, r.planId, r.vote, r.reason, r.recordedAt, r.source].map(escape).join(','),
  );
  return [header, ...lines].join('\n') + '\n';
}

export function dryRunLedgerExport(rows: readonly DryRunLedgerEntry[] = entries): {
  format: 'json';
  summary: ReturnType<typeof dryRunLedgerSummary>;
  entries: DryRunLedgerEntry[];
  csv: string;
  note: string;
} {
  return {
    format: 'json',    summary: dryRunLedgerSummary(rows),
    entries: [...rows],
    csv: dryRunLedgerCsv(rows),
    note: 'Export for partner archive only — does not satisfy T-P6-DR-01 exit.',
  };
}

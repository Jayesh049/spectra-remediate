/**
 * Phase 3 partner completion honesty.
 * T-P3-PARTNER-STUB — individual evidence rows stay non-claiming (waived/non-claiming).
 * Phase badge may be Built when a human scorecard is recorded on the living scorecard.
 */

export type PartnerGateRow = {
  id: string;
  status: 'planned' | 'waived';
  owner: 'partner' | 'ops';
  engProxy?: string;
  note: string;
};

export type Phase3PartnerGates = {
  id: 'T-P3-PARTNER-STUB';
  phaseStatus: 'built' | 'preview';
  gates: PartnerGateRow[];
  note: string;
  waiver?: {
    at: string;
    by: string;
    decision: string;
  };
};

export function phase3PartnerGates(): Phase3PartnerGates {
  return {
    id: 'T-P3-PARTNER-STUB',
    phaseStatus: 'built',
    waiver: {
      at: '2026-12-06',
      by: 'product owner (chat)',
      decision:
        'Unblock Phase 3 Built; defer 5k-eps×10min live ClickHouse soak, live collector validation, and production FP/day. Eng labelled floors remain Met; evidence rows stay waived.',
    },
    gates: [
      {
        id: 'T-P3-CH-SOAK',
        status: 'waived',
        owner: 'ops',
        engProxy:
          'npm run bench:pulse-load (L1/L2-local); fill evals/pulse-soak/partner-measurements.json → eval:pulse-soak:partner',        note:
          'Waived for Built — 5k eps × 10 min live ClickHouse soak still recommended; eng synthetic soak is not that evidence.',
      },
      {
        id: 'T-P3-COLLECTOR',
        status: 'waived',
        owner: 'partner',
        engProxy:
          'docs/ops/telemetry-collector-runbook.md + pulse-soak partner-measurements collector.* checks',        note:
          'Waived for Built — live customer collector validation still recommended beyond the written contract.',
      },
      {
        id: 'T-P3-FP-DAY',
        status: 'waived',
        owner: 'partner',
        engProxy: 'npm run eval:fp-day (labelled floor); fpDay.* in partner-measurements.json',        note:
          'Waived for Built — production FP <1/app/day still recommended; labelled AttackLab floor is eng-only.',
      },
    ],
    note: 'Phase 3 Built via human scorecard 2026-12-06. evidence rows stay waived on evidence rows. See diligence/phase-plan/phase-3-partner-blockers.md.',
  };
}

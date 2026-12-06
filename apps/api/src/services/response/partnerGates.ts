/**
 * Phase 6 partner-exit honesty.
 * T-P6-PARTNER-STUB — individual evidence rows stay non-claiming (`partnerExitClaim: false`).
 * Phase badge may be Built when a human waiver is recorded on the living scorecard.
 */

export type PartnerGateRow = {
  id: string;
  status: 'planned' | 'waived';
  owner: 'partner' | 'ops';
  engProxy?: string;
  partnerExitClaim: false;
  note: string;
};

export type Phase6PartnerGates = {
  id: 'T-P6-PARTNER-STUB';
  phaseStatus: 'built' | 'preview';
  gates: PartnerGateRow[];
  note: string;
  waiver?: {
    at: string;
    by: string;
    decision: string;
  };
};

export function phase6PartnerGates(): Phase6PartnerGates {
  return {
    id: 'T-P6-PARTNER-STUB',
    phaseStatus: 'built',
    waiver: {
      at: '2026-12-05',
      by: 'product owner (chat)',
      decision:
        'Unblock Phase 6 Built; defer two-week partner dry run (T-P6-DR-01) and staging game-day sign-off (T-P6-GD-01).',
    },
    gates: [
      {
        id: 'T-P6-DR-01',
        status: 'waived',
        owner: 'partner',
        engProxy: 'dry-run ledger stub (partnerExitClaim:false)',
        partnerExitClaim: false,
        note: 'Waived for Built — two-week design-partner dry run still recommended for diligence; eng ledger is not that evidence.',
      },
      {
        id: 'T-P6-GD-01',
        status: 'waived',
        owner: 'partner',
        engProxy: 'GET /platform/response/game-day + gameDayLog',
        partnerExitClaim: false,
        note: 'Waived for Built — live partner staging game-day sign-off still recommended; eng stub pass ≠ partner witness.',
      },
    ],
    note: 'Phase 6 Built via human waiver 2026-12-05. partnerExitClaim stays false on evidence rows. See diligence/phase-plan/phase-6-partner-blockers.md.',
  };
}

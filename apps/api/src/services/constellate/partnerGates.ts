/**
 * Phase 4 partner completion honesty.
 * T-P4-PARTNER-STUB — individual evidence rows stay non-claiming (waived/non-claiming).
 * Phase badge may be Built when a human scorecard is recorded on the living scorecard.
 */

export type PartnerGateRow = {
  id: string;
  status: 'planned' | 'waived';
  owner: 'partner' | 'ops';
  engProxy?: string;
  note: string;
};

export type Phase4PartnerGates = {
  id: 'T-P4-PARTNER-STUB';
  phaseStatus: 'built' | 'preview';
  gates: PartnerGateRow[];
  note: string;
  waiver?: {
    at: string;
    by: string;
    decision: string;
  };
};

export function phase4PartnerGates(): Phase4PartnerGates {
  return {
    id: 'T-P4-PARTNER-STUB',
    phaseStatus: 'built',
    waiver: {
      at: '2026-12-05',
      by: 'product owner (chat)',
      decision:
        'Unblock Phase 4 Built; defer partner time-saved letter (T-P4-LETTER-01) and partner-data ≥10:1 compression (T-P4-COMP-PARTNER). Eng synthetic T-P4-GR-05 remains Met.',
    },
    gates: [
      {
        id: 'T-P4-LETTER-01',
        status: 'waived',
        owner: 'partner',
        engProxy: 'none',        note: 'Waived for Built — design-partner written “time saved” letter still recommended for diligence; eng must not fabricate quote text.',
      },
      {
        id: 'T-P4-COMP-PARTNER',
        status: 'waived',
        owner: 'partner',
        engProxy: 'npm run eval:compression (synthetic); measure via eval:compression:partner',        note: 'Waived for Built — partner-data ≥10:1 compression still recommended; synthetic floor is not partner evidence.',
      },
      {
        id: 'T-P4-GR-05',
        status: 'waived',
        owner: 'ops',
        engProxy: 'npm run bench:graph-walk-10m (synthetic measured; logs/t-p4-gr-05-*.json)',        note: 'Eng synthetic T-P4-GR-05 Met; optional partner-tenant remeasure remains follow-up evidence only under Built waiver.',
      },
    ],
    note: 'Phase 4 Built via human scorecard 2026-12-05. evidence rows stay waived on evidence rows. See diligence/phase-plan/phase-4-partner-blockers.md.',
  };
}

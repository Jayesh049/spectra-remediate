/**
 * Phase 8 partner/founder exit honesty.
 * T-P8-PARTNER-STUB — individual evidence rows stay non-claiming (`partnerExitClaim: false`).
 * Phase badge may be Built when a human waiver is recorded on the living scorecard.
 */

export type PartnerGateRow = {
  id: string;
  status: 'planned' | 'waived';
  owner: 'partner' | 'founder' | 'finance';
  engProxy?: string;
  partnerExitClaim: false;
  note: string;
};

export type Phase8PartnerGates = {
  id: 'T-P8-PARTNER-STUB';
  phaseStatus: 'built' | 'preview';
  gates: PartnerGateRow[];
  note: string;
  waiver?: {
    at: string;
    by: string;
    decision: string;
  };
};

export function phase8PartnerGates(): Phase8PartnerGates {
  return {
    id: 'T-P8-PARTNER-STUB',
    phaseStatus: 'built',
    waiver: {
      at: '2026-12-05',
      by: 'product owner (chat)',
      decision:
        'Unblock Phase 8 Built; defer founder diligence pack, KEY-02 drill, partner game-day letter, and live finance books.',
    },
    gates: [
      {
        id: 'T-P8-DIL-PACK',
        status: 'waived',
        owner: 'founder',
        engProxy: 'checklist + mockDiligence planned + DR inventory hash',
        partnerExitClaim: false,
        note: 'Waived for Built — founder diligence pack still recommended; checklist rows stay planned.',
      },
      {
        id: 'T-P8-KEY-02',
        status: 'waived',
        owner: 'founder',
        engProxy: 'T-P8-KEY-01 bus-factor score (diligence-only)',
        partnerExitClaim: false,
        note: 'Waived for Built — second-operator drill still recommended; KEY-01 ≠ drill pass.',
      },
      {
        id: 'T-P8-GD-LETTER',
        status: 'waived',
        owner: 'partner',
        engProxy: 'T-P8-MOCK-02 gameDayMirror on mockDiligence',
        partnerExitClaim: false,
        note: 'Waived for Built — partner written game-day letter still recommended; eng counters ≠ letter.',
      },
      {
        id: 'T-P8-BOOKS-LIVE',
        status: 'waived',
        owner: 'finance',
        engProxy: 'booksConnectivity keys-only stub + aise_finance SELECT 1 probes',
        partnerExitClaim: false,
        note: 'Waived for Built — live finance books still recommended; never claim connected/live OK from eng stub.',
      },
    ],
    note: 'Phase 8 Built via human waiver 2026-12-05. partnerExitClaim stays false on evidence rows; founder checklist / mockDiligence stay planned. See diligence/phase-plan/phase-8-founder-blockers.md.',
  };
}

/**
 * Phase 5 partner-exit honesty.
 * T-P5-PARTNER-STUB — individual evidence rows stay non-claiming (`partnerExitClaim: false`).
 * Phase badge may be Built when a human waiver is recorded on the living scorecard.
 */

export type PartnerGateRow = {
  id: string;
  status: 'planned' | 'waived';
  owner: 'partner';
  engProxy?: string;
  partnerExitClaim: false;
  note: string;
};

export type Phase5PartnerGates = {
  id: 'T-P5-PARTNER-STUB';
  phaseStatus: 'built' | 'preview';
  gates: PartnerGateRow[];
  note: string;
  waiver?: {
    at: string;
    by: string;
    decision: string;
  };
};

export function phase5PartnerGates(): Phase5PartnerGates {
  return {
    id: 'T-P5-PARTNER-STUB',
    phaseStatus: 'built',
    waiver: {
      at: '2026-12-06',
      by: 'product owner (chat)',
      decision:
        'Unblock Phase 5 Built; defer weekly partner agent use and live MCP adoption. Eng eval/MCP sample remain Met; partnerExitClaim stays false.',
    },
    gates: [
      {
        id: 'T-P5-WEEKLY',
        status: 'waived',
        owner: 'partner',
        engProxy:
          'eval:agent + LOOP (synthetic); fill evals/agent-adoption/partner-measurements.json → eval:agent-adoption:partner',
        partnerExitClaim: false,
        note:
          'Waived for Built — partners using the investigation agent weekly still recommended; eng evals are not adoption.',
      },
      {
        id: 'T-P5-MCP-PARTNER',
        status: 'waived',
        owner: 'partner',
        engProxy:
          'npm run test:mcp + samples/spectra-mcp; mcp.* fields in partner-measurements.json',
        partnerExitClaim: false,
        note:
          'Waived for Built — MCP used by ≥1 partner coding agent on a live PR/commit still recommended; sample config is not that evidence.',
      },
    ],
    note: 'Phase 5 Built via human waiver 2026-12-06. partnerExitClaim stays false on evidence rows. See diligence/phase-plan/phase-5-partner-blockers.md.',
  };
}
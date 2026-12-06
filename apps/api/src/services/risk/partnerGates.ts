/**
 * Phase 2 partner-exit honesty.
 * T-P2-PARTNER-STUB — individual evidence rows stay non-claiming (`partnerExitClaim: false`).
 * Phase badge may be Built when a human waiver is recorded on the living scorecard.
 */

export type PartnerGateRow = {
  id: string;
  status: 'planned' | 'waived';
  owner: 'partner' | 'ops' | 'commercial';
  engProxy?: string;
  partnerExitClaim: false;
  note: string;
};

export type Phase2PartnerGates = {
  id: 'T-P2-PARTNER-STUB';
  phaseStatus: 'built' | 'preview';
  gates: PartnerGateRow[];
  note: string;
  waiver?: {
    at: string;
    by: string;
    decision: string;
  };
};

export function phase2PartnerGates(): Phase2PartnerGates {
  return {
    id: 'T-P2-PARTNER-STUB',
    phaseStatus: 'built',
    waiver: {
      at: '2026-12-06',
      by: 'product owner (chat)',
      decision:
        'Unblock Phase 2 Built; defer blind/dual judgments exitClaim, ≥3 paying customers, and live OCI soak. Eng harnesses remain Met; partnerExitClaim stays false.',
    },
    gates: [
      {
        id: 'T-P2-BLIND',
        status: 'waived',
        owner: 'partner',
        engProxy:
          'npm run eval:blind:worksheets → progress → import → eval:blind (smoke-import dry-run ok)',
        partnerExitClaim: false,
        note:
          'Waived for Built — ≥80% blind mergeable judgments still recommended; harness alone is not that evidence.',
      },
      {
        id: 'T-P2-DUAL',
        status: 'waived',
        owner: 'partner',
        engProxy:
          'npm run eval:dual-reach:worksheets → progress → import → eval:dual-reach (smoke-import dry-run ok)',
        partnerExitClaim: false,
        note:
          'Waived for Built — human dual-reach ≥95% labels still recommended; harness alone is not that evidence.',
      },
      {
        id: 'T-P2-CUSTOMERS',
        status: 'waived',
        owner: 'commercial',
        engProxy:
          'evals/phase2-closeout/partner-measurements.json customers.* → eval:phase2-closeout:partner',
        partnerExitClaim: false,
        note:
          'Waived for Built — ≥3 paying customers still recommended; eng must not fabricate commercial evidence.',
      },
      {
        id: 'T-P2-OCI',
        status: 'waived',
        owner: 'ops',
        engProxy:
          'FakeSandbox SBX-01…06 + oci-sandbox-soak-runbook.md; ociSoak.* in phase2-closeout partner-measurements.json',
        partnerExitClaim: false,
        note:
          'Waived for Built — live OCI prepare/verify soak still recommended; FakeSandbox proves hostile path only.',
      },
    ],
    note: 'Phase 2 Built via human waiver 2026-12-06. partnerExitClaim stays false on evidence rows. See diligence/phase-plan/phase-2-partner-blockers.md.',
  };
}

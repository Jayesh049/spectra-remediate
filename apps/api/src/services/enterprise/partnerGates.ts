/**
 * Phase 7 partner/founder/ops exit honesty.
 * T-P7-PARTNER-STUB — individual evidence rows stay non-claiming (`partnerExitClaim: false`).
 * Phase badge may be Built when a human waiver is recorded on the living scorecard.
 */

export type PartnerGateRow = {
  id: string;
  status: 'planned' | 'waived';
  owner: 'partner' | 'founder' | 'ops';
  engProxy?: string;
  partnerExitClaim: false;
  note: string;
};

export type Phase7PartnerGates = {
  id: 'T-P7-PARTNER-STUB';
  phaseStatus: 'built' | 'preview';
  gates: PartnerGateRow[];
  note: string;
  waiver?: {
    at: string;
    by: string;
    decision: string;
  };
};

export function phase7PartnerGates(): Phase7PartnerGates {
  return {
    id: 'T-P7-PARTNER-STUB',
    phaseStatus: 'built',
    waiver: {
      at: '2026-12-05',
      by: 'product owner (chat)',
      decision:
        'Unblock Phase 7 Built; defer live OIDC/SAML soak, founder SOC2/pentest/Q/DR letters, and production WORM schedule.',
    },
    gates: [
      {
        id: 'T-P7-OIDC-LIVE',
        status: 'waived',
        owner: 'partner',
        engProxy: 'mock OIDC T-P7-SSO-01…13 + oidc-soak-runbook',
        partnerExitClaim: false,
        note: 'Waived for Built — IdP evidence transcript still recommended.',
      },
      {
        id: 'T-P7-PEN-01',
        status: 'waived',
        owner: 'founder',
        engProxy: 'founderGates.pentest planned-only scorecard',
        partnerExitClaim: false,
        note: 'Waived for Built — pentest letter UI stays planned until filed.',
      },
      {
        id: 'T-P7-Q-01',
        status: 'waived',
        owner: 'founder',
        engProxy: 'founderGates.questionnaire planned-only scorecard',
        partnerExitClaim: false,
        note: 'Waived for Built — questionnaire evidence UI stays planned until filed.',
      },
      {
        id: 'T-P7-DR-01',
        status: 'waived',
        owner: 'founder',
        engProxy: 'founderGates.disasterRecovery planned-only scorecard',
        partnerExitClaim: false,
        note: 'Waived for Built — DR drill evidence UI stays planned until filed.',
      },
      {
        id: 'T-P7-WORM-OPS',
        status: 'waived',
        owner: 'ops',
        engProxy: 'T-P7-WORM-STUB + verifyAuditWithAnchor + worm runbook',
        partnerExitClaim: false,
        note: 'Waived for Built — production WORM cron still recommended; stub never claims durable.',
      },
    ],
    note: 'Phase 7 Built via human waiver 2026-12-05. Evidence rows stay non-claiming; founderGates stay planned.',
  };
}

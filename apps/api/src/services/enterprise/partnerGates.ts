/**
 * Phase 7 partner/ops completion honesty.
 * T-P7-PARTNER-STUB — individual evidence rows stay non-claiming (waived/non-claiming).
 * Phase badge may be Built when a human scorecard is recorded on the living scorecard.
 */

export type PartnerGateRow = {
  id: string;
  status: 'planned' | 'waived';
  owner: 'partner' | 'legal' | 'ops' | 'customer';
  engProxy?: string;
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
        'Unblock Phase 7 Built; defer live OIDC/SAML soak, customer SOC2/pentest/Q/DR letters, and production WORM schedule.',
    },
    gates: [
      {
        id: 'T-P7-OIDC-LIVE',
        status: 'waived',
        owner: 'partner',
        engProxy: 'mock OIDC T-P7-SSO-01…13 + oidc-soak-runbook',        note: 'Waived for Built — IdP evidence transcript still recommended.',
      },
      {
        id: 'T-P7-PEN-01',
        status: 'waived',
        owner: 'customer',
        engProxy: 'readinessGates.pentest planned-only scorecard',        note: 'Waived for Built — pentest letter UI stays planned until filed.',
      },
      {
        id: 'T-P7-Q-01',
        status: 'waived',
        owner: 'customer',
        engProxy: 'readinessGates.questionnaire planned-only scorecard',        note: 'Waived for Built — questionnaire evidence UI stays planned until filed.',
      },
      {
        id: 'T-P7-DR-01',
        status: 'waived',
        owner: 'customer',
        engProxy: 'readinessGates.disasterRecovery planned-only scorecard',        note: 'Waived for Built — DR drill evidence UI stays planned until filed.',
      },
      {
        id: 'T-P7-WORM-OPS',
        status: 'waived',
        owner: 'ops',
        engProxy: 'T-P7-WORM-STUB + verifyAuditWithAnchor + worm runbook',        note: 'Waived for Built — production WORM cron still recommended; stub never claims durable.',
      },
    ],
    note: 'Phase 7 Built via human scorecard 2026-12-05. Evidence rows stay non-claiming; readinessGates stay planned.',
  };
}

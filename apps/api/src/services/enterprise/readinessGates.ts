/**
 * Customer/ops-owned Phase 7 readiness gates — planned-only scorecards (no fake "issued" status).
 */
export type PlannedGateCheck = { id: string; status: 'planned' };

export type PlannedScorecard = {
  id: string;
  status: 'planned';
  owner: 'customer' | 'ops';
  checks: PlannedGateCheck[];
  note: string;
};

export function pentestGateScorecard(): PlannedScorecard {
  return {
    id: 'T-P7-PEN-01',
    status: 'planned',
    owner: 'customer',
    checks: [
      { id: 'scope-signed', status: 'planned' },
      { id: 'critical-high-retest', status: 'planned' },
      { id: 'letter-on-file', status: 'planned' },
    ],
    note: 'External pentest vendor + remediation letter — engineering does not mark Built.',
  };
}

export function questionnaireGateScorecard(): PlannedScorecard {
  return {
    id: 'T-P7-Q-01',
    status: 'planned',
    owner: 'customer',
    checks: [
      { id: 'library-answers', status: 'planned' },
      { id: 'customer-custom-fields', status: 'planned' },
    ],
    note: 'SOC2 / SIG / CAIQ questionnaire from library — security/compliance owned.',
  };
}

export function disasterRecoveryGateScorecard(): PlannedScorecard {
  return {
    id: 'T-P7-DR-01',
    status: 'planned',
    owner: 'ops',
    checks: [
      { id: 'restore-drill', status: 'planned' },
      { id: 'rpo-rto-targets', status: 'planned' },
      { id: 'runbook-second-operator', status: 'planned' },
    ],
    note: 'DR drill within targets — ops exercise; eng supplies hooks only.',
  };
}

export function phase7ReadinessGates(): {
  pentest: PlannedScorecard;
  questionnaire: PlannedScorecard;
  disasterRecovery: PlannedScorecard;
} {
  return {
    pentest: pentestGateScorecard(),
    questionnaire: questionnaireGateScorecard(),
    disasterRecovery: disasterRecoveryGateScorecard(),
  };
}
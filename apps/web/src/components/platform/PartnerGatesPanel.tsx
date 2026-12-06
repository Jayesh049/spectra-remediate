'use client';

export type PartnerGateRow = {
  id: string;
  status: string;
  owner: string;
  engProxy?: string;
  partnerExitClaim: false;
  note: string;
};

export type PartnerGatesPayload = {
  id: string;
  phaseStatus: string;
  gates: PartnerGateRow[];
  note: string;
};

/**
 * Choice 1.A honesty: planned partner/ops exit gates with partnerExitClaim always false.
 * Hidden from the console UI — internal planning only.
 */
export function PartnerGatesPanel(_props: {
  gates: PartnerGatesPayload | null | undefined;
  testId: string;
}) {
  return null;
}

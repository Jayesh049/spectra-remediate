'use client';

export type PartnerGateRow = {
  id: string;
  status: string;
  owner: string;
  engProxy?: string;
    note: string;
};

export type PartnerGatesPayload = {
  id: string;
  phaseStatus: string;
  gates: PartnerGateRow[];
  note: string;
};

/**
 * Choice 1.A honesty: planned partner/ops completion gates with waived until evidence filed.
 * Hidden from the console UI — internal planning only.
 */
export function PartnerGatesPanel(_props: {
  gates: PartnerGatesPayload | null | undefined;
  testId: string;
}) {
  return null;
}

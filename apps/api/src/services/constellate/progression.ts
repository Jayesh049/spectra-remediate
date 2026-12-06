/**
 * Kill-chain progression score (blueprint 08 / WP-4.4).
 * score = best monotone path weight × proximity × actor specificity.
 */

export type KillStage =
  | 'recon'
  | 'initial_access'
  | 'exploit'
  | 'foothold'
  | 'lateral'
  | 'impact';

export const KILL_STAGES: KillStage[] = [
  'recon',
  'initial_access',
  'exploit',
  'foothold',
  'lateral',
  'impact',
];

export const STAGE_WEIGHT: Record<KillStage, number> = {
  recon: 0.15,
  initial_access: 0.3,
  exploit: 0.45,
  foothold: 0.6,
  lateral: 0.8,
  impact: 1.0,
};

export const STAGE_ATTACK: Record<KillStage, string> = {
  recon: 'TA0043',
  initial_access: 'TA0001',
  exploit: 'TA0002',
  foothold: 'TA0003',
  lateral: 'TA0008',
  impact: 'TA0040',
};

const RULE_STAGE: Array<{ re: RegExp; stage: KillStage }> = [
  { re: /scanner_ua|recon|enum|fingerprint/i, stage: 'recon' },
  { re: /auth_fail|auth_burst|credential|phishing|initial/i, stage: 'initial_access' },
  { re: /sqli|xss|path_traversal|rce|exploit|injection/i, stage: 'exploit' },
  { re: /foothold|webshell|persist|session/i, stage: 'foothold' },
  { re: /lateral|pivot|remote_exec/i, stage: 'lateral' },
  { re: /exfil|impact|ransomware|destroy/i, stage: 'impact' },
];

export type ProximityBucket = 'act' | 'attend' | 'track_star' | 'track' | 'none';

export function stageForRule(ruleId: string): KillStage {
  for (const row of RULE_STAGE) {
    if (row.re.test(ruleId)) return row.stage;
  }
  return 'recon';
}

export function proximityFactor(bucket: ProximityBucket = 'none'): number {
  if (bucket === 'act' || bucket === 'attend') return 1.0;
  if (bucket === 'track_star') return 0.6;
  if (bucket === 'track') return 0.6;
  return 0.3;
}

export interface ProgressionInput {
  ruleIds: string[];
  proximity?: ProximityBucket;
  actorSpecificity?: number;
}

export interface ProgressionResult {
  score: number;
  stages: KillStage[];
  attackIds: string[];
  reasons: string[];
}

/** Best monotone path through observed stages × proximity × actor specificity. */
export function progressionScore(input: ProgressionInput): ProgressionResult {
  const observed = new Set(input.ruleIds.map(stageForRule));
  const stages = KILL_STAGES.filter((s) => observed.has(s));
  let pathWeight = 0;
  const reasons: string[] = [];
  let expectedIdx = 0;
  for (const stage of stages) {
    const idx = KILL_STAGES.indexOf(stage);
    if (idx >= expectedIdx) {
      pathWeight = Math.max(pathWeight, STAGE_WEIGHT[stage]);
      reasons.push(`${stage} (${STAGE_ATTACK[stage]})`);
      expectedIdx = idx;
    }
  }
  if (stages.length === 0) {
    return { score: 0, stages: [], attackIds: [], reasons: ['no mapped stages'] };
  }

  const prox = proximityFactor(input.proximity ?? 'none');
  const actor = Math.min(1, Math.max(0.1, input.actorSpecificity ?? 0.5));
  const score = Math.min(1, pathWeight * prox * actor);
  return {
    score,
    stages,
    attackIds: stages.map((s) => STAGE_ATTACK[s]),
    reasons: [
      ...reasons,
      `proximity=${input.proximity ?? 'none'}→${prox}`,
      `actorSpecificity=${actor.toFixed(2)}`,
    ],
  };
}

/** Backward-compatible chain score over entity-kind diversity (legacy stub shape). */
export function chainScoreFromKinds(kindCount: number): number {
  if (kindCount <= 0) return 0;
  return Math.min(1, kindCount / 14);
}

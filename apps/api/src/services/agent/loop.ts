/**
 * Tiered agent loop (Phase 5): max_steps=12, max_cost_usd=0.50, max_repeats=2.
 * Tools are READ / PROPOSE / ACT; ACT requires SEAL approval_requests + resume.
 * Costs are server-side tariffs (WP-5.9) — never trust client-supplied costUsd.
 */
export type ToolTier = 'READ' | 'PROPOSE' | 'ACT';

export const AGENT_DEFAULTS = {
  maxSteps: 12,
  maxCostUsd: 0.5,
  maxRepeats: 2,
} as const;

/** Pricing budget for median investigation cost (Phase 5 exit number). */
export const PRICING_BUDGET_USD = AGENT_DEFAULTS.maxCostUsd;

/** Fixed per-tier COGS tariffs used when no ai_calls rollup is available. */
export const TOOL_COST_USD: Record<ToolTier, number> = {
  READ: 0.01,
  PROPOSE: 0.03,
  ACT: 0.05,
};

export interface AgentRunLimits {
  maxSteps: number;
  maxCostUsd: number;
  maxRepeats: number;
}

export function toolCostUsd(tier: ToolTier): number {
  return TOOL_COST_USD[tier];
}

export function withinBudget(
  used: { steps: number; costUsd: number },
  limits: AgentRunLimits = AGENT_DEFAULTS,
): boolean {
  return used.steps < limits.maxSteps && used.costUsd < limits.maxCostUsd;
}

/** Median of a numeric sample (average of two middle values for even length). */
export function medianUsd(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid]!;
  return (sorted[mid - 1]! + sorted[mid]!) / 2;
}

/** Detect identical tool+args repeats that would spin the loop. */
export function detectLoopRepeat(
  recentFingerprints: string[],
  nextFingerprint: string,
  maxRepeats: number = AGENT_DEFAULTS.maxRepeats,
): boolean {
  let streak = 0;
  for (let i = recentFingerprints.length - 1; i >= 0; i--) {
    if (recentFingerprints[i] !== nextFingerprint) break;
    streak += 1;
  }
  return streak >= maxRepeats;
}

export function toolFingerprint(toolName: string, argsHash: string): string {
  return `${toolName}:${argsHash}`;
}

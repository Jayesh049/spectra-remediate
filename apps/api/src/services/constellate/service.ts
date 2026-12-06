/**
 * CONSTELLATE (Phase 4): order-independent incident correlation.
 */
import {
  correlate,
  correlateChainScore,
  type ConstellateAlert,
  type CorrelateOptions,
  type CorrelateResult,
} from './correlate';

export type { ConstellateAlert, CorrelateOptions, CorrelateResult };
export { correlate, correlateChainScore };

/** Progression / chain score for an alert set (0–1). */
export function chainScore(alerts: readonly ConstellateAlert[]): number {
  return correlateChainScore(alerts);
}

export function narrativeFor(alerts: readonly ConstellateAlert[], _score?: number): string {
  if (!alerts.length) return 'No alerts in this incident.';
  const { clusters } = correlate(alerts);
  if (clusters[0]?.narrative) return clusters[0].narrative;
  const entities = [...new Set(alerts.flatMap((a) => a.entities.map((e) => `${e.kind}=${e.value}`)))];
  return `Incident covers ${alerts.length} alert(s). Shared entities: ${entities.slice(0, 6).join(', ') || 'none'}.`;
}

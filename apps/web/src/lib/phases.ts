/** Choice 1.A honesty: status strings from GET /platform/settings phases[]. */

export type PhaseApiStatus = 'built' | 'preview' | 'planned';

export function phaseStatusLabel(status: string): string {
  if (status === 'built') return 'Built';
  if (status === 'preview') return 'Preview';
  return 'Planned';
}

export function phaseBadgeClass(status: string): string {
  if (status === 'built') return 'badge badge-success';
  if (status === 'preview') return 'badge';
  return 'badge badge-warn';
}

/** Offline fallback when /platform/settings is unreachable — matches scorecard Built 0–7. */
export function defaultPhaseStatus(phaseId: number): PhaseApiStatus {
  if (phaseId >= 0 && phaseId <= 8) return 'built';
  return 'planned';
}
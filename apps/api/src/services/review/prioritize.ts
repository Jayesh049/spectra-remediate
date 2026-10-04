import type { ReviewLine } from './types';

/** Task 5 helper — prioritize remediation order (critical security first). */
export function buildSuggestedOrder(lineReviews: ReviewLine[], limit = 10): string[] {
  const phaseA = lineReviews.filter((r) => r.phase === 'A');
  const phaseB = lineReviews.filter((r) => r.phase === 'B');

  return [
    ...phaseA
      .filter((r) => r.severity === 'critical')
      .map((r) => `Fix ${r.type} in ${r.file}:${r.line}`),
    ...phaseA
      .filter((r) => r.severity !== 'critical')
      .map((r) => `Fix ${r.type} in ${r.file}:${r.line}`),
    ...phaseB.slice(0, 3).map((r) => `Address ${r.title} at ${r.file}:${r.line}`),
  ].slice(0, limit);
}

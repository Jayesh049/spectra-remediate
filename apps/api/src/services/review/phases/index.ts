import type { PhaseReviewer } from '../types';
import { qualityPhaseReviewer } from './qualityPhase';
import { securityPhaseReviewer } from './securityPhase';

/** Default phase pipeline order — security before quality. */
export const DEFAULT_PHASE_REVIEWERS: PhaseReviewer[] = [
  securityPhaseReviewer,
  qualityPhaseReviewer,
];

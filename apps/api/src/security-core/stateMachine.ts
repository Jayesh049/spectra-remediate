/**
 * The finding state machine (Phase 1; mandate section 20).
 *
 * A finding moves forward one stage at a time as the engine learns more, and only the stage that
 * did the work may move it. The verifier sets `resolved`; a person sets `false_positive` or
 * `accepted_risk`; a scan that sees a fixed finding again sets `reopened`. Anything else is refused,
 * so the state a finding shows is the state it has actually reached.
 *
 * The older `status` column (open / confirmed / false_positive / accepted_risk / fixed) is kept in
 * step through `statusFor`, so the existing Security page and its tests keep working unchanged.
 */
import type { FindingStatus } from '../services/scan/store';
import type { LifecycleState } from './models';

export const LIFECYCLE_ORDER: readonly LifecycleState[] = [
  'observed',
  'potential',
  'analyzed',
  'evidence_collected',
  'safely_confirmed',
  'verified',
  'risk_assessed',
  'remediation_generated',
  'fixed',
  'rechecked',
  'resolved',
];

export const SIDE_STATES: readonly LifecycleState[] = ['false_positive', 'accepted_risk', 'reopened', 'manual_verification_required'];

export const ALL_STATES: readonly LifecycleState[] = [...LIFECYCLE_ORDER, ...SIDE_STATES];

/** Who is allowed to make a transition. */
export type Actor = 'engine' | 'verifier' | 'user' | 'scan';

const MAIN: Record<LifecycleState, readonly LifecycleState[]> = {
  observed: ['potential', 'analyzed'],
  potential: ['analyzed', 'false_positive'],
  analyzed: ['evidence_collected', 'false_positive'],
  // Verification may confirm, may fail to confirm (back to evidence only), or may be impossible.
  evidence_collected: ['safely_confirmed', 'risk_assessed', 'manual_verification_required', 'false_positive', 'accepted_risk'],
  safely_confirmed: ['verified', 'risk_assessed'],
  verified: ['risk_assessed'],
  risk_assessed: ['remediation_generated', 'accepted_risk', 'false_positive', 'manual_verification_required'],
  remediation_generated: ['fixed', 'risk_assessed', 'manual_verification_required', 'accepted_risk'],
  fixed: ['rechecked', 'reopened', 'manual_verification_required'],
  rechecked: ['resolved', 'reopened', 'manual_verification_required'],
  resolved: ['reopened'],
  false_positive: ['reopened'],
  accepted_risk: ['reopened', 'risk_assessed'],
  reopened: ['analyzed', 'evidence_collected', 'risk_assessed'],
  manual_verification_required: ['verified', 'rechecked', 'resolved', 'reopened', 'false_positive', 'accepted_risk', 'remediation_generated'],
};

/** Which actor may set which state. */
const ACTORS: Record<LifecycleState, readonly Actor[]> = {
  observed: ['engine'],
  potential: ['engine'],
  analyzed: ['engine', 'scan'],
  evidence_collected: ['engine'],
  safely_confirmed: ['verifier'],
  verified: ['verifier', 'user'],
  risk_assessed: ['engine'],
  remediation_generated: ['engine'],
  fixed: ['engine', 'scan'],
  rechecked: ['verifier'],
  resolved: ['verifier', 'user'],
  false_positive: ['user'],
  accepted_risk: ['user'],
  reopened: ['scan', 'verifier', 'user'],
  manual_verification_required: ['verifier', 'engine'],
};

export class IllegalTransitionError extends Error {
  readonly from: LifecycleState;
  readonly to: LifecycleState;
  readonly actor: Actor;

  constructor(from: LifecycleState, to: LifecycleState, actor: Actor, reason: string) {
    super(`Cannot move a finding from ${from} to ${to} as ${actor}: ${reason}.`);
    this.name = 'IllegalTransitionError';
    this.from = from;
    this.to = to;
    this.actor = actor;
  }
}

export function isLifecycleState(value: unknown): value is LifecycleState {
  return typeof value === 'string' && (ALL_STATES as readonly string[]).includes(value);
}

export function canTransition(from: LifecycleState, to: LifecycleState, actor: Actor): boolean {
  return MAIN[from].includes(to) && ACTORS[to].includes(actor);
}

/** Throws unless the move is one the table allows for this actor. */
export function assertTransition(from: LifecycleState, to: LifecycleState, actor: Actor): void {
  if (from === to) throw new IllegalTransitionError(from, to, actor, 'it is already in that state');
  if (!MAIN[from].includes(to)) throw new IllegalTransitionError(from, to, actor, `${to} does not follow ${from}`);
  if (!ACTORS[to].includes(actor)) throw new IllegalTransitionError(from, to, actor, `only ${ACTORS[to].join(' or ')} may set ${to}`);
}

/** States in which the finding still needs attention. */
export function isOpenState(state: LifecycleState): boolean {
  return !['resolved', 'false_positive', 'accepted_risk'].includes(state);
}

/**
 * The older status column, kept consistent with the lifecycle so both views agree:
 *   resolved / fixed / rechecked -> fixed          false_positive -> false_positive
 *   accepted_risk -> accepted_risk                 safely_confirmed / verified -> confirmed
 *   everything else -> open
 */
export function statusFor(state: LifecycleState): FindingStatus {
  switch (state) {
    case 'resolved':
    case 'fixed':
    case 'rechecked':
      return 'fixed';
    case 'false_positive':
      return 'false_positive';
    case 'accepted_risk':
      return 'accepted_risk';
    case 'safely_confirmed':
    case 'verified':
      return 'confirmed';
    default:
      return 'open';
  }
}

/** The lifecycle state a legacy status maps to, for rows that predate the lifecycle column. */
export function lifecycleForStatus(status: FindingStatus): LifecycleState {
  switch (status) {
    case 'confirmed':
      return 'verified';
    case 'false_positive':
      return 'false_positive';
    case 'accepted_risk':
      return 'accepted_risk';
    case 'fixed':
      return 'fixed';
    case 'fixed_pending_verification':
      return 'fixed';
    default:
      return 'analyzed';
  }
}

/** Every legal move from a state, for the UI to offer and for the tests to enumerate. */
export function nextStates(from: LifecycleState, actor: Actor): LifecycleState[] {
  return MAIN[from].filter((to) => ACTORS[to].includes(actor));
}

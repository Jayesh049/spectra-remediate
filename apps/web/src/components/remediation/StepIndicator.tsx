'use client';

export const STEPS = [
  { key: 'analyze', label: 'Analyze code' },
  { key: 'review', label: 'Review' },
  { key: 'generate', label: 'Generate fixes' },
  { key: 'changes', label: 'Proposed changes' },
  { key: 'deliver', label: 'Deliver' },
  { key: 'regenerate', label: 'Regenerate' },
] as const;

export type StepKey = (typeof STEPS)[number]['key'];

type StepState = 'done' | 'active' | 'ready' | 'locked';

const STATE_TEXT: Record<StepState, string> = {
  done: 'Done',
  active: 'Current',
  ready: 'Available',
  locked: 'Locked',
};

type Props = {
  /** The step needing attention now, or null when everything required is done. */
  current: StepKey | null;
  done: ReadonlySet<StepKey>;
  reachable: ReadonlySet<StepKey>;
};

/** The six stages of the workflow and where the user is in them. */
export function StepIndicator({ current, done, reachable }: Props) {
  return (
    <nav aria-label="Remediation progress">
      <ol className="step-indicator">
        {STEPS.map((step, i) => {
          const state: StepState =
            current === step.key ? 'active' : done.has(step.key) ? 'done' : reachable.has(step.key) ? 'ready' : 'locked';
          return (
            <li key={step.key} className={`step step-${state}`} aria-current={state === 'active' ? 'step' : undefined}>
              <span className="task-index step-index" aria-hidden="true">
                {state === 'done' ? '✓' : i + 1}
              </span>
              <span className="step-text">
                <span className="sr-only">Step {i + 1}: </span>
                <span className="step-label">{step.label}</span>
                <span className="step-state">{STATE_TEXT[state]}</span>
              </span>
            </li>
          );
        })}
      </ol>
    </nav>
  );
}

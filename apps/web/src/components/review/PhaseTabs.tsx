'use client';

import type { ReviewPhase } from './types';

type PhaseFilter = 'all' | ReviewPhase;

type Props = {
  value: PhaseFilter;
  onChange: (value: PhaseFilter) => void;
};

const TABS: Array<{ key: PhaseFilter; label: string }> = [
  { key: 'all', label: 'All' },
  { key: 'A', label: 'Phase A · Security' },
  { key: 'B', label: 'Phase B · Quality' },
];

export function PhaseTabs({ value, onChange }: Props) {
  return (
    <div className="phase-tabs">
      {TABS.map((t) => (
        <button
          key={t.key}
          type="button"
          className={`phase-tab ${value === t.key ? 'phase-tab-active' : ''}`}
          onClick={() => onChange(t.key)}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
}

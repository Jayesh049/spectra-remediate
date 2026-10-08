'use client';

import type { KeyValue } from '@/lib/apiClientApi';

type Props<T extends KeyValue> = {
  rows: T[];
  onChange: (rows: T[]) => void;
  keyPlaceholder?: string;
  valuePlaceholder?: string;
  /** Make a new row. Defaults to an enabled empty text row. */
  blank?: () => T;
  /** Rendered after the value, per row: a kind switch, a file input. */
  extra?: (row: T, update: (patch: Partial<T>) => void) => React.ReactNode;
  /** When set, the value cell renders this instead of the text input. */
  valueCell?: (row: T, update: (patch: Partial<T>) => void) => React.ReactNode;
  /** The value on a line of its own under the name, for a narrow panel. */
  stacked?: boolean;
  testId?: string;
};

/** Rows of key, value and an on/off switch: query parameters, headers, form fields, variables. */
export function RowsEditor<T extends KeyValue>({ rows, onChange, keyPlaceholder = 'name', valuePlaceholder = 'value', blank, extra, valueCell, stacked, testId }: Props<T>) {
  const make = blank ?? (() => ({ key: '', value: '' }) as T);
  const update = (index: number, patch: Partial<T>) => onChange(rows.map((row, i) => (i === index ? { ...row, ...patch } : row)));
  const remove = (index: number) => onChange(rows.filter((_, i) => i !== index));
  return (
    <div className="apic-rows" data-testid={testId}>
      {rows.map((row, i) => {
        const value = valueCell ? valueCell(row, (patch) => update(i, patch)) : <input className="input mono-input" value={row.value} placeholder={valuePlaceholder} onChange={(e) => update(i, { value: e.target.value } as Partial<T>)} aria-label="Value" />;
        return (
          <div className={`apic-row${stacked ? ' apic-row-stacked' : extra ? ' apic-row-extra' : ''}`} key={i}>
            <input type="checkbox" checked={row.enabled !== false} onChange={(e) => update(i, { enabled: e.target.checked } as Partial<T>)} aria-label="Send this row" title={row.enabled === false ? 'Off: not sent' : 'On: sent'} />
            <input className="input mono-input" value={row.key} placeholder={keyPlaceholder} onChange={(e) => update(i, { key: e.target.value } as Partial<T>)} aria-label="Name" />
            {!stacked && value}
            {extra?.(row, (patch) => update(i, patch))}
            <button type="button" className="ghost-btn" onClick={() => remove(i)} aria-label="Remove row" title="Remove">
              ×
            </button>
            {stacked && <div className="apic-row-value">{value}</div>}
          </div>
        );
      })}
      <div>
        <button type="button" className="btn btn-small" onClick={() => onChange([...rows, make()])}>
          Add row
        </button>
      </div>
    </div>
  );
}

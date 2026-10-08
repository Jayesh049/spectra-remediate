'use client';

import { useEffect, useState } from 'react';
import type { Environment, EnvironmentVariable } from '@/lib/apiClientApi';
import { RowsEditor } from './RowsEditor';

type Props = {
  environments: Environment[];
  environmentId: string;
  secrets: Record<string, string>;
  canWrite: boolean;
  onSelect: (id: string) => void;
  onSecrets: (secrets: Record<string, string>) => void;
  onForget: () => void;
  onCreate: (name: string) => Promise<void>;
  onSave: (id: string, variables: EnvironmentVariable[]) => Promise<void>;
  onDelete: (id: string) => Promise<void>;
  onExport: (environment: Environment) => void;
};

/** Environments give {{variables}} their values. Secret values are typed here and stay in this browser. */
export function EnvironmentPicker({ environments, environmentId, secrets, canWrite, onSelect, onSecrets, onForget, onCreate, onSave, onDelete, onExport }: Props) {
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState('');
  const [editing, setEditing] = useState(false);
  const [rows, setRows] = useState<EnvironmentVariable[]>([]);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState('');
  const environment = environments.find((e) => e.id === environmentId) ?? null;
  const secretRows = environment?.variables.filter((v) => v.secret) ?? [];
  const kept = Object.values(secrets).some(Boolean);

  // Rows being edited belong to one environment: choosing another closes the editor unsaved.
  useEffect(() => {
    setEditing(false);
    setRows([]);
    setProblem('');
  }, [environmentId]);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setProblem('');
    try {
      await fn();
    } catch (e) {
      setProblem(e instanceof Error ? e.message : 'That did not work.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="panel stack-gap" aria-labelledby="apic-env-title" style={{ gap: 'var(--space-3)' }}>
      <div className="panel-head">
        <div className="metric-label" id="apic-env-title">
          Environment
        </div>
        {canWrite && (
          <button type="button" className="ghost-btn" onClick={() => setCreating((v) => !v)} data-testid="apic-new-environment" aria-expanded={creating}>
            New
          </button>
        )}
      </div>
      <select className="select" value={environmentId} onChange={(e) => onSelect(e.target.value)} data-testid="apic-env-select" aria-label="Environment">
        <option value="">No environment</option>
        {environments.map((e) => (
          <option key={e.id} value={e.id}>
            {e.name}
          </option>
        ))}
      </select>
      {creating && (
        <form
          className="apic-toolbar"
          onSubmit={(e) => {
            e.preventDefault();
            if (!name.trim() || busy) return;
            void run(async () => {
              await onCreate(name.trim());
              setName('');
              setCreating(false);
            });
          }}
        >
          <input className="input apic-grow" value={name} onChange={(e) => setName(e.target.value)} placeholder="environment name" aria-label="New environment name" data-testid="apic-new-environment-name" autoFocus />
          <button type="submit" className="btn btn-small btn-primary" disabled={busy || !name.trim()} data-testid="apic-new-environment-create">
            Create
          </button>
        </form>
      )}

      {environment && !editing && (
        <>
          {environment.variables.length === 0 && <div className="muted" style={{ fontSize: 12 }}>No variables yet.</div>}
          {environment.variables.length > 0 && (
            <table className="table apic-table apic-env-table" data-testid="apic-env-variables">
              <tbody>
                {environment.variables.map((v) => (
                  <tr key={v.key} style={{ opacity: v.enabled === false ? 0.5 : 1 }} title={v.enabled === false ? 'Switched off: not used' : undefined}>
                    <td className="mono apic-wrap">{`{{${v.key}}}`}</td>
                    <td className="mono apic-wrap">
                      {v.secret ? (
                        <input
                          type="password"
                          className="input mono-input"
                          value={secrets[v.key] ?? ''}
                          placeholder="secret value, kept in this browser"
                          onChange={(e) => onSecrets({ ...secrets, [v.key]: e.target.value })}
                          aria-label={`Secret value of ${v.key}`}
                          data-testid={`apic-secret-${v.key}`}
                          autoComplete="off"
                        />
                      ) : (
                        v.value
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {secretRows.length > 0 && (
            <div className="notice" style={{ fontSize: 12 }}>
              Secret values stay in this browser, for you only, until you sign out or press Forget. They travel only inside the requests that use them. SPECTRA never stores them; history shows them masked.
            </div>
          )}
          <div className="apic-toolbar">
            {canWrite && (
              <button
                type="button"
                className="btn btn-small"
                onClick={() => {
                  setRows(environment.variables.map((v) => ({ ...v })));
                  setEditing(true);
                }}
                data-testid="apic-env-edit"
              >
                Edit variables
              </button>
            )}
            <button type="button" className="btn btn-small" onClick={() => onExport(environment)} data-testid="apic-env-export" title="A Postman environment file; secret values are left blank">
              Export
            </button>
            {(secretRows.length > 0 || kept) && (
              <button type="button" className="btn btn-small" onClick={onForget} disabled={!kept} data-testid="apic-env-forget">
                Forget secrets
              </button>
            )}
            {canWrite && (
              <button
                type="button"
                className="btn btn-small btn-danger"
                onClick={() => {
                  if (window.confirm(`Remove the environment "${environment.name}"?`)) void run(() => onDelete(environment.id));
                }}
              >
                Delete
              </button>
            )}
          </div>
        </>
      )}

      {environment && editing && (
        <>
          <RowsEditor<EnvironmentVariable>
            rows={rows}
            onChange={setRows}
            keyPlaceholder="variable"
            valuePlaceholder="value"
            stacked
            blank={() => ({ key: '', value: '' })}
            valueCell={(row, update) =>
              row.secret ? (
                <span className="muted" style={{ fontSize: 12 }}>
                  Secret: type its value after saving. It is never stored.
                </span>
              ) : (
                <input className="input mono-input" value={row.value ?? ''} placeholder="value" onChange={(e) => update({ value: e.target.value })} aria-label="Value" />
              )
            }
            extra={(row, update) => (
              <label className="filter-field" title="A secret's value stays in your browser">
                <input type="checkbox" checked={row.secret === true} onChange={(e) => update({ secret: e.target.checked || undefined, value: e.target.checked ? '' : row.value })} aria-label={`Keep ${row.key || 'this variable'} secret`} /> secret
              </label>
            )}
            testId="apic-env-rows"
          />
          <div className="apic-toolbar">
            <button
              type="button"
              className="btn btn-small btn-primary"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  // A row with neither a name nor a value was added by mistake: it is left out, not refused.
                  const keep = rows.filter((r) => r.key.trim() || (r.value ?? '').trim());
                  await onSave(environment.id, keep);
                  setEditing(false);
                })
              }
              data-testid="apic-env-save"
            >
              Save variables
            </button>
            <button type="button" className="btn btn-small" onClick={() => setEditing(false)}>
              Cancel
            </button>
          </div>
        </>
      )}
      {problem && <div className="error apic-wrap">{problem}</div>}
    </section>
  );
}

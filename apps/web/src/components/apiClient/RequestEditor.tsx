'use client';

import { useState } from 'react';
import { MAX_BODY_BYTES, METHODS, formatBytes, type AuthSpec, type BodySpec, type FormField, type KeyValue, type Method, type RawLanguage } from '@/lib/apiClientApi';
import { CHECK_TYPES, MASKED_VARIABLE, nextId, type CheckRow, type Draft } from './draft';
import { RowsEditor } from './RowsEditor';
import { onTabKeys } from './useDialog';

type Tab = 'params' | 'headers' | 'body' | 'auth' | 'checks';
const TABS: Array<{ id: Tab; label: string }> = [
  { id: 'params', label: 'Params' },
  { id: 'headers', label: 'Headers' },
  { id: 'body', label: 'Body' },
  { id: 'auth', label: 'Auth' },
  { id: 'checks', label: 'Checks' },
];
const TAB_IDS = TABS.map((t) => t.id);
const LANGUAGES: RawLanguage[] = ['json', 'text', 'xml', 'html', 'javascript'];

export interface VariableState {
  name: string;
  resolved: boolean;
  /** Why there is no value, in plain words, when there is none. */
  hint?: string;
}

type Props = {
  draft: Draft;
  onChange: (draft: Draft) => void;
  onSend: () => void;
  onSave: () => void;
  sending: boolean;
  /** Variable names the request uses, each with whether a value is known. */
  variables: VariableState[];
  /** From the last refused send, when values were missing. */
  unresolved: string[];
  canSave: boolean;
  canSend: boolean;
  /** The auth an inheriting request takes from its folder or collection, as words. */
  inheritedAuth: string;
  /** Folders of the request's collection, for moving a saved request. */
  folders: Array<{ id: string; path: string }>;
  /** The editor holds edits that are not saved. */
  dirty: boolean;
};

function readFileAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? '').split(',')[1] ?? '');
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });
}

/** A file read for a body, or the reason it was not: the API sends at most 2 MB. */
async function readFileForBody(file: File): Promise<{ base64: string } | { problem: string }> {
  if (file.size > MAX_BODY_BYTES) return { problem: `${file.name} is ${formatBytes(file.size)}; a body can be at most ${formatBytes(MAX_BODY_BYTES)}.` };
  return { base64: await readFileAsBase64(file) };
}

export function RequestEditor({ draft, onChange, onSend, onSave, sending, variables, unresolved, canSave, canSend, inheritedAuth, folders, dirty }: Props) {
  const [tab, setTab] = useState<Tab>('params');
  const set = (patch: Partial<Draft>) => onChange({ ...draft, ...patch });
  const setBody = (body: BodySpec) => set({ body });
  const setAuth = (auth: AuthSpec) => set({ auth });
  const count = (n: number) => (n ? ` ${n}` : '');
  const bodyCount = draft.body.mode === 'none' ? 0 : draft.body.mode === 'raw' ? (draft.body.text ? 1 : 0) : draft.body.mode === 'binary' ? (draft.body.base64 ? 1 : 0) : draft.body.fields.length;
  const hasUrl = Boolean(draft.url.trim());
  const mayCall = canSend && hasUrl && !sending;
  // The last refusal named variables; only those the request still uses are worth repeating.
  const used = new Set(variables.map((v) => v.name));
  const stillUnresolved = unresolved.filter((n) => used.has(n));
  const masked = variables.some((v) => `{{${v.name}}}` === MASKED_VARIABLE);

  return (
    <section className="panel stack-gap" aria-label="Request">
      {draft.savedRequestId && (
        <div className="apic-saved-row">
          <label className="field">
            <span className="muted">Name</span>
            <input className="input" value={draft.name} onChange={(e) => set({ name: e.target.value })} disabled={!canSave} data-testid="apic-request-name" />
          </label>
          <label className="field">
            <span className="muted">Folder</span>
            <select className="select" value={draft.folderId ?? ''} onChange={(e) => set({ folderId: e.target.value || null })} disabled={!canSave} data-testid="apic-request-folder">
              <option value="">Top level</option>
              {folders.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.path}
                </option>
              ))}
            </select>
          </label>
        </div>
      )}
      <div className="apic-urlbar">
        <select className="select mono-input" value={draft.method} onChange={(e) => set({ method: e.target.value as Method })} data-testid="apic-method" aria-label="Method">
          {METHODS.map((m) => (
            <option key={m} value={m}>
              {m}
            </option>
          ))}
        </select>
        <input
          className="input mono-input"
          value={draft.url}
          onChange={(e) => set({ url: e.target.value })}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && mayCall) onSend();
          }}
          placeholder="http://localhost:4000/health or {{baseUrl}}/api/users"
          data-testid="apic-url"
          aria-label="Address"
          spellCheck={false}
        />
        <div className="apic-urlbar-actions">
          <button type="button" className="btn btn-primary" onClick={onSend} disabled={!mayCall} data-testid="apic-send" title={canSend ? undefined : 'Your role can read requests but not send them'}>
            {sending ? 'Sending…' : 'Send'}
          </button>
          <button type="button" className="btn" onClick={onSave} disabled={!canSave || !hasUrl} data-testid="apic-save" title={canSave ? 'Keep this request in a collection' : 'Your role cannot save requests'}>
            {draft.savedRequestId ? 'Save' : 'Save as…'}
          </button>
        </div>
      </div>
      {dirty && draft.savedRequestId && (
        <div className="muted" style={{ fontSize: 12 }} data-testid="apic-unsaved">
          Unsaved changes.
        </div>
      )}

      {(variables.length > 0 || stillUnresolved.length > 0) && (
        <div className="apic-chips" data-testid="apic-variables">
          {variables.map((v) => (
            <span key={v.name} className={`chip apic-chip${v.resolved ? ' chip-on' : ''}`} title={v.resolved ? 'A value is known for this variable' : (v.hint ?? 'No value yet')}>
              {`{{${v.name}}}`}
              {v.resolved ? '' : ' · no value'}
            </span>
          ))}
          {stillUnresolved.length > 0 && <span className="notice">Not sent: no value for {stillUnresolved.map((n) => `{{${n}}}`).join(', ')}.</span>}
        </div>
      )}
      {masked && (
        <div className="notice" style={{ fontSize: 12 }}>
          {MASKED_VARIABLE} marks a value history did not keep, such as a credential. Type the real value, or a {'{{variable}}'}, in its place before sending.
        </div>
      )}

      <div className="segmented apic-segmented" role="tablist" aria-label="Request parts">
        {TABS.map((t) => (
          <button
            key={t.id}
            id={`apic-req-tab-${t.id}`}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            aria-controls="apic-req-panel"
            tabIndex={tab === t.id ? 0 : -1}
            onClick={() => setTab(t.id)}
            onKeyDown={(e) => onTabKeys(e, TAB_IDS, tab, setTab, 'apic-req')}
            data-testid={`apic-tab-${t.id}`}
          >
            {t.label}
            {t.id === 'params' ? count(draft.query.length) : t.id === 'headers' ? count(draft.headers.length) : t.id === 'body' ? count(bodyCount) : t.id === 'checks' ? count(draft.checks.length) : ''}
          </button>
        ))}
      </div>

      <div className="apic-tabs-body" role="tabpanel" id="apic-req-panel" aria-labelledby={`apic-req-tab-${tab}`}>
        {tab === 'params' && <RowsEditor rows={draft.query} onChange={(query) => set({ query })} keyPlaceholder="parameter" testId="apic-query" />}
        {tab === 'headers' && (
          <>
            <RowsEditor rows={draft.headers} onChange={(headers) => set({ headers })} keyPlaceholder="Header-Name" testId="apic-headers" />
            <p className="muted" style={{ margin: 0, fontSize: 12 }}>
              A credential header (Authorization, Cookie, an API key) cannot be saved with its value written out: write {'{{name}}'} and keep the value as a secret variable. Host, Content-Length, Transfer-Encoding and Connection are set from the address and the body.
            </p>
          </>
        )}
        {tab === 'body' && <BodyEditor body={draft.body} onChange={setBody} />}
        {tab === 'auth' && <AuthEditor auth={draft.auth} onChange={setAuth} inherited={inheritedAuth} />}
        {tab === 'checks' && <ChecksEditor rows={draft.checks} onChange={(checks) => set({ checks })} />}
      </div>

      <label className="filter-field" style={{ fontSize: 12 }}>
        <input type="checkbox" checked={draft.followRedirects} onChange={(e) => set({ followRedirects: e.target.checked })} /> Follow redirects (each hop is checked against the authorised hosts)
      </label>
    </section>
  );
}

function BodyEditor({ body, onChange }: { body: BodySpec; onChange: (body: BodySpec) => void }) {
  const [fileProblem, setFileProblem] = useState('');
  const modes: Array<BodySpec['mode']> = ['none', 'raw', 'urlencoded', 'formdata', 'binary'];
  const switchTo = (mode: BodySpec['mode']) => {
    if (mode === body.mode) return;
    setFileProblem('');
    switch (mode) {
      case 'none':
        return onChange({ mode: 'none' });
      case 'raw':
        return onChange({ mode: 'raw', text: '', language: 'json' });
      case 'urlencoded':
        return onChange({ mode: 'urlencoded', fields: [] });
      case 'formdata':
        return onChange({ mode: 'formdata', fields: [] });
      case 'binary':
        return onChange({ mode: 'binary', base64: '' });
    }
  };
  return (
    <div className="stack-gap">
      <div className="segmented apic-segmented" role="group" aria-label="Body mode">
        {modes.map((m) => (
          <button key={m} type="button" aria-pressed={body.mode === m} onClick={() => switchTo(m)} data-testid={`apic-body-${m}`}>
            {m === 'urlencoded' ? 'form urlencoded' : m === 'formdata' ? 'form data' : m}
          </button>
        ))}
      </div>
      {body.mode === 'raw' && (
        <>
          <div className="apic-toolbar">
            <label className="filter-field">
              <span>Language</span>
              <select className="select" value={body.language ?? 'text'} onChange={(e) => onChange({ ...body, language: e.target.value as RawLanguage })}>
                {LANGUAGES.map((l) => (
                  <option key={l} value={l}>
                    {l}
                  </option>
                ))}
              </select>
            </label>
            <input className="input mono-input apic-grow" value={body.contentType ?? ''} placeholder="Content-Type (optional, from the language otherwise)" onChange={(e) => onChange({ ...body, contentType: e.target.value || undefined })} aria-label="Content-Type of the raw body" />
          </div>
          <textarea className="textarea mono-input" rows={10} value={body.text} onChange={(e) => onChange({ ...body, text: e.target.value })} data-testid="apic-body-text" spellCheck={false} aria-label="Raw body" />
        </>
      )}
      {body.mode === 'urlencoded' && <RowsEditor rows={body.fields} onChange={(fields) => onChange({ ...body, fields })} keyPlaceholder="field" testId="apic-body-fields" />}
      {body.mode === 'formdata' && (
        <RowsEditor<FormField>
          rows={body.fields}
          onChange={(fields) => onChange({ ...body, fields })}
          keyPlaceholder="field"
          blank={() => ({ key: '', value: '', kind: 'text' })}
          valueCell={(row, update) =>
            row.kind === 'file' ? (
              <span className="apic-file-cell">
                <input
                  type="file"
                  aria-label={`File for ${row.key || 'this field'}`}
                  onChange={async (e) => {
                    const file = e.target.files?.[0];
                    if (!file) return;
                    const read = await readFileForBody(file);
                    if ('problem' in read) {
                      setFileProblem(read.problem);
                      e.target.value = '';
                      return;
                    }
                    setFileProblem('');
                    update({ value: read.base64, fileName: file.name, contentType: file.type || undefined });
                  }}
                />
                {row.fileName && <span className="muted">{row.fileName}</span>}
              </span>
            ) : (
              <input className="input mono-input" value={row.value} placeholder="value" onChange={(e) => update({ value: e.target.value })} aria-label="Value" />
            )
          }
          extra={(row, update) => (
            <select className="select" value={row.kind ?? 'text'} onChange={(e) => update({ kind: e.target.value as 'text' | 'file', value: '', fileName: undefined })} aria-label="Field kind">
              <option value="text">text</option>
              <option value="file">file</option>
            </select>
          )}
          testId="apic-body-fields"
        />
      )}
      {body.mode === 'binary' && (
        <div className="apic-toolbar">
          <input
            type="file"
            aria-label="File to send as the body"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              const read = await readFileForBody(file);
              if ('problem' in read) {
                setFileProblem(read.problem);
                e.target.value = '';
                return;
              }
              setFileProblem('');
              onChange({ mode: 'binary', base64: read.base64, fileName: file.name, contentType: file.type || undefined });
            }}
          />
          {body.fileName && (
            <span className="muted">
              {body.fileName} · {body.contentType ?? 'application/octet-stream'}
            </span>
          )}
        </div>
      )}
      {fileProblem && (
        <div className="error" data-testid="apic-file-problem">
          {fileProblem}
        </div>
      )}
    </div>
  );
}

function AuthEditor({ auth, onChange, inherited }: { auth: AuthSpec; onChange: (auth: AuthSpec) => void; inherited: string }) {
  const types: Array<AuthSpec['type']> = ['inherit', 'noauth', 'bearer', 'basic', 'apikey'];
  const labels: Record<AuthSpec['type'], string> = { inherit: 'Inherit from folder or collection', noauth: 'None', bearer: 'Bearer token', basic: 'Basic', apikey: 'API key' };
  const switchTo = (type: AuthSpec['type']) => {
    if (type === auth.type) return;
    switch (type) {
      case 'inherit':
        return onChange({ type: 'inherit' });
      case 'noauth':
        return onChange({ type: 'noauth' });
      case 'bearer':
        return onChange({ type: 'bearer', token: '{{token}}' });
      case 'basic':
        return onChange({ type: 'basic', username: '', password: '{{password}}' });
      case 'apikey':
        return onChange({ type: 'apikey', key: 'X-API-Key', value: '{{apiKey}}', in: 'header' });
    }
  };
  return (
    <div className="stack-gap">
      <label className="filter-field">
        <span>Type</span>
        <select className="select" value={auth.type} onChange={(e) => switchTo(e.target.value as AuthSpec['type'])} data-testid="apic-auth-type">
          {types.map((t) => (
            <option key={t} value={t}>
              {labels[t]}
            </option>
          ))}
        </select>
      </label>
      {auth.type === 'bearer' && (
        <label className="field">
          <span className="muted">Token (write {'{{name}}'} and keep the value as a secret variable)</span>
          <input className="input mono-input" value={auth.token} onChange={(e) => onChange({ ...auth, token: e.target.value })} />
        </label>
      )}
      {auth.type === 'basic' && (
        <div className="apic-fields">
          <label className="field">
            <span className="muted">Username</span>
            <input className="input mono-input" value={auth.username} onChange={(e) => onChange({ ...auth, username: e.target.value })} />
          </label>
          <label className="field">
            <span className="muted">Password (a {'{{variable}}'})</span>
            <input className="input mono-input" value={auth.password} onChange={(e) => onChange({ ...auth, password: e.target.value })} />
          </label>
        </div>
      )}
      {auth.type === 'apikey' && (
        <div className="apic-fields">
          <label className="field">
            <span className="muted">Key</span>
            <input className="input mono-input" value={auth.key} onChange={(e) => onChange({ ...auth, key: e.target.value })} />
          </label>
          <label className="field">
            <span className="muted">Value (a {'{{variable}}'})</span>
            <input className="input mono-input" value={auth.value} onChange={(e) => onChange({ ...auth, value: e.target.value })} />
          </label>
          <label className="field">
            <span className="muted">Add to</span>
            <select className="select" value={auth.in} onChange={(e) => onChange({ ...auth, in: e.target.value as 'header' | 'query' })}>
              <option value="header">header</option>
              <option value="query">query</option>
            </select>
          </label>
        </div>
      )}
      {auth.type === 'inherit' && (
        <p className="muted" style={{ margin: 0, fontSize: 12 }} data-testid="apic-auth-inherited">
          Sent with {inherited}.
        </p>
      )}
    </div>
  );
}

function ChecksEditor({ rows, onChange }: { rows: CheckRow[]; onChange: (rows: CheckRow[]) => void }) {
  const update = (index: number, patch: Partial<CheckRow>) => onChange(rows.map((r, i) => (i === index ? { ...r, ...patch } : r)));
  return (
    <div className="stack-gap" data-testid="apic-checks">
      {rows.map((row, i) => {
        const def = CHECK_TYPES.find((t) => t.value === row.type)!;
        return (
          <div className={`apic-check-row${def.b ? '' : ' no-b'}`} key={row.id}>
            <input className="input" value={row.title} placeholder="what this checks (optional)" onChange={(e) => update(i, { title: e.target.value })} aria-label="Check title" />
            <select className="select" value={row.type} onChange={(e) => update(i, { type: e.target.value as CheckRow['type'], a: '', b: '' })} aria-label="Check type">
              {CHECK_TYPES.map((t) => (
                <option key={t.value} value={t.value}>
                  {t.label}
                </option>
              ))}
            </select>
            <input className="input mono-input" value={row.a} placeholder={def.a} onChange={(e) => update(i, { a: e.target.value })} aria-label={def.b ? 'Path' : 'Expected'} />
            {def.b && <input className="input mono-input" value={row.b} placeholder={def.b} onChange={(e) => update(i, { b: e.target.value })} aria-label="Expected value" />}
            <button type="button" className="ghost-btn" onClick={() => onChange(rows.filter((_, j) => j !== i))} aria-label="Remove check" title="Remove">
              ×
            </button>
          </div>
        );
      })}
      <div className="apic-toolbar">
        <button type="button" className="btn btn-small" onClick={() => onChange([...rows, { id: nextId('check'), title: '', type: 'status', a: '', b: '' }])} data-testid="apic-add-check">
          Add check
        </button>
        <span className="muted" style={{ fontSize: 12 }}>Checks are judged on the answer; no scripts. Saved with the request. An untitled check is named after what it checks.</span>
      </div>
    </div>
  );
}

export type { KeyValue };

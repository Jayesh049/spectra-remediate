'use client';

import { useState } from 'react';
import { MAX_IMPORT_BYTES, MAX_IMPORT_REQUEST_BYTES, formatBytes, importCollection, type ImportResult } from '@/lib/apiClientApi';
import { useDialog } from './useDialog';

type Props = {
  projectId: string;
  onClose: () => void;
  onImported: (result: ImportResult) => void;
};

const FILE_SUFFIX = /\.(postman_collection\.|postman_environment\.)?(json|har|txt|sh|curl)$/i;

/** Paste or choose a Postman export, a HAR file, a cURL command or a raw request. Credentials in it become secret variables. */
export function ImportExport({ projectId, onClose, onImported }: Props) {
  const [text, setText] = useState('');
  const [name, setName] = useState('');
  // The name field follows the chosen file until the person types a name of their own.
  const [nameFromFile, setNameFromFile] = useState(true);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState('');
  const [result, setResult] = useState<ImportResult | null>(null);
  // The text last imported: importing it again would make a second copy, so Import waits for a change.
  const [importedText, setImportedText] = useState<string | null>(null);
  const ref = useDialog<HTMLElement>(onClose);

  const size = new Blob([text]).size;
  // What goes over the wire is the text inside JSON, where escaping can double it: both limits count.
  const sentSize = size > MAX_IMPORT_BYTES ? size : new Blob([JSON.stringify(text)]).size;
  const tooLarge = size > MAX_IMPORT_BYTES || sentSize > MAX_IMPORT_REQUEST_BYTES;
  const alreadyImported = importedText !== null && importedText === text;

  const run = async () => {
    if (busy || alreadyImported) return;
    // A file refused when chosen left no text: pressing Import repeats why.
    if (!text.trim()) return;
    if (tooLarge) {
      setProblem(`This is ${formatBytes(size)}; an import can be at most ${formatBytes(MAX_IMPORT_BYTES)}. Nothing was sent.`);
      return;
    }
    setBusy(true);
    setProblem('');
    try {
      const imported = await importCollection({ projectId, text, name: name.trim() || undefined });
      setResult(imported);
      setImportedText(text);
      onImported(imported);
    } catch (e) {
      setProblem(e instanceof Error ? e.message : 'The import did not work.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="drawer-backdrop" onClick={onClose} />
      <aside className="drawer apic-drawer" role="dialog" aria-modal="true" aria-labelledby="apic-import-title" data-testid="apic-import" ref={ref} tabIndex={-1}>
        <div className="drawer-head">
          <div>
            <div className="kicker">API client</div>
            <h2 className="h2" style={{ margin: 0 }} id="apic-import-title">
              Import
            </h2>
            <p className="muted" style={{ margin: '4px 0 0', fontSize: 12 }}>A Postman collection (v2.0 or v2.1) or environment, a HAR file from a browser, a cURL command, or a raw HTTP request. Scripts are counted and ignored. Any credential in it becomes a secret variable; its value is never stored.</p>
          </div>
          <button type="button" className="ghost-btn" onClick={onClose} aria-label="Close">
            ×
          </button>
        </div>
        <div className="drawer-body">
          <label className="field">
            <span className="muted">File</span>
            <input
              type="file"
              accept=".json,.har,.txt,.sh,.curl"
              onChange={async (e) => {
                const file = e.target.files?.[0];
                if (!file) return;
                setProblem('');
                if (file.size > MAX_IMPORT_BYTES) {
                  setProblem(`${file.name} is ${formatBytes(file.size)}; an import can be at most ${formatBytes(MAX_IMPORT_BYTES)}. A browser HAR is mostly answer bodies: export it without content, or split it.`);
                  e.target.value = '';
                  return;
                }
                setText(await file.text());
                if (nameFromFile || !name) {
                  setName(file.name.replace(FILE_SUFFIX, ''));
                  setNameFromFile(true);
                }
              }}
            />
          </label>
          <label className="field">
            <span className="muted">Or paste it</span>
            <textarea className="textarea mono-input" rows={12} value={text} onChange={(e) => (setText(e.target.value), setProblem(''))} placeholder={'{ "info": { "name": "...", "schema": ".../v2.1.0/collection.json" }, "item": [ ... ] }\n\ncurl -X POST http://localhost:4000/login -H "Content-Type: application/json" -d "{...}"'} data-testid="apic-import-text" spellCheck={false} />
          </label>
          {tooLarge && !problem && <div className="error">This is {formatBytes(size)}; an import can be at most {formatBytes(MAX_IMPORT_BYTES)}.</div>}
          <label className="field">
            <span className="muted">Collection name (optional, the export's own otherwise)</span>
            <input
              className="input"
              value={name}
              onChange={(e) => {
                setName(e.target.value);
                setNameFromFile(false);
              }}
            />
          </label>
          {problem && <div className="error apic-wrap">{problem}</div>}
          {result && (
            <div className="panel stack-gap" style={{ gap: 6 }} data-testid="apic-import-summary">
              <strong className="apic-wrap">
                {result.collection
                  ? `Imported ${result.summary.requests} request${result.summary.requests === 1 ? '' : 's'} into “${result.collection.name}”`
                  : result.environment
                    ? `Imported the environment “${result.environment.name}” with ${result.summary.variables} variable${result.summary.variables === 1 ? '' : 's'}`
                    : 'Nothing was imported'}
              </strong>
              <span className="muted" style={{ fontSize: 12.5 }}>
                {result.summary.format} · {result.summary.folders} folder{result.summary.folders === 1 ? '' : 's'} · {result.summary.variables} variable{result.summary.variables === 1 ? '' : 's'}
                {result.summary.scriptsIgnored ? ` · ${result.summary.scriptsIgnored} script${result.summary.scriptsIgnored === 1 ? '' : 's'} ignored` : ''}
              </span>
              {result.summary.credentialsReplaced.length > 0 && (
                <span className="notice apic-wrap" style={{ fontSize: 12.5 }}>
                  Credentials replaced by secret variables: {result.summary.credentialsReplaced.map((n) => `{{${n}}}`).join(', ')}
                  {result.environment ? `, in the environment “${result.environment.name}”. Type their values there; they stay in your browser.` : '.'}
                </span>
              )}
              {result.summary.warnings.length > 0 && (
                <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12.5 }} className="muted">
                  {result.summary.warnings.map((w) => (
                    <li key={w} className="apic-wrap">
                      {w}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
        <div className="drawer-foot">
          <div className="apic-toolbar">
            <button type="button" className="btn btn-primary" onClick={() => void run()} disabled={busy || !text.trim() || tooLarge || alreadyImported} data-testid="apic-import-run" title={alreadyImported ? 'This text is imported already; change it to import again' : undefined}>
              {busy ? 'Importing…' : alreadyImported ? 'Imported' : 'Import'}
            </button>
            <button type="button" className="btn" onClick={onClose}>
              {result ? 'Done' : 'Cancel'}
            </button>
          </div>
        </div>
      </aside>
    </>
  );
}

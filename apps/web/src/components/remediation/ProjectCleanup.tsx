'use client';

import { useState, type KeyboardEvent } from 'react';
import { remediationApi, type ProjectOption, type RemovalSummary } from '@/lib/remediationApi';
import { formatBytes } from '@/lib/uploads';

type Action = 'free' | 'delete';

type Props = {
  projects: ProjectOption[];
  /** Called after a project's files or the project itself were removed, so the lists can reload. */
  onChanged: () => void;
};

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

function onDisk(summary: RemovalSummary): string {
  return summary.files.count ? `${plural(summary.files.count, 'file')}, ${formatBytes(summary.files.bytes)}` : 'no files';
}

function recordsLine(summary: RemovalSummary): string {
  const { findings, scans, sessions, deliveries, evidence } = summary.records;
  const parts = [plural(findings, 'finding'), plural(scans, 'scan'), plural(sessions, 'analysis', 'analyses'), plural(deliveries, 'delivered fix set')];
  if (evidence) parts.push(plural(evidence, 'evidence file'));
  return parts.join(', ');
}

/**
 * Clearing out old uploads (5 Oct 2026). Two different actions, kept apart because one keeps the
 * work and the other does not: freeing the space removes the files and keeps the findings and the
 * history; deleting removes the project and everything in it. Both say first exactly what would go,
 * and neither runs until the project's name is typed.
 */
export function ProjectCleanup({ projects, onChanged }: Props) {
  const [openId, setOpenId] = useState<string | null>(null);
  const [summary, setSummary] = useState<RemovalSummary | null>(null);
  const [action, setAction] = useState<Action | null>(null);
  const [typed, setTyped] = useState('');
  const [working, setWorking] = useState(false);
  const [problem, setProblem] = useState('');
  const [done, setDone] = useState('');

  if (!projects.length) return null;

  function close() {
    setOpenId(null);
    setSummary(null);
    setAction(null);
    setTyped('');
    setProblem('');
  }

  async function open(projectId: string) {
    if (openId === projectId) return close();
    // Reset fields without nulling openId first — a batched setOpenId(null)+setOpenId(id)
    // can leave the panel unmounted in some remount paths (Existing project tab).
    setSummary(null);
    setAction(null);
    setTyped('');
    setProblem('');
    setDone('');
    setOpenId(projectId);
    try {
      setSummary(await remediationApi.removalSummary(projectId));
    } catch (err) {
      setProblem(err instanceof Error ? err.message : String(err));
    }
  }

  const confirmed = summary !== null && typed.trim() === summary.name.trim();

  async function confirm() {
    if (!summary || !action || !confirmed || working) return;
    setWorking(true);
    setProblem('');
    try {
      if (action === 'free') {
        const result = await remediationApi.freeProjectSpace(summary.projectId, typed);
        setDone(`Freed ${formatBytes(result.freed.bytes)} from ${summary.name}. ${plural(result.findingsKept, 'finding')} kept.`);
      } else {
        await remediationApi.deleteProject(summary.projectId, typed);
        setDone(`Deleted ${summary.name} and everything in it.`);
      }
      close();
      onChanged();
    } catch (err) {
      setProblem(err instanceof Error ? err.message : String(err));
    } finally {
      setWorking(false);
    }
  }

  // This sits inside the Analyze form: Enter in the name box must confirm here, never start an analysis.
  function onKey(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key !== 'Enter') return;
    e.preventDefault();
    void confirm();
  }

  return (
    <section className="cleanup" aria-labelledby="cleanup-heading">
      <h3 id="cleanup-heading" className="h3">
        Clean up old uploads
      </h3>
      <p className="muted cleanup-hint">
        Free space removes a project&apos;s files and keeps its findings and history. Delete removes the project and everything in it.
      </p>
      {done && (
        <p className="notice" role="status">
          {done}
        </p>
      )}
      <ul className="cleanup-list">
        {projects.map((p) => (
          <li key={p.id} className="cleanup-row">
            <div className="cleanup-row-head">
              <span className="cleanup-name">{p.name}</span>
              <span className="muted cleanup-date">{new Date(p.createdAt).toLocaleDateString()}</span>
              {!p.hasSource && <span className="pill">files removed</span>}
              <button
                type="button"
                className="ghost-btn btn-small"
                aria-expanded={openId === p.id}
                aria-label={`Clean up ${p.name}`}
                onClick={() => void open(p.id)}
              >
                {openId === p.id ? 'Close' : 'Clean up'}
              </button>
            </div>

            {openId === p.id && (
              <div className="cleanup-panel" data-testid="cleanup-panel">
                {!summary && !problem && <p className="muted">Counting what this project holds…</p>}
                {summary && (
                  <>
                    <p className="cleanup-facts">
                      On disk: <strong>{onDisk(summary)}</strong>. Records: {recordsLine(summary)}.
                    </p>

                    {!action && (
                      <div className="cleanup-actions">
                        <button
                          type="button"
                          className="btn btn-small"
                          disabled={!summary.files.count}
                          title={summary.files.count ? undefined : 'Nothing is left on disk for this project.'}
                          onClick={() => setAction('free')}
                        >
                          Free space…
                        </button>
                        <button type="button" className="btn btn-small btn-danger" onClick={() => setAction('delete')}>
                          Delete project…
                        </button>
                      </div>
                    )}

                    {action && (
                      <div className="cleanup-confirm">
                        {action === 'free' ? (
                          <p>
                            This removes {onDisk(summary)}: the upload, the unpacked source, delivered fix sets and bundles. The project, its{' '}
                            {plural(summary.records.findings, 'finding')} and its history stay. It cannot be analysed again, and its fix sets cannot be
                            downloaded, until it is uploaded again.
                          </p>
                        ) : (
                          <p>
                            This removes the project and everything in it: {onDisk(summary)}, {recordsLine(summary)}. It cannot be undone.
                          </p>
                        )}
                        <label className="upload-field">
                          <span className="upload-label">
                            Type <strong>{summary.name}</strong> to confirm
                          </span>
                          <input
                            className="input"
                            value={typed}
                            autoComplete="off"
                            spellCheck={false}
                            aria-label="Project name to confirm"
                            onChange={(e) => setTyped(e.target.value)}
                            onKeyDown={onKey}
                          />
                        </label>
                        <div className="cleanup-actions">
                          <button
                            type="button"
                            className={`btn btn-small ${action === 'delete' ? 'btn-danger' : 'btn-primary'}`}
                            disabled={!confirmed || working}
                            onClick={() => void confirm()}
                          >
                            {working ? 'Removing…' : action === 'free' ? 'Free the space' : 'Delete the project'}
                          </button>
                          <button
                            type="button"
                            className="ghost-btn btn-small"
                            onClick={() => {
                              setAction(null);
                              setTyped('');
                            }}
                          >
                            Cancel
                          </button>
                        </div>
                      </div>
                    )}
                  </>
                )}
                {problem && (
                  <div className="error" role="alert">
                    {problem}
                  </div>
                )}
              </div>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

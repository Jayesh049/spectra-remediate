'use client';

/**
 * Reachability (Phase 2, WP-2.3): whether the vulnerable code of a dependency can be reached from an
 * entry point in this project, and the path of calls that shows it.
 *
 * Each hop that has a file and line can be opened to read the source around it. The source is shown
 * as plain text, line by line, never as HTML. The panel renders nothing at all while the feature is off,
 * so a flag-off page looks exactly as it did before.
 */

import { useEffect, useRef, useState } from 'react';
import { api } from '@/lib/api';

type Hop = { qualname: string; path: string | null; line: number | null };

type Reachability = {
  status: 'reachable' | 'unknown' | 'not_reachable';
  approximate: boolean;
  path: string[];
  locations: Hop[];
  note: string;
  engineVersion: string;
  computedAt: string;
};

type ReachabilityResponse = { enabled: boolean; reachability: Reachability | null };

type SourceResponse = { path: string; text: string; bytes: number; line: number | null };

type OpenHop = { key: string; loading: boolean; source?: SourceResponse; error?: string };

/** Lines shown on either side of the hop's line, so a long file stays readable. */
const CONTEXT_LINES = 25;

const STATUS_TEXT: Record<Reachability['status'], string> = {
  reachable: 'Reachable from an entry point in this project',
  not_reachable: 'Not reachable: no entry point found by the analysis calls the vulnerable functions',
  unknown: 'Unknown: the analysis could not decide',
};

const STATUS_PILL: Record<Reachability['status'], string> = {
  reachable: 'pill pill-open',
  not_reachable: 'pill pill-fixed',
  unknown: 'pill pill-accepted_risk',
};

const STATUS_WORD: Record<Reachability['status'], string> = {
  reachable: 'Reachable',
  not_reachable: 'Not reachable',
  unknown: 'Unknown',
};

export function ReachabilityPath({
  findingId,
  projectId,
  label = 'Reachability',
  enabledHint,
}: {
  findingId: string;
  projectId: string;
  label?: string;
  enabledHint?: boolean;
}) {
  const [data, setData] = useState<ReachabilityResponse | null>(null);
  const [error, setError] = useState('');
  const [open, setOpen] = useState<OpenHop | null>(null);
  const hopAbortRef = useRef<AbortController | null>(null);
  const hopSeqRef = useRef(0);

  useEffect(() => {
    const controller = new AbortController();
    hopAbortRef.current?.abort();
    hopAbortRef.current = null;
    setOpen(null);
    setData(null);
    setError('');
    if (enabledHint === false) {
      setData({ enabled: false, reachability: null });
      return () => {
        controller.abort();
      };
    }
    api<ReachabilityResponse>(`/security/findings/${encodeURIComponent(findingId)}/reachability`, {
      signal: controller.signal,
    })
      .then((r) => {
        if (controller.signal.aborted) return;
        setData(r);
        setError('');
      })
      .catch((e) => {
        if (controller.signal.aborted || (e instanceof Error && e.name === 'AbortError')) return;
        setError(e instanceof Error ? e.message : 'Could not load reachability.');
      });
    return () => {
      controller.abort();
      hopAbortRef.current?.abort();
      hopAbortRef.current = null;
    };
  }, [findingId, enabledHint]);

  if (error) return <div className="error">{error}</div>;
  if (!data || !data.enabled) return null;

  const reach = data.reachability;
  if (!reach) {
    return (
      <div className="field" data-testid="reachability-field">
        <span>{label}</span>
        <p className="muted" style={{ margin: 0 }}>Reachability has not been analysed for this finding yet.</p>
      </div>
    );
  }

  const hops: Hop[] = reach.locations.length ? reach.locations : reach.path.map((qualname) => ({ qualname, path: null, line: null }));

  async function openHop(hop: Hop, index: number) {
    if (!hop.path || !hop.line) return;
    const key = `${index}:${hop.path}:${hop.line}`;
    if (open?.key === key) {
      hopAbortRef.current?.abort();
      hopAbortRef.current = null;
      setOpen(null);
      return;
    }
    hopAbortRef.current?.abort();
    const controller = new AbortController();
    hopAbortRef.current = controller;
    const seq = ++hopSeqRef.current;
    setOpen({ key, loading: true });
    try {
      const source = await api<SourceResponse>(
        `/security/projects/${encodeURIComponent(projectId)}/source?path=${encodeURIComponent(hop.path)}&line=${hop.line}`,
        { signal: controller.signal }
      );
      if (controller.signal.aborted || hopSeqRef.current !== seq) return;
      setOpen({ key, loading: false, source });
    } catch (e) {
      if (controller.signal.aborted || hopSeqRef.current !== seq || (e instanceof Error && e.name === 'AbortError')) return;
      setOpen({ key, loading: false, error: e instanceof Error ? e.message : 'Could not read the source.' });
    }
  }

  return (
    <div className="field" data-testid="reachability-field">
      <span>{label}</span>
      <div className="stack-gap" data-testid="reachability">
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <span className={STATUS_PILL[reach.status]} data-testid="reachability-status">
            {STATUS_WORD[reach.status]}
          </span>
          <span className="muted">{STATUS_TEXT[reach.status]}</span>
          {reach.approximate && <span className="muted">(approximate: a method was matched by its name)</span>}
        </div>

        {reach.status === 'reachable' && hops.length > 0 && (
          <ol className="steps" data-testid="reachability-path" style={{ margin: 0 }}>
            {hops.map((hop, index) => {
              const clickable = Boolean(hop.path && hop.line);
              const key = `${index}:${hop.path}:${hop.line}`;
              const isOpen = open?.key === key;
              return (
                <li key={`${hop.qualname}-${index}`}>
                  {clickable ? (
                    <button
                      type="button"
                      className="btn btn-small"
                      data-testid="reachability-hop"
                      onClick={() => openHop(hop, index)}
                      aria-expanded={isOpen}
                    >
                      {hop.qualname}
                    </button>
                  ) : (
                    <span data-testid="reachability-hop-library">{hop.qualname}</span>
                  )}{' '}
                  <span className="mono muted">{clickable ? `${hop.path}:${hop.line}` : 'library code, no source in this project'}</span>
                  {isOpen && open && <SourceView state={open} line={hop.line} />}
                </li>
              );
            })}
          </ol>
        )}

        {reach.note && reach.status !== 'reachable' && <p className="muted" style={{ margin: 0 }}>{reach.note}</p>}
      </div>
    </div>
  );
}

function SourceView({ state, line }: { state: OpenHop; line: number | null }) {
  if (state.loading) return <div className="skeleton" style={{ width: '40%', marginTop: 6 }} />;
  if (state.error) return <div className="error" style={{ marginTop: 6 }}>{state.error}</div>;
  if (!state.source) return null;

  const lines = state.source.text.replace(/\r/g, '').split('\n');
  const target = line ?? state.source.line ?? 1;
  const from = Math.max(1, target - CONTEXT_LINES);
  const to = Math.min(lines.length, target + CONTEXT_LINES);
  const shown = lines.slice(from - 1, to);

  return (
    <pre className="code" data-testid="reachability-source" style={{ marginTop: 6 }}>
      <code>
        {shown.map((text, i) => {
          const n = from + i;
          return (
            <span key={n} style={{ display: 'block', background: n === target ? 'rgba(255, 200, 0, 0.18)' : undefined }}>
              {`${String(n).padStart(4, ' ')}  ${text}`}
            </span>
          );
        })}
      </code>
    </pre>
  );
}

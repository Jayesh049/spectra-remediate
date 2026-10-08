'use client';

import { useMemo, useState } from 'react';
import { formatBytes, formatMs, statusClass, type CheckOutcome, type RedirectHop, type RunOutcome, type RunSummary, type SendResponse, type Targets } from '@/lib/apiClientApi';
import { highlightLines } from '@/lib/highlight';
import { Segments } from '@/components/remediation/Segments';
import { onTabKeys } from './useDialog';

export interface Refusal {
  message: string;
  host?: string;
  allowed?: Omit<Targets, 'canAuthorize'>;
  /** The redirect that was refused; absent or 0 when the address itself was. */
  hop?: number | null;
  redirects?: RedirectHop[];
}

type Props = {
  response: SendResponse | null;
  run: RunSummary | null;
  checks: CheckOutcome[];
  refusal: Refusal | null;
  error: string | null;
  sending: boolean;
};

type Tab = 'body' | 'raw' | 'headers' | 'checks';
const TAB_IDS: Tab[] = ['body', 'raw', 'headers', 'checks'];

function prettyJson(text: string): string | null {
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return null;
  }
}

/** A heading for a send that got no answer, in words rather than the stored outcome value. */
export function outcomeHeading(outcome: RunOutcome): string {
  switch (outcome) {
    case 'refused':
      return 'Refused, nothing sent';
    case 'timeout':
      return 'No answer in time';
    case 'error':
      return 'Could not connect';
    default:
      return 'No answer';
  }
}

/**
 * Node's connection errors in words ("connect ECONNREFUSED 127.0.0.1:1" says nothing to most people).
 * Returns null for anything it does not know; the raw text stays available as a technical detail.
 */
export function connectionWords(error: string, url?: string | null): string | null {
  let host = '';
  try {
    host = url ? new URL(url).host : '';
  } catch {
    host = '';
  }
  const at = (fallback: string) => host || fallback;
  const refused = /ECONNREFUSED\s+([^\s;]+)/.exec(error);
  if (refused) return `Nothing is listening at ${refused[1]}: the connection was refused. Check that the application is running and the port is right.`;
  if (/ENOTFOUND|EAI_AGAIN/.test(error)) return `The host name ${at('in the address')} could not be found. Check the address.`;
  if (/ECONNRESET|socket hang up/i.test(error)) return `${host ? `${host} closed` : 'The server closed'} the connection before it answered.`;
  if (/EHOSTUNREACH|ENETUNREACH/.test(error)) return `${at('The host')} could not be reached from the API's computer.`;
  if (/ETIMEDOUT/.test(error)) return `The connection to ${at('the host')} timed out before it opened.`;
  if (/CERT|SSL|self[- ]signed|unable to verify/i.test(error)) return `The certificate of ${at('the host')} was not accepted.`;
  return null;
}

const EXTENSIONS: Array<[RegExp, string]> = [
  [/png/i, 'png'],
  [/jpe?g/i, 'jpg'],
  [/gif/i, 'gif'],
  [/webp/i, 'webp'],
  [/svg/i, 'svg'],
  [/pdf/i, 'pdf'],
  [/zip/i, 'zip'],
  [/gzip/i, 'gz'],
  [/json/i, 'json'],
  [/xml/i, 'xml'],
  [/octet-stream/i, 'bin'],
];

/** A file name for a downloaded answer: the last part of the address, with an extension from its type. */
export function downloadName(finalUrl: string, contentType: string | null): string {
  let base = 'response';
  try {
    const last = decodeURIComponent(new URL(finalUrl).pathname.split('/').filter(Boolean).pop() ?? '');
    if (last) base = last.replace(/[\\/:*?"<>|]+/g, '_').slice(0, 120);
  } catch {
    /* not an address: keep the default name */
  }
  if (/\.[A-Za-z0-9]{1,8}$/.test(base)) return base;
  const ext = EXTENSIONS.find(([re]) => re.test(contentType ?? ''))?.[1] ?? 'bin';
  return `${base}.${ext}`;
}

function AllowedChips({ allowed }: { allowed: Omit<Targets, 'canAuthorize'> }) {
  return (
    <div className="apic-chips">
      {allowed.loopback.map((h) => (
        <span key={h} className="chip apic-chip">
          {h}
        </span>
      ))}
      {allowed.envHosts.map((h) => (
        <span key={h} className="chip apic-chip" title="Allowed by the server's settings">
          {h}
        </span>
      ))}
      {allowed.tenantHosts.map((h) => (
        <span key={h.id} className="chip chip-on apic-chip" title={h.note || 'Authorised in this workspace'}>
          {h.host}
        </span>
      ))}
      {allowed.appRuns.map((r) => (
        <span key={r.id} className="chip chip-on apic-chip">
          {r.proxyOrigin ?? r.origin}
        </span>
      ))}
    </div>
  );
}

/** The answer, read in full: status, time, size, body pretty or raw, headers, checks. A refusal says what would have been allowed. */
export function ResponsePane({ response, run, checks, refusal, error, sending }: Props) {
  const [tab, setTab] = useState<Tab>('body');
  const isJson = response?.body.kind === 'text' && /json/i.test(response.body.contentType ?? '');
  const pretty = useMemo(() => (response?.body.kind === 'text' && response.body.text !== undefined ? (isJson ? prettyJson(response.body.text) : null) : null), [response, isJson]);
  const lines = useMemo(() => {
    if (!response || response.body.kind !== 'text') return null;
    const text = pretty ?? response.body.text ?? '';
    if (text.length > 400_000) return null;
    return highlightLines(text, pretty ? 'json' : 'other');
  }, [response, pretty]);

  if (refusal) {
    const midChain = Boolean(refusal.hop && refusal.hop > 0);
    return (
      <section className="panel stack-gap" aria-label="Response" data-testid="apic-refused" data-hop={refusal.hop ?? 0}>
        <div className="error apic-wrap">
          <strong>{midChain ? `Stopped at redirect ${refusal.hop}.` : 'Not sent.'}</strong> {refusal.message}
        </div>
        {midChain && refusal.redirects && refusal.redirects.length > 0 && (
          <ol className="apic-redirects muted" data-testid="apic-refused-chain">
            {refusal.redirects.map((r) => (
              <li key={r.hop} className="apic-wrap">
                {r.status} from {r.from} to {r.location}
              </li>
            ))}
          </ol>
        )}
        {refusal.allowed && (
          <div className="stack-gap" style={{ gap: 6 }}>
            <div className="metric-label">Where requests may go</div>
            <AllowedChips allowed={refusal.allowed} />
            {midChain && <p className="muted" style={{ margin: 0, fontSize: 12 }}>An owner or admin can authorise a host your organisation owns in the Targets panel.</p>}
          </div>
        )}
      </section>
    );
  }

  if (error) {
    return (
      <section className="panel" aria-label="Response">
        <div className="error apic-wrap">{error}</div>
      </section>
    );
  }

  if (!response) {
    return (
      <section className="panel" aria-label="Response">
        <div className="empty">
          <strong>{sending ? 'Sending…' : run ? outcomeHeading(run.outcome) : 'No response yet'}</strong>
          <span className="apic-wrap">{run?.error ? (connectionWords(run.error, run.url) ?? run.error) : 'Build a request above and press Send. The answer appears here with its timing, size, headers and checks.'}</span>
          {run?.error && connectionWords(run.error, run.url) && (
            <details className="muted" style={{ fontSize: 12 }}>
              <summary>Technical detail</summary>
              <code className="apic-wrap">{run.error}</code>
            </details>
          )}
        </div>
      </section>
    );
  }

  const bodyText = response.body.kind === 'text' ? (response.body.text ?? '') : '';
  const notes = [...(response.sent.notes ?? []), ...(response.notes ?? [])];
  const download = () => {
    if (response.body.kind !== 'base64' || !response.body.base64) return;
    const bytes = Uint8Array.from(atob(response.body.base64), (c) => c.charCodeAt(0));
    const url = URL.createObjectURL(new Blob([bytes], { type: response.body.contentType ?? 'application/octet-stream' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = downloadName(response.finalUrl, response.body.contentType);
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  const tabLabel = (t: Tab) => (t === 'body' ? (pretty ? 'Body (pretty)' : 'Body') : t === 'headers' ? `Headers ${response.headers.length}` : t === 'checks' ? `Checks ${checks.length}` : 'Raw');

  return (
    <section className="panel stack-gap" aria-label="Response">
      <div className="apic-meta">
        <span className={`pill apic-status ${statusClass(response.status)}`} data-testid="apic-response-status">
          {response.status} {response.statusText}
        </span>
        <span data-testid="apic-response-time" title={`first byte after ${formatMs(response.timing.firstByteMs)}`}>
          {formatMs(response.timing.totalMs)}
        </span>
        <span data-testid="apic-response-size" title={`request about ${formatBytes(response.requestBytes)}`}>
          {formatBytes(response.body.bytes)}
        </span>
        {response.body.encoding && <span className="chip">{response.body.encoding} decoded</span>}
        {response.body.truncated && <span className="notice">{response.body.note ?? 'cut at 2 MB'}</span>}
        <span className="chip" title="How this target was authorised">
          {response.target.kind.replace('_', ' ')}
        </span>
        {response.redirects.length > 0 && (
          <span className="muted apic-meta-url" title={response.redirects.map((r) => `${r.hop}. ${r.status} to ${r.location}`).join('\n')} data-testid="apic-response-redirects">
            {response.redirects.length} redirect{response.redirects.length === 1 ? '' : 's'}, ended at {response.finalUrl}
          </span>
        )}
      </div>
      {notes.length > 0 && (
        <ul className="apic-notes muted" data-testid="apic-send-notes">
          {notes.map((n) => (
            <li key={n}>{n}</li>
          ))}
        </ul>
      )}

      <div className="segmented apic-segmented" role="tablist" aria-label="Response parts">
        {TAB_IDS.map((t) => (
          <button
            key={t}
            id={`apic-res-tab-${t}`}
            type="button"
            role="tab"
            aria-selected={tab === t}
            aria-controls="apic-res-panel"
            tabIndex={tab === t ? 0 : -1}
            onClick={() => setTab(t)}
            onKeyDown={(e) => onTabKeys(e, TAB_IDS, tab, setTab, 'apic-res')}
            data-testid={`apic-response-tab-${t}`}
          >
            {tabLabel(t)}
          </button>
        ))}
      </div>

      <div role="tabpanel" id="apic-res-panel" aria-labelledby={`apic-res-tab-${tab}`} className="apic-tabs-body">
        {tab === 'body' && response.body.kind === 'none' && <div className="muted">The answer has no body.</div>}
        {tab === 'body' && response.body.kind === 'base64' && (
          <div className="apic-toolbar">
            <span className="muted">
              Binary, {formatBytes(response.body.bytes)}
              {response.body.contentType ? ` · ${response.body.contentType}` : ''}
            </span>
            <button type="button" className="btn btn-small" onClick={download} data-testid="apic-response-download">
              Download
            </button>
          </div>
        )}
        {tab === 'body' && response.body.kind === 'text' && (
          <pre className="pre apic-body" data-testid="apic-response-body">
            <code>
              {lines
                ? lines.map((segments, i) => (
                    <span key={i} className="code-line">
                      <Segments segments={segments} />
                      {'\n'}
                    </span>
                  ))
                : pretty ?? bodyText}
            </code>
          </pre>
        )}
        {tab === 'raw' && (
          <pre className="pre apic-body" data-testid="apic-response-raw">
            {response.body.kind === 'text' ? bodyText : response.body.kind === 'base64' ? `${formatBytes(response.body.bytes)} of binary data (base64 below)\n\n${response.body.base64?.slice(0, 4000) ?? ''}${(response.body.base64?.length ?? 0) > 4000 ? '…' : ''}` : ''}
          </pre>
        )}
        {tab === 'headers' && (
          <div className="table-wrap">
            <table className="table apic-table" data-testid="apic-response-headers">
              <thead>
                <tr>
                  <th>Header</th>
                  <th>Value</th>
                </tr>
              </thead>
              <tbody>
                {response.headers.map((h, i) => (
                  <tr key={`${h.key}-${i}`}>
                    <td className="mono apic-wrap">{h.key}</td>
                    <td className="mono apic-wrap">{h.value}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {tab === 'checks' && (
          <div className="table-wrap">
            {checks.length ? (
              <table className="table apic-table" data-testid="apic-response-checks">
                <thead>
                  <tr>
                    <th>Check</th>
                    <th>Result</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {checks.map((c) => (
                    <tr key={c.id}>
                      <td className="apic-wrap">{c.title}</td>
                      <td>
                        <span className={`pill ${c.status === 'passed' ? 'pill-fixed' : c.status === 'failed' ? 'pill-open' : ''}`}>{c.status}</span>
                      </td>
                      <td className="muted apic-wrap">{c.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="muted">No checks on this request. Add some on the Checks tab; they are judged on every send.</div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}

'use client';

import { ClipboardEvent, DragEvent, useCallback, useEffect, useRef, useState } from 'react';
import { downloadAuthed } from '@/lib/download';
import { formatBytes } from '@/lib/uploads';
import {
  fixAllApi,
  type FixAllJob,
  type FixAllStatus,
  remediationApi,
  type RetestJob,
  type RetestVerdict,
  type LocateResult,
  type OcrReading,
  type ReportAttachment,
  type ReportedIssue,
  type ReportInput,
  type ReportSource,
  type SearchResult,
} from '@/lib/remediationApi';

type Props = {
  sessionId: string;
  /** An issue already reported; without one, a new issue is started from `start`. */
  reportId?: string | null;
  start?: { title: string; cwe: number[] };
  onSaved: (report: ReportedIssue) => void;
  onRemoved: (reportId: string) => void;
  onClose: () => void;
};

const SOURCES: Array<{ key: ReportSource; label: string }> = [
  { key: 'burp', label: 'Burp' },
  { key: 'postman', label: 'Postman' },
  { key: 'browser', label: 'Browser' },
  { key: 'other', label: 'Other' },
];

export const REPORT_STATUS_LABEL: Record<ReportedIssue['status'], string> = {
  open: 'Not yet found in the code',
  located: 'Found in the code',
  not_in_code: 'Not in this code',
  fixing: 'Being fixed',
  fixed_retested: 'Fixed and retested',
  fixed_not_retested: 'Fixed, not retested',
  fix_failed: 'No fix passed',
  not_reproduced: 'Not reproduced on this copy',
};

const LOCATION: Record<SearchResult['location']['status'], string> = {
  verified: 'checked against the file now',
  moved: 'moved',
  changed: 'the code changed since the scan',
  file_missing: 'the file is gone',
  file_level: 'the whole file',
  not_comparable: 'not compared',
};

const ACCEPT = 'image/png,image/jpeg,image/webp,.har,.json,.txt,.http';

const FIX_WORDS: Record<FixAllStatus, string> = {
  fixed_retested: 'fixed, and retested on the running application',
  fixed_not_retested: 'fixed, proven by the checks (not retested on a running copy)',
  no_proven_fix: 'not fixed: no fix passed every check',
  skipped: 'not fixed automatically',
};

const RETEST_VERDICT: Record<RetestVerdict, string> = {
  reproduced: 'Reproduced on this copy.',
  not_reproduced: 'Not reproduced on this copy.',
  not_run: 'Not run.',
};

/** Screenshots narrower than this are enlarged before they are read. */
const READ_WIDTH = 2400;

/**
 * A small screenshot drawn larger, in grey with more contrast, for reading only. Text a few pixels
 * high, as in a screenshot pasted out of a PDF report, is read far better at two or three times the
 * size (measured on an audit report's screenshots: confidence about 30% became about 55%).
 */
async function enlargedForReading(url: string | undefined): Promise<Blob | null> {
  if (!url) return null;
  const image = new Image();
  image.src = url;
  try {
    await image.decode();
  } catch {
    return null;
  }
  if (!image.naturalWidth || image.naturalWidth >= READ_WIDTH) return null;
  const scale = Math.min(3, READ_WIDTH / image.naturalWidth);
  const canvas = document.createElement('canvas');
  canvas.width = Math.round(image.naturalWidth * scale);
  canvas.height = Math.round(image.naturalHeight * scale);
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;
  ctx.imageSmoothingQuality = 'high';
  ctx.filter = 'grayscale(1) contrast(1.4)';
  ctx.drawImage(image, 0, 0, canvas.width, canvas.height);
  return new Promise((resolve) => canvas.toBlob((blob) => resolve(blob), 'image/png'));
}

/**
 * The tester's evidence for one issue (5 Oct 2026): what they saw, the request they sent, their
 * screenshots, and where SPECTRA finds the issue in the code. Credentials in a request are taken out
 * by the server before anything is kept; a screenshot is read on the server's own computer.
 */
export function EvidencePanel({ sessionId, reportId = null, start, onSaved, onRemoved, onClose }: Props) {
  const [report, setReport] = useState<ReportedIssue | null>(null);
  const [attachments, setAttachments] = useState<ReportAttachment[]>([]);
  const [thumbs, setThumbs] = useState<Record<string, string>>({});
  const [form, setForm] = useState({ title: start?.title ?? '', source: 'burp' as ReportSource, cwe: start?.cwe.length ? `CWE: ${start.cwe.join(', ')}` : '', severity: '', description: '', request: '' });
  const [saving, setSaving] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [problem, setProblem] = useState('');
  const [reading, setReading] = useState<string | null>(null);
  const [ocr, setOcr] = useState<Record<string, OcrReading>>({});
  const [ocrDraft, setOcrDraft] = useState<Record<string, string>>({});
  const [locating, setLocating] = useState(false);
  const [located, setLocated] = useState<LocateResult | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [fixJob, setFixJob] = useState<FixAllJob | null>(null);
  const [retestJob, setRetestJob] = useState<RetestJob | null>(null);
  const thumbsRef = useRef<Record<string, string>>({});
  const fileRef = useRef<HTMLInputElement>(null);
  const fixPolling = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const retestPolling = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  // Object URLs hold the image in memory until revoked.
  useEffect(() => () => Object.values(thumbsRef.current).forEach((url) => URL.revokeObjectURL(url)), []);
  useEffect(() => () => clearTimeout(fixPolling.current), []);
  useEffect(() => () => clearTimeout(retestPolling.current), []);

  const show = useCallback((next: ReportedIssue) => {
    setReport(next);
    setForm({ title: next.title, source: next.source, cwe: next.cwe.length ? `CWE: ${next.cwe.join(', ')}` : '', severity: next.severity ?? '', description: next.description, request: next.request ?? '' });
    setLocated(next.located);
  }, []);

  const loadThumbs = useCallback(async (id: string, list: ReportAttachment[]) => {
    for (const a of list) {
      if (a.kind !== 'screenshot' || thumbsRef.current[a.id]) continue;
      try {
        const url = await remediationApi.evidenceUrl(id, a.id);
        thumbsRef.current = { ...thumbsRef.current, [a.id]: url };
        setThumbs(thumbsRef.current);
      } catch {
        /* the list still shows the file; only its picture is missing */
      }
    }
  }, []);

  useEffect(() => {
    if (!reportId) return;
    void (async () => {
      try {
        const loaded = await remediationApi.getReport(reportId);
        show(loaded.report);
        setAttachments(loaded.attachments);
        void loadThumbs(loaded.report.id, loaded.attachments);
      } catch (err) {
        setProblem(err instanceof Error ? err.message : String(err));
      }
    })();
  }, [reportId, show, loadThumbs]);

  async function save() {
    setSaving(true);
    setProblem('');
    const input: ReportInput = { title: form.title, source: form.source, cwe: form.cwe, severity: form.severity || undefined, description: form.description, request: form.request || undefined };
    try {
      const saved = report ? await remediationApi.updateReport(report.id, { ...input, request: form.request }) : await remediationApi.createReport(sessionId, input);
      show(saved);
      onSaved(saved);
    } catch (err) {
      setProblem(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  }

  async function upload(files: File[]) {
    if (!report || !files.length) return;
    setUploading(true);
    setProblem('');
    try {
      const result = await remediationApi.attachEvidence(report.id, files);
      const next = [...attachments, ...result.attachments];
      setAttachments(next);
      show(result.report);
      onSaved(result.report);
      void loadThumbs(report.id, result.attachments);
    } catch (err) {
      setProblem(err instanceof Error ? err.message : String(err));
    } finally {
      setUploading(false);
    }
  }

  function onDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    void upload(Array.from(e.dataTransfer.files));
  }

  // A screenshot copied to the clipboard (Win+Shift+S, Burp's "Copy") is pasted straight in.
  function onPaste(e: ClipboardEvent<HTMLDivElement>) {
    const files = Array.from(e.clipboardData.files).filter((f) => f.type.startsWith('image/'));
    if (!files.length) return;
    e.preventDefault();
    void upload(files.map((f, i) => new File([f], f.name && f.name !== 'image.png' ? f.name : `pasted-${Date.now()}-${i}.png`, { type: f.type })));
  }

  async function readText(a: ReportAttachment) {
    if (!report) return;
    setReading(a.id);
    setProblem('');
    try {
      const result = await remediationApi.readScreenshot(report.id, a.id, await enlargedForReading(thumbs[a.id]));
      setOcr((o) => ({ ...o, [a.id]: result }));
      setOcrDraft((d) => ({ ...d, [a.id]: result.suggestedRequest ?? '' }));
    } catch (err) {
      setProblem(err instanceof Error ? err.message : String(err));
    } finally {
      setReading(null);
    }
  }

  async function useRequest(attachmentId: string) {
    if (!report) return;
    const request = ocrDraft[attachmentId]?.trim();
    if (!request) return;
    try {
      const saved = await remediationApi.updateReport(report.id, { request });
      show(saved);
      onSaved(saved);
    } catch (err) {
      setProblem(err instanceof Error ? err.message : String(err));
    }
  }

  async function addObservations(reading: OcrReading) {
    if (!report) return;
    const lines = [
      reading.response ? `Response: ${reading.response.status} ${reading.response.reason}`.trim() : '',
      ...reading.responseHeaders.map((h) => `${h.name}: ${h.value}`),
      ...reading.signs.map((s) => `Seen: ${s}`),
    ].filter(Boolean);
    if (!lines.length) return;
    const description = [form.description.trim(), 'From the screenshot (read by OCR, checked by me):', ...lines].filter(Boolean).join('\n');
    try {
      const saved = await remediationApi.updateReport(report.id, { description });
      show(saved);
      onSaved(saved);
    } catch (err) {
      setProblem(err instanceof Error ? err.message : String(err));
    }
  }

  async function findInCode() {
    if (!report) return;
    setLocating(true);
    setProblem('');
    try {
      const result = await remediationApi.locateReport(report.id);
      show(result.report);
      setLocated(result.located);
      onSaved(result.report);
    } catch (err) {
      setProblem(err instanceof Error ? err.message : String(err));
    } finally {
      setLocating(false);
    }
  }

  async function fixAndRetest() {
    if (!report) return;
    setProblem('');
    try {
      const started = await remediationApi.fixReport(report.id);
      const tick = async () => {
        try {
          const job = await fixAllApi.get(started.id);
          setFixJob(job);
          if (job.status === 'running') fixPolling.current = setTimeout(tick, 1000);
          else {
            const loaded = await remediationApi.getReport(report.id);
            show(loaded.report);
            onSaved(loaded.report);
          }
        } catch {
          fixPolling.current = setTimeout(tick, 2000);
        }
      };
      fixPolling.current = setTimeout(tick, 400);
    } catch (err) {
      setProblem(err instanceof Error ? err.message : String(err));
    }
  }

  async function retestAsUploaded() {
    if (!report) return;
    setProblem('');
    try {
      const started = await fixAllApi.retestReport(report.id);
      setRetestJob(started);
      const tick = async () => {
        try {
          const job = await fixAllApi.getRetest(started.id);
          setRetestJob(job);
          if (job.status === 'running') retestPolling.current = setTimeout(tick, 1000);
          else {
            const loaded = await remediationApi.getReport(report.id);
            show(loaded.report);
            onSaved(loaded.report);
          }
        } catch {
          retestPolling.current = setTimeout(tick, 2000);
        }
      };
      retestPolling.current = setTimeout(tick, 400);
    } catch (err) {
      setProblem(err instanceof Error ? err.message : String(err));
    }
  }

  async function remove() {
    if (!report) return;
    try {
      await remediationApi.deleteReport(report.id);
      onRemoved(report.id);
    } catch (err) {
      setProblem(err instanceof Error ? err.message : String(err));
    }
  }

  const set = (key: keyof typeof form) => (value: string) => setForm((f) => ({ ...f, [key]: value }));

  return (
    <div className="evidence" data-testid="evidence-panel" onPaste={onPaste}>
      <div className="evidence-head">
        <h3 className="h3">{report ? report.title : 'Report this issue with your test evidence'}</h3>
        {report && <span className="pill" data-testid="evidence-status">{REPORT_STATUS_LABEL[report.status]}</span>}
        <button type="button" className="ghost-btn btn-small" onClick={onClose}>
          Close
        </button>
      </div>

      <div className="evidence-grid">
        <label className="upload-field">
          <span className="upload-label">Issue, as the report names it</span>
          <input className="input" value={form.title} maxLength={200} onChange={(e) => set('title')(e.target.value)} placeholder="Server Banner Grabbing" data-testid="evidence-title" />
        </label>
        <div className="upload-field">
          <span className="upload-label">Found with</span>
          <div className="phase-tabs" role="group" aria-label="Which tool found it">
            {SOURCES.map((s) => (
              <button key={s.key} type="button" className={`phase-tab ${form.source === s.key ? 'phase-tab-active' : ''}`} aria-pressed={form.source === s.key} onClick={() => set('source')(s.key)}>
                {s.label}
              </button>
            ))}
          </div>
        </div>
        <label className="upload-field">
          <span className="upload-label">CWE (optional)</span>
          <input className="input" value={form.cwe} maxLength={80} onChange={(e) => set('cwe')(e.target.value)} placeholder="CWE: 16, 200" />
        </label>
        <label className="upload-field">
          <span className="upload-label">Severity (optional)</span>
          <select className="select" value={form.severity} onChange={(e) => set('severity')(e.target.value)}>
            <option value="">Not given</option>
            {['critical', 'high', 'medium', 'low', 'info'].map((s) => (
              <option key={s} value={s}>
                {s[0].toUpperCase() + s.slice(1)}
              </option>
            ))}
          </select>
        </label>
      </div>

      <label className="upload-field">
        <span className="upload-label">What the tester saw, and what should happen instead</span>
        <textarea className="input evidence-text" rows={4} maxLength={20000} value={form.description} onChange={(e) => set('description')(e.target.value)} placeholder="The response to GET / names the server: Server: Microsoft-IIS/10.0. It should not say what runs the site." data-testid="evidence-description" />
      </label>
      <label className="upload-field">
        <span className="upload-label">The request (optional): raw from Burp, a cURL command from Postman, or leave empty and attach a HAR or collection file</span>
        <textarea className="input evidence-text evidence-mono" rows={5} value={form.request} onChange={(e) => set('request')(e.target.value)} placeholder={'GET / HTTP/1.1\nHost: app.example.org'} spellCheck={false} data-testid="evidence-request" />
        <span className="muted evidence-note">Cookies, tokens and passwords are taken out before anything is kept.</span>
      </label>

      <div className="cleanup-actions">
        <button type="button" className="btn btn-upload" disabled={saving || !form.title.trim()} onClick={() => void save()} data-testid="evidence-save">
          {saving ? 'Saving…' : report ? 'Save changes' : 'Save the issue'}
        </button>
        {report && (
          <button type="button" className="btn" disabled={locating} onClick={() => void findInCode()} data-testid="evidence-locate">
            {locating ? 'Looking in the code…' : 'Find it in the code'}
          </button>
        )}
      </div>

      {problem && (
        <div className="error" role="alert">
          {problem}
        </div>
      )}

      {report && (
        <>
          <h4 className="evidence-sub">Screenshots and exports</h4>
          <div
            className="evidence-drop"
            tabIndex={0}
            onDragOver={(e) => e.preventDefault()}
            onDrop={onDrop}
            onClick={() => fileRef.current?.click()}
            onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && fileRef.current?.click()}
            role="button"
            aria-label="Attach a screenshot or an export"
            data-testid="evidence-drop"
          >
            {uploading ? 'Attaching…' : 'Drop a Burp, Postman or browser screenshot here, choose a file, or paste one with Ctrl+V. PNG, JPEG or WebP up to 10 MB; HAR or Postman exports up to 2 MB.'}
            <input
              ref={fileRef}
              type="file"
              multiple
              accept={ACCEPT}
              className="file-picker-input"
              aria-label="Evidence files"
              data-testid="evidence-file"
              onChange={(e) => {
                void upload(Array.from(e.target.files ?? []));
                e.target.value = '';
              }}
            />
          </div>

          {attachments.length > 0 && (
            <ul className="evidence-files">
              {attachments.map((a) => (
                <li key={a.id} className="evidence-file" data-testid="evidence-file-item">
                  {a.kind === 'screenshot' && thumbs[a.id] ? (
                    <a href={thumbs[a.id]} target="_blank" rel="noreferrer">
                      {/* eslint-disable-next-line @next/next/no-img-element */}
                      <img src={thumbs[a.id]} alt={`Screenshot ${a.fileName}`} className="evidence-thumb" />
                    </a>
                  ) : (
                    <span className="evidence-kind">{a.kind === 'screenshot' ? 'Screenshot' : a.kind === 'har' ? 'HAR export' : a.kind === 'postman' ? 'Postman collection' : 'Request'}</span>
                  )}
                  <span className="muted">
                    {a.fileName} · {formatBytes(a.bytes)}
                  </span>
                  {a.kind === 'screenshot' && (
                    <button type="button" className="ghost-btn btn-small" disabled={reading !== null} onClick={() => void readText(a)} data-testid="evidence-ocr">
                      {reading === a.id ? 'Reading…' : 'Read text from screenshot'}
                    </button>
                  )}
                  {ocr[a.id] && (
                    <div className="evidence-ocr" data-testid="evidence-ocr-result">
                      <p className="muted">
                        Read on this computer{ocr[a.id].enlarged ? ' from an enlarged copy' : ''}, confidence {Math.round(ocr[a.id].confidence)}%. Small fonts are misread: check it before you use it.
                      </p>
                      {ocr[a.id].suggestedRequest !== null ? (
                        <>
                          <textarea className="input evidence-text evidence-mono" rows={5} value={ocrDraft[a.id] ?? ''} onChange={(e) => setOcrDraft((d) => ({ ...d, [a.id]: e.target.value }))} spellCheck={false} aria-label="Request read from the screenshot" />
                          <button type="button" className="ghost-btn btn-small" onClick={() => void useRequest(a.id)}>
                            Use this as the request
                          </button>
                        </>
                      ) : (
                        <p className="muted">No request line was read from this screenshot.</p>
                      )}
                      {(ocr[a.id].response || ocr[a.id].responseHeaders.length > 0 || ocr[a.id].signs.length > 0) && (
                        <>
                          <ul className="evidence-facts">
                            {ocr[a.id].response && <li>Response: {ocr[a.id].response!.status} {ocr[a.id].response!.reason}</li>}
                            {ocr[a.id].responseHeaders.map((h) => (
                              <li key={h.name}>
                                {h.name}: {h.value}
                              </li>
                            ))}
                            {ocr[a.id].signs.map((s) => (
                              <li key={s}>Seen: {s}</li>
                            ))}
                          </ul>
                          <button type="button" className="ghost-btn btn-small" onClick={() => void addObservations(ocr[a.id])}>
                            Add what it shows to the description
                          </button>
                        </>
                      )}
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}

          {located && (
            <div className="evidence-located" data-testid="evidence-located">
              <h4 className="evidence-sub">In the code</h4>
              <p>{located.reason}</p>
              {located.findings.length > 0 && (
                <ul className="evidence-facts">
                  {located.findings.map((f) => (
                    <li key={f.ref.id}>
                      <strong>{f.title}</strong>
                      {f.file ? ` · ${f.file}${f.line ? `:${f.line}` : ''}` : ''} · <span className="muted">{LOCATION[f.location.status]}</span>
                    </li>
                  ))}
                </ul>
              )}
              {/* Where the address goes explains a "not found"; beside a finding it only helps when a route answers. */}
              {located.route && located.route.determinable && (located.findings.length === 0 || located.route.declared !== null) && (
                <p className="muted">
                  {located.route.declared ? `The address ${located.route.address} is answered by the route ${located.route.declared || '/'}${located.route.source ? ` (${located.route.source})` : ''}.` : `No route in this code answers ${located.route.address}.`}
                </p>
              )}
              {located.findings.length > 0 && (
                <div className="cleanup-actions">
                  <button type="button" className="btn btn-primary btn-small" disabled={fixJob?.status === 'running'} onClick={() => void fixAndRetest()} data-testid="evidence-fix">
                    {fixJob?.status === 'running' ? 'Fixing and retesting…' : 'Fix and retest'}
                  </button>
                  <span className="muted">Fixes what was found, then runs the application with your request where that can be done here.</span>
                </div>
              )}
              {located.findings.length > 0 && (
                <div className="cleanup-actions">
                  <button type="button" className="btn btn-small" disabled={retestJob?.status === 'running'} onClick={() => void retestAsUploaded()} data-testid="evidence-retest">
                    {retestJob?.status === 'running' ? 'Retesting…' : 'Retest as uploaded'}
                  </button>
                  <span className="muted">Runs the application as you uploaded it, changes nothing, and checks whether the problem is there.</span>
                </div>
              )}
            </div>
          )}

          {retestJob && (
            <div className="evidence-located" data-testid="evidence-retest-result">
              <h4 className="evidence-sub">Retest as uploaded</h4>
              {retestJob.status === 'running' && <p className="muted">{retestJob.progress?.detail ?? 'Starting…'}</p>}
              {retestJob.status === 'failed' && <div className="error">{retestJob.error}</div>}
              {retestJob.result && (
                <>
                  <p>
                    <strong>{RETEST_VERDICT[retestJob.result.verdict]}</strong> {retestJob.result.detail}
                  </p>
                  {retestJob.result.results.length > 0 && (
                    <ul className="evidence-facts">
                      {retestJob.result.results.map((r) => (
                        <li key={r.id}>
                          {r.title}: {r.status === 'failed' ? 'the problem is there' : r.status === 'passed' ? 'answered as expected' : 'not run'}
                          {r.status === 'failed' && <div className="muted">{r.detail}</div>}
                        </li>
                      ))}
                    </ul>
                  )}
                </>
              )}
            </div>
          )}

          {fixJob && (
            <div className="evidence-located" data-testid="evidence-fix-result">
              <h4 className="evidence-sub">Fix and retest</h4>
              {fixJob.status === 'running' && <p className="muted">{fixJob.progress?.detail ?? 'Starting…'}</p>}
              {fixJob.status === 'failed' && <div className="error">{fixJob.error}</div>}
              {fixJob.result && (
                <>
                  <ul className="evidence-facts">
                    {fixJob.result.items.map((i) => (
                      <li key={i.ref.id}>
                        <strong>{i.title}</strong>: {FIX_WORDS[i.status]}
                        {i.summary ? ` (${i.summary})` : ''}
                        {i.retest.map((r) => (
                          <div key={r.id} className="muted">
                            Retest: {r.title}: {r.verdict === 'closed' ? 'failed before the fix, passes after it' : r.verdict.replace('_', ' ')}
                          </div>
                        ))}
                        {i.reason && <div className="muted">{i.reason}</div>}
                      </li>
                    ))}
                  </ul>
                  {fixJob.result.fixSet && (
                    <button
                      type="button"
                      className="btn btn-small"
                      onClick={() => void downloadAuthed(fixAllApi.archivePath(sessionId, fixJob.result!.fixSet!.id), `${(report?.title ?? 'issue').replace(/[^\w.-]+/g, '_')}-fix.zip`)}
                      data-testid="evidence-fix-download"
                    >
                      Download the fixed files
                    </button>
                  )}
                </>
              )}
            </div>
          )}

          <div className="cleanup-actions evidence-remove">
            {!confirmDelete ? (
              <button type="button" className="ghost-btn btn-small" onClick={() => setConfirmDelete(true)}>
                Remove this issue…
              </button>
            ) : (
              <>
                <span>Remove the issue and its {attachments.length} evidence file{attachments.length === 1 ? '' : 's'}?</span>
                <button type="button" className="btn btn-small btn-danger" onClick={() => void remove()}>
                  Remove
                </button>
                <button type="button" className="ghost-btn btn-small" onClick={() => setConfirmDelete(false)}>
                  Keep it
                </button>
              </>
            )}
          </div>
        </>
      )}
    </div>
  );
}

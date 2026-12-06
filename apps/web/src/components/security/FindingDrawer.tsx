'use client';

/**
 * One finding, opened from the list: what it is, how the data got there, the code, and the decision.
 * Dismissing or accepting asks for a reason, because the reason is what makes the decision useful
 * to the next person. Escape or the backdrop closes it.
 */

import { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { api } from '@/lib/api';
import { KIND_LABEL, STATUS_LABEL, traceOf, when, type Finding, type Status } from '@/lib/security';
import { CLASS_LABEL, LIFECYCLE_LABEL, ORIGIN_LABEL, VERIFICATION_LABEL, OUTCOME_LABEL, fixVerdict, impactOf, lifecyclePill, remediationOf, riskPill, rootCauseOf, verificationsOf } from '@/lib/intelligence';
import { Diff } from './FindingIntelligence';
import { VerdictSuggestion, type AppliedSuggestion } from './VerdictSuggestion';
import { RiskSummary } from './RiskPanel';
import { ReachabilityPath } from './ReachabilityPath';
import { OwnershipPanel } from './OwnershipPanel';
import { TriagePanel } from './TriagePanel';

export function FindingDrawer({
  finding,
  reachEnabled,
  onClose,
  onChanged,
}: {
  finding: Finding;
  reachEnabled?: boolean;
  onClose: () => void;
  onChanged: (finding: Finding) => void;
}) {
  const [reason, setReason] = useState('');
  const [acceptedUntil, setAcceptedUntil] = useState('');
  const [reasonClass, setReasonClass] = useState('');
  const [notice, setNotice] = useState('');
  const [saving, setSaving] = useState(false);
  const closeRef = useRef<HTMLButtonElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  // Focus moves into the drawer once, when it opens; Escape closes it from anywhere.
  useEffect(() => {
    closeRef.current?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onCloseRef.current();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  // A different finding starts with an empty form.
  useEffect(() => {
    setReason('');
    setAcceptedUntil('');
    setReasonClass('');
    setNotice('');
  }, [finding.id]);

  /** A decision typed here, or a remembered one applied: the same request, the suggestion's id added. */
  async function changeStatus(next: Status, applying?: AppliedSuggestion) {
    const needsReason = next === 'false_positive' || next === 'accepted_risk';
    const why = applying ? (applying.reason ?? '') : reason.trim();
    const until = applying ? (applying.acceptedUntil ?? '') : acceptedUntil;
    if (needsReason && why.length < 5) {
      setNotice('Say why, in a sentence. The next person reading this needs to know.');
      return;
    }
    if (next === 'accepted_risk' && !until) {
      setNotice('An accepted risk needs a date it comes back.');
      return;
    }

    setSaving(true);
    try {
      const body: Record<string, unknown> = { status: next };
      if (needsReason) body.reason = why;
      if (next === 'accepted_risk') body.acceptedUntil = new Date(until).toISOString();
      if (reasonClass && !applying) body.reasonClass = reasonClass;
      if (applying) body.suggestionId = applying.id;
      const result = await api<{ finding: Finding }>(`/security/findings/${finding.id}/status`, {
        method: 'PATCH',
        body: JSON.stringify(body),
      });
      setReason('');
      setAcceptedUntil('');
      setReasonClass('');
      setNotice(applying ? `Marked as ${STATUS_LABEL[next].toLowerCase()}, as decided before.` : `Marked as ${STATUS_LABEL[next].toLowerCase()}.`);
      onChanged(result.finding);
    } catch (e) {
      setNotice(e instanceof Error ? e.message : 'That did not work.');
    } finally {
      setSaving(false);
    }
  }

  const trace = traceOf(finding);
  const where = finding.occurrence ? `${finding.occurrence.path}${finding.occurrence.startLine ? `:${finding.occurrence.startLine}` : ''}` : '';
  const via = typeof finding.extra?.via === 'string' ? finding.extra.via : '';

  // What the real-time engine has attached, read-only; the full page has the rest.
  const rootCause = rootCauseOf(finding);
  const impact = impactOf(finding);
  const remediation = remediationOf(finding);
  const verifications = verificationsOf(finding);
  const lastVerification = verifications[verifications.length - 1];
  const verdict = fixVerdict(finding, verifications);
  const impactCounts = impact
    ? Object.values(impact)
        .flat()
        .reduce((acc, s) => ({ ...acc, [s.certainty]: acc[s.certainty] + 1 }), { confirmed: 0, possible: 0 })
    : null;

  return (
    <>
      <div className="drawer-backdrop" onClick={onClose} aria-hidden="true" />
      <aside className="drawer" role="dialog" aria-modal="true" aria-labelledby="finding-title" data-testid="finding-drawer" data-finding-id={finding.id}>
        <div className="drawer-head">
          <div style={{ minWidth: 0 }}>
            <div className="kicker">
              {KIND_LABEL[finding.kind] ?? finding.kind} · <span className={`sev sev-${finding.severity}`}>{finding.severity}</span>
            </div>
            <h2 className="h2" id="finding-title">
              {finding.title}
            </h2>
            {where && <div className="mono">{where}</div>}
          </div>
          <button ref={closeRef} type="button" className="btn btn-small" onClick={onClose}>
            Close
          </button>
        </div>

        <div className="drawer-body">
          <p style={{ margin: 0 }}>{finding.message}</p>

          <div className="field">
            <span>What to do</span>
            <div>{finding.remediation}</div>
          </div>

          {trace.length > 0 && (
            <div className="field">
              <span>How the data gets there{via ? ` (${via})` : ''}</span>
              <div className="trace" data-testid="finding-trace">
                {trace.map((step, index) => (
                  <div className="trace-step" key={`${step.path}:${step.line}:${index}`}>
                    <span>
                      {step.path}:{step.line}
                    </span>
                    <span className="muted">{step.label}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {finding.kind === 'dependency' && (
            <ReachabilityPath findingId={finding.id} projectId={finding.projectId} enabledHint={reachEnabled} />
          )}

          {finding.occurrence?.snippet && (
            <div className="field">
              <span>Code</span>
              <pre className="code">
                <code>{finding.occurrence.snippet}</code>
              </pre>
            </div>
          )}

          <div className="meta-list">
            <div className="meta-row">
              <span>Rule</span>
              <span className="mono">{finding.ruleId}</span>
            </div>
            {finding.cwe.length > 0 && (
              <div className="meta-row">
                <span>Weakness</span>
                <span>{finding.cwe.map((c) => `CWE-${c}`).join(', ')}</span>
              </div>
            )}
            {finding.owasp.length > 0 && (
              <div className="meta-row">
                <span>OWASP</span>
                <span>{finding.owasp.join(', ')}</span>
              </div>
            )}
            <div className="meta-row">
              <span>Confidence</span>
              <span style={{ textTransform: 'capitalize' }}>{finding.confidence}</span>
            </div>
            {finding.risk?.score !== undefined && (
              <div className="meta-row">
                <span>{finding.riskV2 ? 'Base score' : 'Risk'}</span>
                <span className={finding.riskV2 ? 'muted' : undefined} title={finding.risk.why ?? ''}>
                  {finding.risk.score} of 100
                </span>
              </div>
            )}
            <div className="meta-row">
              <span>First seen</span>
              <span>{when(finding.firstSeenAt)}</span>
            </div>
            <div className="meta-row">
              <span>Last seen</span>
              <span>{when(finding.lastSeenAt)}</span>
            </div>
          </div>

          {finding.riskV2 ? (
            <RiskSummary risk={finding.riskV2} />
          ) : (
            finding.risk?.why && <p className="muted" style={{ margin: 0 }}>Ordered here because {finding.risk.why}.</p>
          )}

          {finding.lifecycleState && (
            <div className="field" data-testid="finding-engine">
              <span>Engine</span>
              <div className="meta-list">
                {/* "Not a problem" and "Accepted" are already the Decision below; saying it twice reads as two facts. */}
                {LIFECYCLE_LABEL[finding.lifecycleState] !== STATUS_LABEL[finding.status] && (
                  <div className="meta-row">
                    <span>State</span>
                    <span className={lifecyclePill(finding.lifecycleState)}>{LIFECYCLE_LABEL[finding.lifecycleState] ?? finding.lifecycleState}</span>
                  </div>
                )}
                {finding.origin && (
                  <div className="meta-row">
                    <span>Origin</span>
                    <span>{ORIGIN_LABEL[finding.origin] ?? finding.origin}</span>
                  </div>
                )}
                <div className="meta-row">
                  <span>Root cause</span>
                  <span style={{ textAlign: 'right' }}>{rootCause ? rootCause.summary : 'Not explained yet'}</span>
                </div>
                <div className="meta-row">
                  <span>Impact</span>
                  <span>{impactCounts ? `${impactCounts.confirmed} confirmed · ${impactCounts.possible} possible` : 'Not assessed yet'}</span>
                </div>
                <div className="meta-row">
                  <span>Remediation</span>
                  <span style={{ display: 'flex', gap: 6, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                    {remediation ? (
                      <>
                        <span className={remediation.classification === 'SAFE_TO_AUTOFIX' ? 'pill pill-fixed' : remediation.classification === 'REVIEW_BEFORE_FIX' ? 'pill pill-accepted_risk' : 'pill pill-open'}>
                          {CLASS_LABEL[remediation.classification] ?? remediation.classification}
                        </span>
                        <span className={riskPill(remediation.compatibilityRisk)}>{remediation.compatibilityRisk} risk</span>
                      </>
                    ) : (
                      'No proposal yet'
                    )}
                  </span>
                </div>
                <div className="meta-row">
                  <span>Verification</span>
                  <span style={{ textAlign: 'right' }}>
                    {lastVerification ? `${VERIFICATION_LABEL[lastVerification.kind] ?? lastVerification.kind}: ${OUTCOME_LABEL[lastVerification.outcome] ?? lastVerification.outcome}` : 'Nothing run yet'}
                    {' · '}
                    <span className={verdict.answer === 'yes' ? 'pill pill-fixed' : verdict.answer === 'no' ? 'pill pill-open' : verdict.answer === 'manual' ? 'pill pill-accepted_risk' : 'pill'}>
                      {verdict.answer === 'yes' ? 'fix proven' : verdict.answer === 'no' ? 'fix failed' : verdict.answer === 'manual' ? 'manual verification' : 'fix not verified'}
                    </span>
                  </span>
                </div>
              </div>
              {remediation && (
                <details style={{ marginTop: 8 }}>
                  <summary className="muted" style={{ cursor: 'pointer' }}>
                    Before / after · {remediation.proposedChange.file}
                  </summary>
                  <div className="stack-gap" style={{ marginTop: 8 }}>
                    <Diff unified={remediation.proposedChange.unifiedDiff} />
                    <div className="meta-list">
                      <div className="meta-row">
                        <span>Before</span>
                        <span style={{ textAlign: 'right' }}>{remediation.explanation.before}</span>
                      </div>
                      <div className="meta-row">
                        <span>After</span>
                        <span style={{ textAlign: 'right' }}>{remediation.explanation.after}</span>
                      </div>
                    </div>
                  </div>
                </details>
              )}
              <div style={{ marginTop: 8 }}>
                <Link href={`/security/findings/${encodeURIComponent(finding.id)}`} className="btn btn-small" data-testid="open-finding">
                  Open the full finding
                </Link>
              </div>
            </div>
          )}

          {!finding.lifecycleState && (
            <div style={{ marginTop: 8 }}>
              <Link href={`/security/findings/${encodeURIComponent(finding.id)}`} className="btn btn-small" data-testid="open-finding">
                Open the full finding
              </Link>
            </div>
          )}

          {finding.statusReason && (
            <p className="muted" style={{ margin: 0 }}>
              {STATUS_LABEL[finding.status]}: {finding.statusReason}
              {finding.acceptedUntil ? ` (until ${when(finding.acceptedUntil)})` : ''}
            </p>
          )}
        </div>

        <div className="drawer-foot">
          <TriagePanel findingId={finding.id} />
          <OwnershipPanel findingId={finding.id} />
          <VerdictSuggestion findingId={finding.id} status={finding.status} saving={saving} onApply={(s) => changeStatus(s.status, s)} />
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
            <span className="metric-label">Decision</span>
            <span className={`pill pill-${finding.status}`}>{STATUS_LABEL[finding.status]}</span>
          </div>
          <label className="field">
            <span>Reason, needed to dismiss or accept</span>
            <input type="text" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="What did you check, and what did you conclude?" />
          </label>
          <label className="field">
            <span>Accepted until</span>
            <input type="date" value={acceptedUntil} onChange={(e) => setAcceptedUntil(e.target.value)} />
          </label>
          <label className="field">
            <span>Kind of reason, optional: a later finding of the same shape is matched on it</span>
            <select value={reasonClass} onChange={(e) => setReasonClass(e.target.value)} data-testid="reason-class">
              <option value="">Not said</option>
              <option value="false_positive">Not a problem</option>
              <option value="mitigated_elsewhere">Mitigated elsewhere</option>
              <option value="test_code">Test code</option>
              <option value="accepted_risk">Accepted for now</option>
            </select>
          </label>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button type="button" className="btn btn-primary btn-small" disabled={saving} onClick={() => changeStatus('confirmed')}>
              Confirm
            </button>
            <button type="button" className="btn btn-small" disabled={saving} onClick={() => changeStatus('false_positive')}>
              Not a problem
            </button>
            <button type="button" className="btn btn-small" disabled={saving} onClick={() => changeStatus('accepted_risk')}>
              Accept for now
            </button>
            <button type="button" className="btn btn-small" disabled={saving} onClick={() => changeStatus('open')}>
              Reopen
            </button>
          </div>
          {notice && (
            <p className="notice" role="status" style={{ margin: 0 }}>
              {notice}
            </p>
          )}
        </div>
      </aside>
    </>
  );
}

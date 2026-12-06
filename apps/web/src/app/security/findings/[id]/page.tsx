'use client';

/**
 * One finding, in full (section 22 of the mandate): what and where, why it happened, what could
 * happen, how it was detected and on what evidence, how to fix it and with which control, what
 * changes and what could break, and whether the fix has actually been shown to work. Then the
 * runtime side: the endpoint, the requests seen on it, the data-flow graph, the diff, and the
 * verification and regression results as the verifier recorded them.
 *
 * Every word on this page comes from the engine's records. A section the engine has not filled in
 * says so; nothing is marked resolved, working or verified unless the verifier said it.
 */

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { useParams, useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';
import { KIND_LABEL, STATUS_LABEL, traceOf, when, type Finding, type Status } from '@/lib/security';
import {
  LIFECYCLE_LABEL,
  ORIGIN_LABEL,
  confidenceOf,
  evidenceOf,
  fixVerdict,
  impactOf,
  lifecyclePill,
  remediationOf,
  rootCauseOf,
  verificationsOf,
  whereOf,
  type FindingDetailResponse,
} from '@/lib/intelligence';
import {
  ChangesAfterFix,
  CouldBreak,
  Diff,
  EndpointPanel,
  EvidenceList,
  Flow,
  HowDetected,
  ImpactSection,
  NotYet,
  RemediationSummary,
  RequestsTable,
  RootCauseSection,
  Section,
  VerdictBanner,
  VerificationTable,
  WhereSection,
} from '@/components/security/FindingIntelligence';
import { BucketPill, RiskDetailSection } from '@/components/security/RiskPanel';
import { TriagePanel } from '@/components/security/TriagePanel';
import { OwnershipPanel } from '@/components/security/OwnershipPanel';
import { VerdictSuggestion, type AppliedSuggestion } from '@/components/security/VerdictSuggestion';

export default function SecurityFindingPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const [data, setData] = useState<FindingDetailResponse | null>(null);
  const [error, setError] = useState('');
  const [reason, setReason] = useState('');
  const [acceptedUntil, setAcceptedUntil] = useState('');
  const [decisionNote, setDecisionNote] = useState('');
  const [saving, setSaving] = useState(false);

  const load = useCallback(() => {
    api<FindingDetailResponse>(`/security/findings/${encodeURIComponent(id)}`)
      .then((r) => {
        setData(r);
        setError('');
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Could not load the finding.'));
  }, [id]);

  async function changeStatus(next: Status, applying?: AppliedSuggestion) {
    const needsReason = next === 'false_positive' || next === 'accepted_risk';
    const why = applying ? (applying.reason ?? '') : reason.trim();
    const until = applying ? (applying.acceptedUntil ?? '') : acceptedUntil;
    if (needsReason && why.length < 5) {
      setDecisionNote('Say why, in a sentence.');
      return;
    }
    if (next === 'accepted_risk' && !until) {
      setDecisionNote('An accepted risk needs a date it comes back.');
      return;
    }
    setSaving(true);
    setDecisionNote('');
    try {
      const body: Record<string, unknown> = { status: next };
      if (needsReason) body.reason = why;
      if (next === 'accepted_risk') body.acceptedUntil = new Date(until).toISOString();
      if (applying) body.suggestionId = applying.id;
      await api(`/security/findings/${encodeURIComponent(id)}/status`, {
        method: 'PATCH',
        body: JSON.stringify(body),
      });
      setReason('');
      setAcceptedUntil('');
      setDecisionNote(
        applying ? `Marked as ${STATUS_LABEL[next].toLowerCase()}, as decided before.` : `Marked as ${STATUS_LABEL[next].toLowerCase()}.`,
      );
      load();
    } catch (e) {
      setDecisionNote(e instanceof Error ? e.message : 'Decision failed');
    } finally {
      setSaving(false);
    }
  }

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    load();
  }, [router, load]);

  if (error) return <div className="error">{error}</div>;
  if (!data) {
    return (
      <div className="page-shell stack-gap" aria-busy="true">
        <div className="skeleton" style={{ width: 320, height: 28 }} />
        <div className="skeleton" style={{ width: '60%' }} />
      </div>
    );
  }

  const finding: Finding = data.finding;
  const where = whereOf(finding);
  const rootCause = rootCauseOf(finding);
  const impact = impactOf(finding);
  const evidence = evidenceOf(finding);
  const confidence = confidenceOf(finding);
  const remediation = remediationOf(finding) ?? data.proposals[0] ?? null;
  const verifications = data.verifications.length ? data.verifications : verificationsOf(finding);
  const verdict = fixVerdict(finding, verifications);
  const trace = traceOf(finding);
  const lifecycle = finding.lifecycleState;
  const sourceLine = finding.occurrence ? `${finding.occurrence.path}${finding.occurrence.startLine ? `:${finding.occurrence.startLine}` : ''}` : where.file ? `${where.file}${where.startLine ? `:${where.startLine}` : ''}` : '';

  return (
    <div className="stack-gap" data-testid="finding-page">
      <header className="page-head">
        <div style={{ minWidth: 0 }}>
          <div className="kicker">
            <Link href={`/security?projectId=${encodeURIComponent(finding.projectId)}`}>Security</Link> · {KIND_LABEL[finding.kind] ?? finding.kind} · {finding.ruleId}
          </div>
          <h1 className="h1" data-testid="finding-title">
            {finding.title}
          </h1>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            {finding.riskV2 && <BucketPill bucket={finding.riskV2.bucket} testId="finding-bucket" />}
            <span className={`sev sev-${finding.severity}`} data-testid="finding-severity">
              {finding.severity}
            </span>
            <span className="pill" data-testid="finding-confidence" style={{ textTransform: 'capitalize' }}>
              confidence {finding.confidence}
            </span>
            <span className={`pill pill-${finding.status}`} data-testid="finding-status">
              {STATUS_LABEL[finding.status]}
            </span>
            {lifecycle && (
              <span className={lifecyclePill(lifecycle)} data-testid="finding-lifecycle">
                {LIFECYCLE_LABEL[lifecycle] ?? lifecycle}
              </span>
            )}
            {finding.origin && <span className="chip">{ORIGIN_LABEL[finding.origin] ?? finding.origin}</span>}
            {sourceLine && <span className="mono muted">{sourceLine}</span>}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button type="button" className="btn btn-small" onClick={load}>
            Refresh
          </button>
          <Link href={`/security?projectId=${encodeURIComponent(finding.projectId)}`} className="btn btn-small">
            Back to the list
          </Link>
        </div>
      </header>

      <VerdictBanner verdict={verdict} />

      <Section id="priority" title="Priority" hint="Which bucket to act on, and every input behind it">
        <RiskDetailSection findingId={finding.id} projectId={finding.projectId} />
      </Section>

      <Section id="triage" title="Triage advice" hint="WP-2.5 · never changes status">
        <TriagePanel findingId={finding.id} />
        <OwnershipPanel findingId={finding.id} />
      </Section>

      <Section id="decision" title="Decision" hint="Same PATCH as the list drawer">
        <div className="panel stack-gap" data-testid="finding-decision">
          <VerdictSuggestion
            findingId={finding.id}
            status={finding.status}
            saving={saving}
            onApply={(s) => changeStatus(s.status, s)}
          />
          <label className="field">
            <span>Reason, needed to dismiss or accept</span>
            <input
              className="input"
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="What did you check, and what did you conclude?"
              data-testid="finding-decision-reason"
            />
          </label>
          <label className="field">
            <span>Accepted until</span>
            <input
              className="input"
              type="date"
              value={acceptedUntil}
              onChange={(e) => setAcceptedUntil(e.target.value)}
              data-testid="finding-decision-until"
            />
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
          {decisionNote && (
            <p className="muted" style={{ margin: 0 }} data-testid="finding-decision-note">
              {decisionNote}
            </p>
          )}
        </div>
      </Section>

      <Section id="finding" title="Finding">
        <p style={{ margin: 0 }}>{finding.message}</p>
        <div className="meta-list">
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
            <span>First seen</span>
            <span>{when(finding.firstSeenAt)}</span>
          </div>
          <div className="meta-row">
            <span>Last seen</span>
            <span>{when(finding.lastSeenAt)}</span>
          </div>
          {finding.statusReason && (
            <div className="meta-row">
              <span>Decision</span>
              <span>
                {STATUS_LABEL[finding.status]}: {finding.statusReason}
                {finding.acceptedUntil ? ` (until ${when(finding.acceptedUntil)})` : ''}
              </span>
            </div>
          )}
        </div>
      </Section>

      <div className="grid grid-2">
        <Section id="where" title="Where">
          <WhereSection where={where} endpoint={data.endpoint} />
        </Section>
        <Section id="runtime" title="Runtime endpoint">
          <EndpointPanel endpoint={data.endpoint} />
        </Section>
      </div>

      <Section id="why" title="Why" hint={rootCause ? `${rootCause.chain.length} steps` : undefined}>
        <RootCauseSection rootCause={rootCause} />
      </Section>

      <Section id="impact" title="What can happen" hint="confirmed only when a safe check showed it">
        <ImpactSection impact={impact} />
      </Section>

      <div className="grid grid-2">
        <Section id="how-detected" title="How detected">
          <HowDetected sources={finding.detectionSources ?? []} confidence={confidence} confidenceBand={finding.confidence} />
        </Section>
        <Section id="evidence" title="Evidence" hint={evidence.length ? `${evidence.length} item${evidence.length === 1 ? '' : 's'}` : undefined}>
          <EvidenceList evidence={evidence} />
        </Section>
      </div>

      <Section id="root-cause" title="Root cause" hint="the same chain after the fix">
        {rootCause?.afterFix?.length ? (
          <div className="grid grid-2">
            <div className="stack-gap">
              <div className="metric-label">Today</div>
              <Flow steps={rootCause.chain} />
            </div>
            <div className="stack-gap">
              <div className="metric-label">After the fix</div>
              <Flow steps={rootCause.afterFix} testId="after-fix-chain" />
            </div>
          </div>
        ) : rootCause ? (
          <Flow steps={rootCause.chain} />
        ) : (
          <NotYet what="No root-cause chain yet." />
        )}
      </Section>

      <Section id="how-to-fix" title="How to fix" hint={remediation ? when(remediation.createdAt) : undefined}>
        {remediation ? (
          <RemediationSummary remediation={remediation} />
        ) : (
          <div className="stack-gap">
            <p style={{ margin: 0 }}>{finding.remediation}</p>
            <NotYet what="No classified proposal yet: the text above is the rule's general guidance." />
          </div>
        )}
      </Section>

      <div className="grid grid-2">
        <Section id="control" title="What security control fixes it">
          {remediation ? <p style={{ margin: 0 }}>{remediation.securityControlIntroduced}</p> : <NotYet what="Decided when a proposal is generated." />}
        </Section>
        <Section id="validation" title="How to validate the change">
          {remediation?.validationProcedure.length ? (
            <ol className="steps">
              {remediation.validationProcedure.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ol>
          ) : (
            <NotYet what="Decided when a proposal is generated." />
          )}
        </Section>
      </div>

      <Section id="what-changes" title="What changes after the fix">
        {remediation ? <ChangesAfterFix remediation={remediation} /> : <NotYet what="Explained when a proposal is generated." />}
      </Section>

      <Section id="could-break" title="What could break">
        {remediation ? <CouldBreak remediation={remediation} /> : <NotYet what="Assessed when a proposal is generated." />}
      </Section>

      <Section id="before-after" title="Before / after remediation" hint={remediation ? remediation.proposedChange.file : undefined}>
        {remediation ? (
          <div className="stack-gap">
            <Diff unified={remediation.proposedChange.unifiedDiff} />
            {!remediation.proposedChange.unifiedDiff && remediation.reason && <p className="muted" style={{ margin: 0 }}>{remediation.reason}</p>}
            <div className="muted mono" style={{ fontSize: 12 }}>
              rollback: original sha256 {remediation.rollback.originalSha256.slice(0, 16)}… {remediation.rollback.reversePatch ? '· reverse patch kept' : ''}
            </div>
          </div>
        ) : finding.occurrence?.snippet ? (
          <div className="stack-gap">
            <div className="metric-label">Today</div>
            <pre className="code">
              <code>{finding.occurrence.snippet}</code>
            </pre>
            <NotYet what="No proposed change yet." />
          </div>
        ) : (
          <NotYet what="No proposed change yet." />
        )}
      </Section>

      <Section id="did-it-work" title="Did the fix work">
        <VerdictBanner verdict={verdict} />
        <VerificationTable verifications={verifications} kinds={['build', 'functional-test', 'security-recheck', 'compare']} empty="No post-fix run recorded." />
      </Section>

      <div className="grid grid-2">
        <Section id="verification" title="Verification results" hint="safe probes: bounded, benign, allow-listed hosts only">
          <VerificationTable verifications={verifications} kinds={['safe-probe']} empty="No safe probe has been run. Confirmation is only ever attempted against an authorised host." />
        </Section>
        <Section id="regression" title="Regression results">
          <VerificationTable verifications={verifications} kinds={['regression']} empty="No regression comparison recorded." />
        </Section>
      </div>

      <Section id="requests" title="Request information" hint="shapes only, never values">
        <RequestsTable requests={data.requests} />
      </Section>

      <Section id="data-flow" title="Data-flow graph" hint={trace.length ? `${trace.length} steps from the scanner` : undefined}>
        {trace.length ? (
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
        ) : rootCause ? (
          <Flow steps={rootCause.chain} />
        ) : (
          <NotYet what="No data-flow recorded for this finding." />
        )}
        {finding.occurrence?.snippet && (
          <pre className="code">
            <code>{finding.occurrence.snippet}</code>
          </pre>
        )}
      </Section>
    </div>
  );
}

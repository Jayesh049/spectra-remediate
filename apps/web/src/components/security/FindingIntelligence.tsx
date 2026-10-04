'use client';

/**
 * The sections a finding page is made of (section 22 of the mandate), each one a pure view over
 * what the engine recorded. They render text, never markup: a root-cause step, a diff line or an
 * evidence summary comes from a customer repository or a probe, and nothing in it can run here.
 * When the engine has not produced a section yet, the section says so rather than guessing.
 */

import Link from 'next/link';
import { when } from '@/lib/security';
import {
  CLASS_LABEL,
  EVIDENCE_LABEL,
  IMPACT_AREAS,
  IMPACT_LABEL,
  OUTCOME_LABEL,
  RISK_LABEL,
  STAGE_LABEL,
  VERIFICATION_LABEL,
  diffLines,
  outcomePill,
  riskPill,
  type Confidence,
  type EndpointSummary,
  type Evidence,
  type FixVerdict,
  type ImpactAssessment,
  type Remediation,
  type RequestSummary,
  type RootCause,
  type RootCauseStep,
  type VerificationResult,
  type WhereFacts,
} from '@/lib/intelligence';

export function Section({ id, title, children, hint }: { id: string; title: string; hint?: string; children: React.ReactNode }) {
  return (
    <section className="panel stack-gap" id={id} data-testid={`section-${id}`} aria-labelledby={`${id}-title`}>
      <div className="panel-head">
        <div className="metric-label" id={`${id}-title`}>
          {title}
        </div>
        {hint && <span className="muted">{hint}</span>}
      </div>
      {children}
    </section>
  );
}

export function NotYet({ what }: { what: string }) {
  return (
    <p className="muted" style={{ margin: 0 }}>
      {what}
    </p>
  );
}

// ------------------------------------------------------------------ WHERE

export function WhereSection({ where, endpoint }: { where: WhereFacts; endpoint: EndpointSummary | null }) {
  const source = where.file ? `${where.file}${where.startLine ? `:${where.startLine}${where.endLine && where.endLine !== where.startLine ? `-${where.endLine}` : ''}` : ''}` : '';
  const symbol = [where.className, where.methodName].filter(Boolean).join('.');
  const runtime = where.endpoint ? `${where.endpoint.method} ${where.endpoint.routeTemplate}` : endpoint ? `${endpoint.method} ${endpoint.routeTemplate}` : '';
  return (
    <div className="meta-list" data-testid="where">
      <div className="meta-row">
        <span>Source location</span>
        <span className="mono">{source || 'Not pinned to a file'}</span>
      </div>
      {symbol && (
        <div className="meta-row">
          <span>Class · method</span>
          <span className="mono">{symbol}</span>
        </div>
      )}
      <div className="meta-row">
        <span>Runtime endpoint</span>
        <span className="mono">{runtime || 'Not correlated to a route'}</span>
      </div>
      {where.parameter && (
        <div className="meta-row">
          <span>Parameter</span>
          <span className="mono">
            {where.parameter.name} <span className="muted">({where.parameter.location})</span>
          </span>
        </div>
      )}
      <div className="meta-row">
        <span>Relevant configuration</span>
        <span className="mono">{where.configuration ? `${where.configuration.file} · ${where.configuration.key}` : 'None involved'}</span>
      </div>
      <div className="meta-row">
        <span>Relevant dependency</span>
        <span className="mono">{where.dependency ? `${where.dependency.ecosystem}:${where.dependency.name}@${where.dependency.version}` : 'None involved'}</span>
      </div>
      {(where.repository || where.project) && (
        <div className="meta-row">
          <span>Repository · project</span>
          <span className="mono">{[where.repository, where.project].filter(Boolean).join(' · ')}</span>
        </div>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ WHY / data flow

export function Flow({ steps, testId }: { steps: RootCauseStep[]; testId?: string }) {
  return (
    <ol className="flow" data-testid={testId}>
      {steps.map((step, index) => (
        <li className={`flow-node flow-${step.stage}`} key={`${step.stage}-${index}`}>
          <span className="flow-stage">{STAGE_LABEL[step.stage] ?? step.stage}</span>
          <span className="flow-text">{step.text}</span>
          {step.location && (
            <span className="flow-loc mono">
              {step.location.path}
              {step.location.line ? `:${step.location.line}` : ''}
            </span>
          )}
        </li>
      ))}
    </ol>
  );
}

export function RootCauseSection({ rootCause }: { rootCause: RootCause | null }) {
  if (!rootCause) return <NotYet what="No analyzer has explained this finding yet. The rule's own message above is all there is." />;
  return (
    <div className="stack-gap">
      <p style={{ margin: 0 }}>{rootCause.summary}</p>
      <Flow steps={rootCause.chain} testId="root-cause-chain" />
    </div>
  );
}

// ------------------------------------------------------------------ WHAT CAN HAPPEN

export function ImpactSection({ impact }: { impact: ImpactAssessment | null }) {
  if (!impact) return <NotYet what="No impact assessment yet." />;
  return (
    <div className="impact-grid" data-testid="impact">
      {IMPACT_AREAS.map((area) => (
        <div key={area} className="impact-col">
          <div className="metric-label">{IMPACT_LABEL[area]}</div>
          {impact[area].length ? (
            <ul className="impact-list">
              {impact[area].map((s, i) => (
                <li key={i}>
                  <span className={`tag tag-${s.certainty}`}>{s.certainty}</span> {s.text}
                </li>
              ))}
            </ul>
          ) : (
            <p className="muted" style={{ margin: 0 }}>
              Nothing stated.
            </p>
          )}
        </div>
      ))}
    </div>
  );
}

// ------------------------------------------------------------------ HOW DETECTED / EVIDENCE

export function HowDetected({ sources, confidence, confidenceBand }: { sources: string[]; confidence: Confidence | null; confidenceBand: string }) {
  return (
    <div className="stack-gap">
      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
        {sources.length ? (
          sources.map((s) => (
            <span key={s} className="chip chip-on">
              {EVIDENCE_LABEL[s as keyof typeof EVIDENCE_LABEL] ?? s}
            </span>
          ))
        ) : (
          <span className="muted">Rule match only.</span>
        )}
      </div>
      <div className="meta-list">
        <div className="meta-row">
          <span>Confidence</span>
          <span style={{ textTransform: 'capitalize' }}>
            {confidenceBand}
            {confidence ? <span className="muted"> · {Math.round(confidence.score * 100)} / 100</span> : null}
          </span>
        </div>
        {confidence?.factors.map((f, i) => (
          <div className="meta-row" key={i}>
            <span>{f.label}</span>
            <span className="mono">
              {f.delta >= 0 ? '+' : ''}
              {f.delta.toFixed(2)}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function EvidenceList({ evidence }: { evidence: Evidence[] }) {
  if (!evidence.length) return <NotYet what="No evidence recorded beyond the rule match." />;
  return (
    <ol className="evidence" data-testid="evidence">
      {evidence.map((e) => (
        <li key={e.id} className={`evidence-item evidence-${e.direction}`}>
          <div className="evidence-head">
            <span className="chip">{EVIDENCE_LABEL[e.kind] ?? e.kind}</span>
            <span className="muted">
              {e.direction === 'weakens' ? 'argues against · ' : ''}
              weight {e.weight.toFixed(2)}
              {e.reproducible ? ' · reproducible' : ''}
            </span>
          </div>
          <div>{e.summary}</div>
          {e.location && (
            <div className="mono muted">
              {e.location.path}
              {e.location.line ? `:${e.location.line}` : ''}
            </div>
          )}
        </li>
      ))}
    </ol>
  );
}

// ------------------------------------------------------------------ HOW TO FIX and what changes

export function Diff({ unified }: { unified: string }) {
  const lines = diffLines(unified);
  if (!lines.length) return <NotYet what="No code change is proposed: this one needs a person." />;
  return (
    <pre className="code diff" data-testid="diff">
      {lines.map((line, i) => (
        <span key={i} className={`diff-line diff-${line.kind}`}>
          {line.text}
          {'\n'}
        </span>
      ))}
    </pre>
  );
}

export function RemediationSummary({ remediation }: { remediation: Remediation }) {
  return (
    <div className="stack-gap">
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <span className={remediation.classification === 'SAFE_TO_AUTOFIX' ? 'pill pill-fixed' : remediation.classification === 'REVIEW_BEFORE_FIX' ? 'pill pill-accepted_risk' : 'pill pill-open'} data-testid="remediation-class">
          {CLASS_LABEL[remediation.classification] ?? remediation.classification}
        </span>
        <span className={riskPill(remediation.compatibilityRisk)} data-testid="compat-risk">
          {RISK_LABEL[remediation.compatibilityRisk] ?? remediation.compatibilityRisk}
        </span>
        <span className="mono muted">{remediation.strategyId}</span>
        {remediation.autoApplicable ? <span className="muted">may be applied without a person</span> : <span className="muted">a person decides</span>}
      </div>
      <p style={{ margin: 0 }}>{remediation.reason}</p>
    </div>
  );
}

export function ChangesAfterFix({ remediation }: { remediation: Remediation }) {
  const e = remediation.explanation;
  return (
    <div className="meta-list" data-testid="what-changes">
      <div className="meta-row">
        <span>Before</span>
        <span>{e.before}</span>
      </div>
      <div className="meta-row">
        <span>After</span>
        <span>{e.after}</span>
      </div>
      <div className="meta-row">
        <span>Security behaviour</span>
        <span>{e.securityBehaviour}</span>
      </div>
      <div className="meta-row">
        <span>Functional behaviour</span>
        <span>{e.functionalBehaviour}</span>
      </div>
      <div className="meta-row">
        <span>User experience</span>
        <span>{e.userExperience}</span>
      </div>
    </div>
  );
}

export function CouldBreak({ remediation }: { remediation: Remediation }) {
  const rows = remediation.explanation.compatibility;
  if (!rows.length) return <NotYet what="No compatibility concern recorded." />;
  return (
    <div className="table-wrap">
      <table className="table" data-testid="could-break">
        <thead>
          <tr>
            <th>Area</th>
            <th>Effect</th>
            <th>Risk</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>
              <td className="mono">{row.area}</td>
              <td>{row.effect}</td>
              <td>
                <span className={riskPill(row.risk)}>{row.risk}</span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ------------------------------------------------------------------ DID THE FIX WORK

export function VerdictBanner({ verdict }: { verdict: FixVerdict }) {
  const cls = verdict.answer === 'yes' ? 'verdict verdict-yes' : verdict.answer === 'no' ? 'verdict verdict-no' : verdict.answer === 'manual' ? 'verdict verdict-manual' : 'verdict verdict-pending';
  const head = verdict.answer === 'yes' ? 'RESOLVED' : verdict.answer === 'no' ? 'VERIFICATION FAILED' : verdict.answer === 'manual' ? 'MANUAL VERIFICATION REQUIRED' : 'NOT YET VERIFIED';
  return (
    <div className={cls} role="status" data-testid="verdict" data-answer={verdict.answer}>
      <strong>{head}</strong>
      <span>{verdict.text}</span>
    </div>
  );
}

export function VerificationTable({ verifications, kinds, empty }: { verifications: VerificationResult[]; kinds?: VerificationResult['kind'][]; empty: string }) {
  const rows = kinds ? verifications.filter((v) => kinds.includes(v.kind)) : verifications;
  if (!rows.length) return <NotYet what={empty} />;
  return (
    <div className="table-wrap">
      <table className="table" data-testid="verifications">
        <thead>
          <tr>
            <th>Step</th>
            <th>Outcome</th>
            <th>What happened</th>
            <th>Where</th>
            <th>When</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((v) => (
            <tr key={v.id}>
              <td>{VERIFICATION_LABEL[v.kind] ?? v.kind}</td>
              <td>
                <span className={outcomePill(v.outcome)}>{OUTCOME_LABEL[v.outcome] ?? v.outcome}</span>
              </td>
              <td>
                {v.summary}
                <RegressionDetail v={v} />
              </td>
              <td className="mono muted">
                {v.scope?.host ?? ''}
                {v.scope?.authorizedBy ? ` · ${v.scope.authorizedBy}` : ''}
                {v.nonDestructive ? ' · non-destructive' : ''}
              </td>
              <td className="muted" style={{ whiteSpace: 'nowrap' }}>
                {when(v.finishedAt)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** The lists a regression or functional step carries, shown as text under the summary. */
function RegressionDetail({ v }: { v: VerificationResult }) {
  const d = v.detail ?? {};
  const lists: Array<[string, unknown]> = [
    ['Regressions', d.regressions],
    ['Now passing', d.improvements],
    ['Introduced', d.introduced],
    ['Removed', d.removedFindings],
    ['Errors', d.errors],
  ];
  const shown = lists.filter(([, value]) => Array.isArray(value) && value.length);
  if (!shown.length) return null;
  return (
    <div className="stack-gap" style={{ marginTop: 6 }}>
      {shown.map(([label, value]) => (
        <div key={label} className="muted" style={{ fontSize: 12 }}>
          <b>{label}:</b> {(value as unknown[]).slice(0, 8).map(String).join('; ')}
          {(value as unknown[]).length > 8 ? ` … ${(value as unknown[]).length - 8} more` : ''}
        </div>
      ))}
    </div>
  );
}

// ------------------------------------------------------------------ runtime

export function EndpointPanel({ endpoint }: { endpoint: EndpointSummary | null }) {
  if (!endpoint) return <NotYet what="No traffic has been seen on a route that reaches this code, or the finding is not correlated to one." />;
  return (
    <div className="meta-list" data-testid="endpoint">
      <div className="meta-row">
        <span>Route</span>
        <span className="mono">
          {endpoint.method} {endpoint.routeTemplate}
        </span>
      </div>
      <div className="meta-row">
        <span>Host</span>
        <span className="mono">{endpoint.host}</span>
      </div>
      <div className="meta-row">
        <span>Discovered by</span>
        <span>{endpoint.discoveredBy === 'both' ? 'traffic and source' : endpoint.discoveredBy}</span>
      </div>
      <div className="meta-row">
        <span>Authentication</span>
        <span>
          {endpoint.authentication}
          {endpoint.authorization?.policies?.length ? ` · policies ${endpoint.authorization.policies.join(', ')}` : ''}
          {endpoint.authorization?.roles?.length ? ` · roles ${endpoint.authorization.roles.join(', ')}` : ''}
        </span>
      </div>
      {endpoint.handler && (endpoint.handler.className || endpoint.handler.displayName) && (
        <div className="meta-row">
          <span>Handler</span>
          <span className="mono">{endpoint.handler.displayName ?? [endpoint.handler.className, endpoint.handler.methodName].filter(Boolean).join('.')}</span>
        </div>
      )}
      <div className="meta-row">
        <span>Parameters</span>
        <span className="mono">{endpoint.parameters.length ? endpoint.parameters.map((p) => `${p.location}:${p.name}`).join(', ') : 'none seen'}</span>
      </div>
      <div className="meta-row">
        <span>Seen</span>
        <span>
          {endpoint.hitCount} request{endpoint.hitCount === 1 ? '' : 's'} · last {when(endpoint.lastSeenAt)}
        </span>
      </div>
    </div>
  );
}

export function RequestsTable({ requests }: { requests: RequestSummary[] }) {
  if (!requests.length) return <NotYet what="No recent request recorded for this endpoint. Only shapes are ever stored: names, kinds, sizes and hashes, never values." />;
  return (
    <div className="table-wrap">
      <table className="table" data-testid="requests">
        <thead>
          <tr>
            <th>When</th>
            <th>Request</th>
            <th>Parameters</th>
            <th>Auth</th>
            <th>Response</th>
          </tr>
        </thead>
        <tbody>
          {requests.map((r) => (
            <tr key={r.id}>
              <td className="muted" style={{ whiteSpace: 'nowrap' }}>
                {when(r.observedAt)}
              </td>
              <td className="mono">
                {r.method} {r.path}
                <span className="muted"> · {r.source}</span>
              </td>
              <td className="mono">{r.parameters.length ? r.parameters.map((p) => `${p.location}:${p.name} (${p.valueKind})`).join(', ') : '-'}</td>
              <td>
                {r.authentication.scheme}
                {r.authentication.authenticated === true ? ' · authenticated' : r.authentication.authenticated === false ? ' · anonymous' : ''}
              </td>
              <td className="mono">
                {r.status ?? '-'}
                {r.durationMs !== null ? ` · ${r.durationMs} ms` : ''}
                {r.bodyKind !== 'none' ? ` · ${r.bodyKind} body` : ''}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function OpenFindingLink({ id, children }: { id: string; children: React.ReactNode }) {
  return (
    <Link href={`/security/findings/${encodeURIComponent(id)}`} className="btn btn-small" data-testid="open-finding">
      {children}
    </Link>
  );
}

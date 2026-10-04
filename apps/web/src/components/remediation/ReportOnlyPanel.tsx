'use client';

/**
 * Everything else the full scan found (coverage wave 1, 28 Sep 2026). The findings above are the
 * ones this page can fix automatically; these it cannot, so they are listed rather than hidden,
 * each with what to do, and the libraries are counted with a link to the Security page.
 */

import Link from 'next/link';
import type { SessionView } from '@/lib/remediationApi';
import { sevClass } from '@/lib/severity';

const ORDER = ['critical', 'high', 'medium', 'low', 'info'];

export function ReportOnlyPanel({ session }: { session: SessionView }) {
  const items = [...(session.reportOnly ?? [])].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
  const libraries = session.dependencies ?? { total: 0, bySeverity: {} };
  if (!items.length && !libraries.total) return null;

  const securityLink = `/security?projectId=${encodeURIComponent(session.projectId)}`;
  const librarySummary = ORDER.filter((s) => libraries.bySeverity[s])
    .map((s) => `${libraries.bySeverity[s]} ${s}`)
    .join(', ');

  return (
    <section className="panel review-panel" aria-labelledby="report-only-heading" data-testid="report-only">
      <div className="review-section-head">
        <div>
          <h2 id="report-only-heading" className="h2 review-kicker">
            Also found · report only
          </h2>
          <p className="muted review-flow-note">
            The full scan found {items.length} more {items.length === 1 ? 'issue' : 'issues'} in the code and configuration that this page
            has no automatic fix for. Each one says what to do. Triage them on the <Link href={securityLink}>Security page</Link>.
          </p>
        </div>
      </div>

      {libraries.total > 0 && (
        <p className="notice" data-testid="report-only-libraries" style={{ marginTop: 0 }}>
          {libraries.total} known {libraries.total === 1 ? 'vulnerability' : 'vulnerabilities'} in the libraries this project uses
          {librarySummary ? ` (${librarySummary})` : ''}. The versions to upgrade to are on the <Link href={securityLink}>Security page</Link>.
        </p>
      )}

      <div className="line-review-list">
        {items.map((f) => (
          <details key={f.id} className="report-only-item" data-testid="report-only-item">
            <summary>
              <span className={`badge ${sevClass(f.severity)}`}>{f.severity}</span>
              <span className="report-only-title">{f.title}</span>
              <span className="mono muted">
                {f.file}:{f.line}
              </span>
            </summary>
            <div className="report-only-body">
              <p style={{ marginTop: 0 }}>{f.message}</p>
              {f.snippet && <pre className="mono report-only-snippet">{f.snippet}</pre>}
              <p className="muted" style={{ marginBottom: 0 }}>
                <strong>What to do:</strong> {f.remediation}{' '}
                <span className="mono">
                  {f.cwe.map((c) => `CWE-${c}`).join(', ')} · {f.ruleId}
                </span>
              </p>
            </div>
          </details>
        ))}
      </div>
    </section>
  );
}

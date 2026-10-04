'use client';

/**
 * What the last scan read, analysed and left out. A scan that says nothing about the files it
 * skipped reads as "clean" when it is only "unread", so the gaps are shown as plainly as the work.
 */

import { SKIP_LABEL, type Coverage, type SkipReason } from '@/lib/security';

function plural(count: number, one: string, many = `${one}s`): string {
  return `${count.toLocaleString()} ${count === 1 ? one : many}`;
}

export function CoveragePanel({ coverage, summary, scannedAt }: { coverage: Coverage; summary?: string; scannedAt?: string }) {
  const analysed = Object.entries(coverage.analysedCode).sort((a, b) => b[1] - a[1]);
  const notAnalysed = Object.entries(coverage.notAnalysedCode).sort((a, b) => b[1] - a[1]);
  const skipped = (Object.entries(coverage.skipped) as Array<[SkipReason, number]>).filter(([, count]) => count > 0);
  const analysedTotal = analysed.reduce((sum, [, count]) => sum + count, 0);

  return (
    <section className="panel" aria-labelledby="coverage-title" data-testid="coverage-panel">
      <div className="panel-head">
        <div>
          <div className="metric-label" id="coverage-title">
            Scan coverage
          </div>
          {scannedAt && <div className="metric-note">Last scan {scannedAt}</div>}
        </div>
        <span className={coverage.complete ? 'pill pill-fixed' : 'pill pill-accepted_risk'}>
          {coverage.complete ? 'Everything read' : 'Some files not analysed'}
        </span>
      </div>

      {summary && <p className="muted" style={{ marginTop: 0 }}>{summary}</p>}

      <div className="grid grid-4" style={{ marginBottom: 'var(--space-4)' }}>
        <div>
          <div className="metric-label">Code analysed</div>
          <div className="metric-value" style={{ fontSize: 32 }}>{analysedTotal.toLocaleString()}</div>
          <div className="metric-note">{plural(analysed.length, 'language')}</div>
        </div>
        <div>
          <div className="metric-label">Searched for secrets</div>
          <div className="metric-value" style={{ fontSize: 32 }}>{coverage.secretsSearched.toLocaleString()}</div>
          <div className="metric-note">of {plural(coverage.totalFiles, 'file')}</div>
        </div>
        <div>
          <div className="metric-label">Lockfiles and manifests</div>
          <div className="metric-value" style={{ fontSize: 32 }}>{coverage.lockfiles.length.toLocaleString()}</div>
          <div className="metric-note">checked for known vulnerabilities</div>
        </div>
        <div>
          <div className="metric-label">Left out</div>
          <div className="metric-value" style={{ fontSize: 32 }}>
            {(skipped.reduce((sum, [, count]) => sum + count, 0) + coverage.tooLargeToAnalyse).toLocaleString()}
          </div>
          <div className="metric-note">with the reason below</div>
        </div>
      </div>

      <div className="meta-list">
        <div className="meta-row">
          <span>Analysed</span>
          <span style={{ display: 'flex', gap: 6, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
            {analysed.length ? (
              analysed.map(([language, count]) => (
                <span key={language} className="chip" data-testid="coverage-language">
                  {language} <span className="mono">{count}</span>
                </span>
              ))
            ) : (
              <span className="muted">No code in a language the scanner analyses</span>
            )}
          </span>
        </div>

        {notAnalysed.length > 0 && (
          <div className="meta-row">
            <span>Not analysed yet</span>
            <span style={{ display: 'flex', gap: 6, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
              {notAnalysed.map(([language, count]) => (
                <span key={language} className="chip" title={(coverage.examples.notAnalysed ?? []).join('\n')}>
                  {language} <span className="mono">{count}</span>
                </span>
              ))}
            </span>
          </div>
        )}

        {coverage.tooLargeToAnalyse > 0 && (
          <div className="meta-row">
            <span>Read for secrets, too large to analyse</span>
            <span className="mono" title={(coverage.examples.tooLargeToAnalyse ?? []).join('\n')}>
              {plural(coverage.tooLargeToAnalyse, 'file')}
            </span>
          </div>
        )}

        {skipped.map(([reason, count]) => (
          <div className="meta-row" key={reason}>
            <span>{SKIP_LABEL[reason]}</span>
            <span className="mono" title={(coverage.examples[reason] ?? []).join('\n')}>
              {reason === 'vendored' ? plural(count, 'path') : plural(count, 'file')}
            </span>
          </div>
        ))}

        {coverage.lockfiles.length > 0 && (
          <div className="meta-row">
            <span>Lockfiles</span>
            <span className="mono" style={{ textAlign: 'right' }}>
              {coverage.lockfiles.slice(0, 4).join(', ')}
              {coverage.lockfiles.length > 4 ? ` and ${coverage.lockfiles.length - 4} more` : ''}
            </span>
          </div>
        )}
      </div>
    </section>
  );
}

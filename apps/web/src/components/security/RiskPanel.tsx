'use client';

/**
 * Priority (Phase 2, risk v2): the bucket a finding is in, its score, and why.
 *
 * The bucket is what a team acts on (Act, Attend, Track*, Track); the score only orders findings
 * inside a bucket. Every input the engine used is shown with where it came from, so a priority can
 * be checked rather than trusted. Reasons and notes are text from the API, rendered as text.
 */

import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { BUCKET_LABEL, BUCKET_MEANING, CRITICALITY_LABEL, bucketPill, scoreText, when, type BucketName, type Criticality, type RiskDetail, type RiskV2Summary } from '@/lib/security';
import { ReachabilityPath } from './ReachabilityPath';

export function BucketPill({ bucket, testId = 'bucket-pill' }: { bucket: BucketName; testId?: string }) {
  return (
    <span className={bucketPill(bucket)} data-testid={testId} data-bucket={bucket} title={BUCKET_MEANING[bucket]}>
      {BUCKET_LABEL[bucket]}
    </span>
  );
}

const REACH_LABEL: Record<string, string> = {
  reachable: 'Reachable from an entry point',
  unknown: 'Unknown',
  not_reachable: 'Not reachable',
  'n/a': 'Not applicable (our own code)',
};

const EXPOSURE_LABEL: Record<string, string> = {
  internet: 'Internet-facing',
  internal: 'Internal',
  not_deployed: 'Not deployed',
  unknown: 'Unknown',
};

const EXPOSURE_FROM: Record<string, string> = {
  'non-production': 'a test, sample or documentation path',
  route: 'a .NET route reaches this code',
  path: 'the file looks like a request handler',
  project: 'the project serves requests',
  credential: 'a live credential',
  runtime: 'seen in traffic',
  none: '',
};

const TRIGGER_LABEL: Record<string, string> = {
  scan: 'Scan',
  feeds: 'New exploit data',
  criticality: 'Criticality changed',
};

/** The short version, for the drawer: bucket, score, and the reasons in a sentence. */
export function RiskSummary({ risk }: { risk: RiskV2Summary }) {
  return (
    <div className="field" data-testid="finding-priority">
      <span>Priority</span>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
        <BucketPill bucket={risk.bucket} />
        <span className="mono">{scoreText(risk.score)}</span>
        <span className="muted">{BUCKET_MEANING[risk.bucket]}</span>
      </div>
      {risk.reasons.length > 0 && <div className="muted">{risk.reasons.join('; ')}.</div>}
    </div>
  );
}

/** The whole story, for the finding page: inputs, where they came from, and every change of bucket. */
export function RiskDetailSection({ findingId, projectId }: { findingId: string; projectId: string }) {
  const [detail, setDetail] = useState<RiskDetail | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    setDetail(null);
    setError('');
    api<RiskDetail>(`/security/findings/${encodeURIComponent(findingId)}/risk`, { signal: controller.signal })
      .then((d) => {
        if (controller.signal.aborted) return;
        setDetail(d);
        setError('');
      })
      .catch((e) => {
        if (controller.signal.aborted || (e instanceof Error && e.name === 'AbortError')) return;
        setError(e instanceof Error ? e.message : 'Could not load the priority.');
      });
    return () => controller.abort();
  }, [findingId]);

  if (error) return <div className="error">{error}</div>;
  if (!detail) return <div className="skeleton" style={{ width: '50%' }} />;
  if (!detail.risk) {
    return <p className="muted" style={{ margin: 0 }}>Not scored yet. The next scan, or the next exploit-data import, gives it a priority.</p>;
  }

  const { risk } = detail;
  const inputs = risk.inputs;
  const sources = inputs.sources;
  const rows: Array<[string, string]> = [
    ['Impact', inputs.cvss !== null ? `CVSS ${inputs.cvss}${sources?.cvssFrom === 'advisory' ? ' (advisory)' : ''}` : `${inputs.severity} severity`],
    [
      'Exploited in the wild',
      inputs.kev && sources?.kev
        ? `Yes: ${sources.kev.cve} on the CISA KEV list since ${sources.kev.dateAdded}${sources.kev.ransomware ? ', used in ransomware' : ''}`
        : inputs.activelyProbed
          ? 'Confirmed by a SPECTRA safe probe'
          : 'Not on the CISA KEV list',
    ],
    [
      'EPSS',
      sources?.epss
        ? `${sources.epss.epss} (percentile ${sources.epss.percentile.toFixed(2)}) for ${sources.epss.cve}, model ${sources.epss.modelVersion}, scored ${sources.epss.scoreDate}`
        : sources?.cves.length
          ? `No score for ${sources.cves.join(', ')}`
          : 'Does not apply',
    ],
    ['Easy to exploit', inputs.readilyExploitable ? 'Yes: an easily exploited weakness class, high confidence' : 'No'],
    ['Reach', REACH_LABEL[inputs.reach] ?? inputs.reach],
    ['Exposure', `${EXPOSURE_LABEL[inputs.exposure] ?? inputs.exposure}${sources?.exposureFrom && EXPOSURE_FROM[sources.exposureFrom] ? `, from ${EXPOSURE_FROM[sources.exposureFrom]}` : ''}`],
    ['Confidence', inputs.confidence],
    ['Project criticality', CRITICALITY_LABEL[(inputs.criticality as Criticality) ?? 2] ?? String(inputs.criticality)],
  ];

  return (
    <div className="stack-gap" data-testid="risk-detail">
      <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
        <BucketPill bucket={risk.bucket} testId="risk-detail-bucket" />
        <span className="risk-value">{scoreText(risk.score)}</span>
        <span className="muted">
          {BUCKET_MEANING[risk.bucket]}
          {risk.previousBucket ? ` · was ${BUCKET_LABEL[risk.previousBucket]} until ${when(risk.bucketSince)}` : ''}
        </span>
      </div>
      {risk.reasons.length > 0 && <p style={{ margin: 0 }}>{risk.reasons.join('; ')}.</p>}

      <div className="meta-list">
        {rows.map(([label, value]) => (
          <div className="meta-row" key={label}>
            <span>{label}</span>
            <span style={{ textAlign: 'right' }}>{value}</span>
          </div>
        ))}
      </div>

      {inputs.reach !== 'n/a' && <ReachabilityPath findingId={findingId} projectId={projectId} label="Reachability path" />}

      {risk.notes.length > 0 && (
        <ul className="muted" style={{ margin: 0, paddingLeft: 18 }} data-testid="risk-notes">
          {risk.notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      )}

      {detail.history.length > 0 && (
        <div className="table-wrap">
          <table className="table" data-testid="risk-history">
            <thead>
              <tr>
                <th>When</th>
                <th>Bucket</th>
                <th>Score</th>
                <th>Why it moved</th>
              </tr>
            </thead>
            <tbody>
              {detail.history.map((h) => (
                <tr key={`${h.computedAt}-${h.bucket}`}>
                  <td className="muted" style={{ whiteSpace: 'nowrap' }}>
                    {when(h.computedAt)}
                  </td>
                  <td>
                    {h.previousBucket ? `${BUCKET_LABEL[h.previousBucket]} to ` : ''}
                    <BucketPill bucket={h.bucket} testId="history-bucket" />
                  </td>
                  <td>{scoreText(h.score)}</td>
                  <td>
                    {TRIGGER_LABEL[h.trigger] ?? h.trigger}
                    {h.reasons.length ? `: ${h.reasons.join('; ')}` : ''}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <p className="muted" style={{ margin: 0, fontSize: 12 }}>
        Engine {risk.engineVersion}, scored {when(risk.computedAt)}
        {detail.v1?.score !== undefined ? ` · Phase 1 score ${detail.v1.score}` : ''}
      </p>
    </div>
  );
}

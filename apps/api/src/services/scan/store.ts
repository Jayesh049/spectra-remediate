/**
 * Findings that last longer than one scan (Phase 1, WP-1.6).
 *
 * A scan does not produce a list of findings; it produces evidence about findings that already
 * have an identity. So the ingest is an upsert by fingerprint:
 *
 *   new fingerprint            a new finding, open, first seen in this scan
 *   seen before                the same finding: last seen updated, status left alone
 *   was fixed and is back      reopened, and the audit trail says it regressed
 *   gone from the main branch  fixed, and the audit trail says so
 *
 * A decision a person made (false positive, accepted risk) sticks to the fingerprint, so the next
 * scan does not undo it. Everything that changes a status goes through one function, which requires
 * a reason for the decisions that need one and writes the audit entry.
 */
import { nanoid } from 'nanoid';
import { exec, q, q1 } from '../../db/client';
import { writeAudit } from '../audit';
import { classifyOrigin } from '../../security-core/origin';
import { lifecycleForStatus } from '../../security-core/stateMachine';
import type { LifecycleState, FindingOrigin } from '../../security-core/models';
import type { RawFinding } from './sast';
import type { SecretFinding } from './secrets';
import type { DependencyFinding } from './osv';
import type { Dependency } from './dependencies';
import type { BucketName } from '../risk/engine';

export type FindingStatus = 'open' | 'confirmed' | 'false_positive' | 'accepted_risk' | 'fixed';
export type ScanTrigger = 'push' | 'pull_request' | 'manual' | 'schedule' | 'onboarding';
export type ScanStatus = 'queued' | 'fetching' | 'analysing' | 'normalising' | 'completed' | 'failed' | 'cancelled';

export interface ScanRecord {
  id: string;
  tenantId: string;
  projectId: string;
  commitSha: string;
  ref: string | null;
  trigger: ScanTrigger;
  prNumber: number | null;
  status: ScanStatus;
  isDefaultBranch: boolean;
  stats: Record<string, unknown>;
  toolVersions: Record<string, unknown>;
  error: string | null;
  createdAt: string;
  finishedAt: string | null;
}

/** One finding, whatever produced it. */
export interface NormalisedFinding {
  fingerprint: string;
  kind: 'sast' | 'secret' | 'dependency' | 'hygiene';
  ruleId: string;
  title: string;
  message: string;
  remediation: string;
  cwe: number[];
  owasp: string[];
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  confidence: 'high' | 'medium' | 'low';
  occurrence: {
    path: string;
    startLine: number;
    endLine: number;
    snippet?: string;
    trace?: Array<{ path: string; line: number; label: string }>;
  };
  secret?: {
    sha256: string;
    preview: string;
    detector: string;
    entropy?: number;
    inHistoryOnly: boolean;
    commitSha?: string;
  };
  extra?: Record<string, unknown>;
}

export interface IngestResult {
  created: number;
  updated: number;
  regressed: number;
  fixed: number;
  total: number;
}

const now = () => new Date().toISOString();

export async function createScan(input: {
  tenantId: string;
  projectId: string;
  commitSha: string;
  ref?: string | null;
  trigger: ScanTrigger;
  prNumber?: number | null;
  isDefaultBranch?: boolean;
}): Promise<ScanRecord> {
  const id = nanoid();
  const created = now();
  await exec(
    `INSERT INTO scans (id, tenant_id, project_id, commit_sha, ref, trigger, pr_number, status, is_default_branch, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, 'queued', $8, $9)`,
    [
      id,
      input.tenantId,
      input.projectId,
      input.commitSha,
      input.ref ?? null,
      input.trigger,
      input.prNumber ?? null,
      input.isDefaultBranch ? 1 : 0,
      created,
    ]
  );
  return (await getScan(input.tenantId, id))!;
}

export async function updateScan(
  tenantId: string,
  scanId: string,
  patch: { status?: ScanStatus; stats?: Record<string, unknown>; toolVersions?: Record<string, unknown>; error?: string | null; finished?: boolean }
): Promise<void> {
  const sets: string[] = [];
  const params: unknown[] = [];
  const add = (fragment: string, value: unknown) => {
    params.push(value);
    sets.push(`${fragment} = $${params.length}`);
  };

  if (patch.status) add('status', patch.status);
  if (patch.stats) add('stats', JSON.stringify(patch.stats));
  if (patch.toolVersions) add('tool_versions', JSON.stringify(patch.toolVersions));
  if (patch.error !== undefined) add('error', patch.error);
  if (patch.finished) add('finished_at', now());
  if (!sets.length) return;

  params.push(scanId, tenantId);
  await exec(
    `UPDATE scans SET ${sets.join(', ')} WHERE id = $${params.length - 1} AND tenant_id = $${params.length}`,
    params
  );
}

function mapScan(row: any): ScanRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    projectId: row.project_id,
    commitSha: row.commit_sha,
    ref: row.ref,
    trigger: row.trigger,
    prNumber: row.pr_number,
    status: row.status,
    isDefaultBranch: row.is_default_branch === 1,
    stats: row.stats ?? {},
    toolVersions: row.tool_versions ?? {},
    error: row.error,
    createdAt: row.created_at,
    finishedAt: row.finished_at,
  };
}

export async function getScan(tenantId: string, scanId: string): Promise<ScanRecord | null> {
  const row = await q1(`SELECT * FROM scans WHERE id = $1 AND tenant_id = $2`, [scanId, tenantId]);
  return row ? mapScan(row) : null;
}

export async function listScans(tenantId: string, projectId: string, limit = 20): Promise<ScanRecord[]> {
  const rows = await q(
    `SELECT * FROM scans WHERE tenant_id = $1 AND project_id = $2 ORDER BY created_at DESC LIMIT $3`,
    [tenantId, projectId, limit]
  );
  return rows.map(mapScan);
}

/** Turn what the scanners produced into the one shape the store keeps. */
export function normaliseSast(findings: readonly RawFinding[], fingerprints: readonly string[]): NormalisedFinding[] {
  return findings.map((f, i) => ({
    fingerprint: fingerprints[i],
    kind: 'sast',
    ruleId: f.ruleId,
    title: f.title,
    message: f.message,
    remediation: f.remediation,
    cwe: f.cwe,
    owasp: f.owasp,
    severity: f.severity,
    confidence: f.confidence,
    occurrence: {
      path: f.location.path,
      startLine: f.location.startLine,
      endLine: f.location.endLine,
      snippet: f.snippet,
      trace: f.trace,
    },
    extra: f.extra,
  }));
}

export function normaliseSecrets(findings: readonly SecretFinding[]): NormalisedFinding[] {
  return findings.map((f) => ({
    fingerprint: f.fingerprint,
    kind: 'secret' as const,
    ruleId: `aise.secret.${f.detector}`,
    title: f.title,
    message: `A credential of this kind was found in the repository${f.inHistoryOnly ? ', in the history rather than the current files' : ''}. It must be treated as compromised.`,
    remediation: f.remediation,
    cwe: [798],
    owasp: ['A07:2025 - Identification and Authentication Failures'],
    severity: f.severity,
    confidence: f.confidence,
    occurrence: {
      path: f.occurrences[0].path,
      startLine: f.occurrences[0].line,
      endLine: f.occurrences[0].line,
      snippet: f.occurrences[0].evidence,
      trace: f.occurrences.slice(0, 20).map((o) => ({ path: o.path, line: o.line, label: o.commitSha ? `seen in ${o.commitSha.slice(0, 8)}` : 'seen here' })),
    },
    secret: {
      sha256: f.sha256,
      preview: f.preview,
      detector: f.detector,
      entropy: f.entropy,
      inHistoryOnly: f.inHistoryOnly,
      commitSha: f.occurrences[0].commitSha,
    },
    extra: { occurrences: f.occurrences.length },
  }));
}

export function normaliseDependencies(findings: readonly DependencyFinding[]): NormalisedFinding[] {
  return findings.map((f) => ({
    fingerprint: f.fingerprint,
    kind: 'dependency' as const,
    ruleId: f.ruleId,
    title: f.title,
    message: f.message,
    remediation: f.remediation,
    cwe: [1395],
    owasp: ['A06:2025 - Vulnerable and Outdated Components'],
    severity: f.severity,
    confidence: f.confidence,
    occurrence: { path: f.manifest, startLine: 0, endLine: 0, snippet: `${f.package}@${f.version}` },
    extra: {
      advisoryId: f.advisoryId,
      aliases: f.aliases,
      package: f.package,
      version: f.version,
      fixedVersion: f.fixedVersion,
      direct: f.direct,
      malicious: f.malicious,
      cvss: f.cvss,
      snapshot: f.snapshot,
    },
  }));
}

export function normaliseHygiene(
  findings: ReadonlyArray<{ fingerprint: string; ruleId: string; title: string; message: string; remediation: string; severity: 'low' | 'info'; target: string }>
): NormalisedFinding[] {
  return findings.map((f) => ({
    fingerprint: f.fingerprint,
    kind: 'hygiene' as const,
    ruleId: f.ruleId,
    title: f.title,
    message: f.message,
    remediation: f.remediation,
    cwe: [],
    owasp: [],
    severity: f.severity,
    confidence: 'medium' as const,
    occurrence: { path: f.target, startLine: 0, endLine: 0 },
  }));
}

/**
 * Record what a scan saw. Runs inside the caller's tenant transaction, so either the whole scan
 * lands or none of it does.
 */
export async function ingestFindings(
  scan: ScanRecord,
  findings: readonly NormalisedFinding[],
  options: { actorUserId?: string | null; onProgress?: (saved: number, total: number) => void } = {}
): Promise<IngestResult> {
  const result: IngestResult = { created: 0, updated: 0, regressed: 0, fixed: 0, total: findings.length };
  const timestamp = now();
  const seen: string[] = [];

  for (const finding of findings) {
    const existing = await q1<{ id: string; status: FindingStatus }>(
      `SELECT id, status FROM scan_findings WHERE tenant_id = $1 AND project_id = $2 AND fingerprint = $3`,
      [scan.tenantId, scan.projectId, finding.fingerprint]
    );

    let findingId: string;

    if (!existing) {
      findingId = nanoid();
      await exec(
        `INSERT INTO scan_findings (
           id, tenant_id, project_id, fingerprint, kind, rule_id, title, message, remediation,
           cwe, owasp, severity, confidence, status, first_seen_scan, last_seen_scan,
           first_seen_at, last_seen_at, extra, lifecycle_state, origin, where_facts)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'open',$14,$14,$15,$15,$16::jsonb,'analyzed',$17,$18::jsonb)`,
        [
          findingId,
          scan.tenantId,
          scan.projectId,
          finding.fingerprint,
          finding.kind,
          finding.ruleId,
          finding.title,
          finding.message,
          finding.remediation,
          finding.cwe,
          finding.owasp,
          finding.severity,
          finding.confidence,
          scan.id,
          timestamp,
          JSON.stringify(finding.extra ?? {}),
          classifyOrigin({ kind: finding.kind, ruleId: finding.ruleId, path: finding.occurrence.path, evidenceKinds: [] }),
          JSON.stringify({ file: finding.occurrence.path, startLine: finding.occurrence.startLine, endLine: finding.occurrence.endLine }),
        ]
      );
      result.created += 1;
    } else {
      findingId = existing.id;
      const regressed = existing.status === 'fixed';
      await exec(
        `UPDATE scan_findings
            SET last_seen_scan = $1, last_seen_at = $2, severity = $3, confidence = $4,
                title = $5, message = $6, remediation = $7, extra = $8::jsonb,
                status = CASE WHEN status = 'fixed' THEN 'open' ELSE status END,
                lifecycle_state = CASE WHEN status = 'fixed' THEN 'reopened' ELSE lifecycle_state END
          WHERE id = $9 AND tenant_id = $10`,
        [
          scan.id,
          timestamp,
          finding.severity,
          finding.confidence,
          finding.title,
          finding.message,
          finding.remediation,
          JSON.stringify(finding.extra ?? {}),
          findingId,
          scan.tenantId,
        ]
      );
      result.updated += 1;
      if (regressed) {
        result.regressed += 1;
        await writeAudit({
          tenantId: scan.tenantId,
          actorType: 'system',
          actorUserId: options.actorUserId ?? null,
          action: 'finding.regressed',
          resourceType: 'finding',
          resourceId: findingId,
          metadata: { scanId: scan.id, commit: scan.commitSha, ruleId: finding.ruleId },
        });
      }
    }

    seen.push(findingId);

    await exec(
      `INSERT INTO scan_finding_occurrences (tenant_id, finding_id, scan_id, path, start_line, end_line, snippet, trace)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb)
       ON CONFLICT (tenant_id, finding_id, scan_id) DO UPDATE
         SET path = excluded.path, start_line = excluded.start_line, end_line = excluded.end_line,
             snippet = excluded.snippet, trace = excluded.trace`,
      [
        scan.tenantId,
        findingId,
        scan.id,
        finding.occurrence.path,
        finding.occurrence.startLine,
        finding.occurrence.endLine,
        finding.occurrence.snippet ?? null,
        JSON.stringify(finding.occurrence.trace ?? []),
      ]
    );

    if (finding.secret) {
      await exec(
        `INSERT INTO secret_details (tenant_id, finding_id, secret_sha256, preview, detector, entropy, in_history_only, commit_sha)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT (tenant_id, finding_id) DO UPDATE
           SET in_history_only = excluded.in_history_only, commit_sha = excluded.commit_sha`,
        [
          scan.tenantId,
          findingId,
          finding.secret.sha256,
          finding.secret.preview,
          finding.secret.detector,
          finding.secret.entropy ?? null,
          finding.secret.inHistoryOnly ? 1 : 0,
          finding.secret.commitSha ?? null,
        ]
      );
    }

    options.onProgress?.(seen.length, findings.length);
  }

  // Only a scan of the main branch can say that something is gone: a pull request scan sees one
  // branch, and a finding missing from it has not been fixed anywhere yet.
  if (scan.isDefaultBranch) {
    const stale = await q<{ id: string; rule_id: string }>(
      `SELECT id, rule_id FROM scan_findings
        WHERE tenant_id = $1 AND project_id = $2 AND status IN ('open','confirmed')
          AND NOT (id = ANY($3::text[]))`,
      [scan.tenantId, scan.projectId, seen]
    );

    for (const row of stale) {
      // The scan saw the code change, so the weakness is `fixed`; only the verifier can say `resolved`.
      await exec(`UPDATE scan_findings SET status = 'fixed', lifecycle_state = 'fixed', last_seen_at = $1 WHERE id = $2 AND tenant_id = $3`, [
        timestamp,
        row.id,
        scan.tenantId,
      ]);
      await writeAudit({
        tenantId: scan.tenantId,
        actorType: 'system',
        action: 'finding.fixed',
        resourceType: 'finding',
        resourceId: row.id,
        metadata: { scanId: scan.id, commit: scan.commitSha, ruleId: row.rule_id },
      });
    }
    result.fixed = stale.length;
  }

  return result;
}

/** Rows per statement when saving in bulk: well inside any parameter limit, and few round trips. */
export const BATCH_ROWS = 500;

/**
 * Record the libraries a scan saw. One INSERT per batch of rows, not per library: a large lockfile
 * lists thousands, and against a remote database each statement is a round trip (1,831 libraries at
 * about 240 ms each took over seven minutes). A library listed twice is still kept once.
 */
export async function recordDependencies(
  scan: ScanRecord,
  dependencies: readonly Dependency[],
  onProgress?: (saved: number, total: number) => void
): Promise<number> {
  for (let i = 0; i < dependencies.length; i += BATCH_ROWS) {
    const batch = dependencies.slice(i, i + BATCH_ROWS);
    await exec(
      `INSERT INTO dependencies (tenant_id, scan_id, ecosystem, name, version, direct, manifest, purl, licence)
       SELECT $1::text, $2::text, d.*
         FROM unnest($3::text[], $4::text[], $5::text[], $6::int[], $7::text[], $8::text[], $9::text[])
           AS d(ecosystem, name, version, direct, manifest, purl, licence)
       ON CONFLICT (tenant_id, scan_id, purl, manifest) DO NOTHING`,
      [
        scan.tenantId,
        scan.id,
        batch.map((d) => d.ecosystem),
        batch.map((d) => d.name),
        batch.map((d) => d.version),
        batch.map((d) => (d.direct ? 1 : 0)),
        batch.map((d) => d.manifest),
        batch.map((d) => d.purl),
        batch.map((d) => d.licence ?? null),
      ]
    );
    onProgress?.(i + batch.length, dependencies.length);
  }
  return dependencies.length;
}

export interface StoredFinding {
  id: string;
  fingerprint: string;
  kind: string;
  ruleId: string;
  title: string;
  message: string;
  remediation: string;
  cwe: number[];
  owasp: string[];
  severity: string;
  confidence: string;
  status: FindingStatus;
  statusReason: string | null;
  acceptedUntil: string | null;
  firstSeenAt: string;
  lastSeenAt: string;
  risk: Record<string, unknown>;
  extra: Record<string, unknown>;
  projectId: string;
  occurrence?: { path: string; startLine: number; endLine: number; snippet: string | null; trace: unknown };
  // Real-time engine (migration 0006): the lifecycle and the intelligence attached to the finding.
  lifecycleState: LifecycleState;
  origin: FindingOrigin;
  where: Record<string, unknown>;
  rootCause: Record<string, unknown>;
  impact: Record<string, unknown>;
  detectionSources: string[];
  evidence: unknown[];
  confidenceDetail: Record<string, unknown>;
  verification: unknown[];
  remediationClass: string | null;
  compatRisk: string | null;
  remediationProposal: Record<string, unknown>;
  endpointId: string | null;
  /** Risk v2 (Phase 2): the bucket to act on and why. Null until the finding has been scored. */
  riskV2: RiskV2Summary | null;
}

export interface RiskV2Summary {
  bucket: BucketName;
  score: number;
  override: 'malicious' | 'hygiene' | null;
  reasons: string[];
  notes: string[];
  previousBucket: BucketName | null;
  bucketSince: string;
  engineVersion: string;
  computedAt: string;
}

/** The risk v2 columns, aliased so they never clash with the finding's own `risk` (v1). */
const RISK_V2_COLUMNS = `r.bucket AS rv_bucket, r.score AS rv_score, r.override AS rv_override, r.reasons AS rv_reasons,
       r.notes AS rv_notes, r.previous_bucket AS rv_previous_bucket, r.bucket_since AS rv_bucket_since,
       r.engine_version AS rv_engine_version, r.computed_at AS rv_computed_at`;

function mapRiskV2(row: any): RiskV2Summary | null {
  if (!row.rv_bucket) return null;
  return {
    bucket: row.rv_bucket,
    score: Number(row.rv_score),
    override: row.rv_override ?? null,
    reasons: row.rv_reasons ?? [],
    notes: row.rv_notes ?? [],
    previousBucket: row.rv_previous_bucket ?? null,
    bucketSince: row.rv_bucket_since,
    engineVersion: row.rv_engine_version,
    computedAt: row.rv_computed_at,
  };
}

function mapFinding(row: any): StoredFinding {
  return {
    riskV2: mapRiskV2(row),
    lifecycleState: row.lifecycle_state ?? 'analyzed',
    origin: row.origin ?? 'CODE',
    where: row.where_facts ?? {},
    rootCause: row.root_cause ?? {},
    impact: row.impact ?? {},
    detectionSources: row.detection_sources ?? [],
    evidence: row.evidence ?? [],
    confidenceDetail: row.confidence_detail ?? {},
    verification: row.verification ?? [],
    remediationClass: row.remediation_class ?? null,
    compatRisk: row.compat_risk ?? null,
    remediationProposal: row.remediation_proposal ?? {},
    endpointId: row.endpoint_id ?? null,
    id: row.id,
    fingerprint: row.fingerprint,
    kind: row.kind,
    ruleId: row.rule_id,
    title: row.title,
    message: row.message,
    remediation: row.remediation,
    cwe: row.cwe ?? [],
    owasp: row.owasp ?? [],
    severity: row.severity,
    confidence: row.confidence,
    status: row.status,
    statusReason: row.status_reason,
    acceptedUntil: row.accepted_until,
    firstSeenAt: row.first_seen_at,
    lastSeenAt: row.last_seen_at,
    risk: row.risk ?? {},
    extra: row.extra ?? {},
    projectId: row.project_id,
    occurrence: row.path
      ? { path: row.path, startLine: row.start_line, endLine: row.end_line, snippet: row.snippet, trace: row.trace }
      : undefined,
  };
}

export interface FindingQuery {
  projectId?: string;
  status?: FindingStatus | FindingStatus[];
  severity?: string | string[];
  kind?: string;
  scanId?: string;
  limit?: number;
  /** Risk v2 buckets. Findings not scored yet have no bucket, so a bucket filter leaves them out. */
  bucket?: BucketName[];
  /** 'severity' (the default, as before Phase 2) or 'risk': bucket, then score, unscored last. */
  sort?: 'severity' | 'risk';
}

const SEVERITY_ORDER = `CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END`;

export async function listFindings(tenantId: string, query: FindingQuery = {}): Promise<StoredFinding[]> {
  const params: unknown[] = [tenantId];
  const where: string[] = ['f.tenant_id = $1'];
  const add = (fragment: string, value: unknown) => {
    params.push(value);
    where.push(fragment.replace('$?', `$${params.length}`));
  };

  if (query.projectId) add('f.project_id = $?', query.projectId);
  if (query.kind) add('f.kind = $?', query.kind);
  if (query.status) add('f.status = ANY($?::text[])', Array.isArray(query.status) ? query.status : [query.status]);
  if (query.severity) add('f.severity = ANY($?::text[])', Array.isArray(query.severity) ? query.severity : [query.severity]);
  if (query.scanId) add('f.last_seen_scan = $?', query.scanId);
  if (query.bucket?.length) add('r.bucket = ANY($?::text[])', query.bucket);

  params.push(Math.min(query.limit ?? 200, 1000));

  // Risk order: malicious packages first, then bucket and score; findings not scored yet go last,
  // in the old severity order, so nothing disappears while a project waits for its first score.
  const order =
    query.sort === 'risk'
      ? `(r.finding_id IS NULL), COALESCE(r.override = 'malicious', false) DESC, r.bucket_rank DESC, r.score DESC,
               ${SEVERITY_ORDER}, f.last_seen_at DESC, f.id`
      : `${SEVERITY_ORDER},
               f.last_seen_at DESC`;

  const rows = await q(
    `SELECT f.*, o.path, o.start_line, o.end_line, o.snippet, o.trace, ${RISK_V2_COLUMNS}
       FROM scan_findings f
       LEFT JOIN scan_finding_occurrences o
         ON o.tenant_id = f.tenant_id AND o.finding_id = f.id AND o.scan_id = f.last_seen_scan
       LEFT JOIN finding_risk r ON r.tenant_id = f.tenant_id AND r.finding_id = f.id
      WHERE ${where.join(' AND ')}
      ORDER BY ${order}
      LIMIT $${params.length}`,
    params
  );
  return rows.map(mapFinding);
}

export async function getFinding(tenantId: string, findingId: string): Promise<StoredFinding | null> {
  const row = await q1(
    `SELECT f.*, o.path, o.start_line, o.end_line, o.snippet, o.trace, ${RISK_V2_COLUMNS}
       FROM scan_findings f
       LEFT JOIN scan_finding_occurrences o
         ON o.tenant_id = f.tenant_id AND o.finding_id = f.id AND o.scan_id = f.last_seen_scan
       LEFT JOIN finding_risk r ON r.tenant_id = f.tenant_id AND r.finding_id = f.id
      WHERE f.tenant_id = $1 AND f.id = $2`,
    [tenantId, findingId]
  );
  return row ? mapFinding(row) : null;
}

export class StatusChangeError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'StatusChangeError';
    this.status = status;
  }
}

const MAX_ACCEPTED_DAYS = 365;

/**
 * The one way a status changes. A decision that hides a finding needs a reason, and accepting a
 * risk needs a date it comes back, because an acceptance with no end is a decision nobody revisits.
 */
export async function changeFindingStatus(input: {
  tenantId: string;
  userId: string;
  findingId: string;
  status: FindingStatus;
  reason?: string | null;
  acceptedUntil?: string | null;
}): Promise<StoredFinding> {
  const finding = await getFinding(input.tenantId, input.findingId);
  if (!finding) throw new StatusChangeError(404, 'Finding not found');

  const needsReason = input.status === 'false_positive' || input.status === 'accepted_risk';
  const reason = (input.reason ?? '').trim();
  if (needsReason && reason.length < 5) {
    throw new StatusChangeError(400, `A ${input.status.replace('_', ' ')} needs a reason, so the next person knows why.`);
  }

  let acceptedUntil: string | null = null;
  if (input.status === 'accepted_risk') {
    if (!input.acceptedUntil) throw new StatusChangeError(400, 'An accepted risk needs a date it comes back.');
    const until = new Date(input.acceptedUntil);
    if (Number.isNaN(until.getTime())) throw new StatusChangeError(400, 'That acceptance date cannot be read.');
    if (until.getTime() <= Date.now()) throw new StatusChangeError(400, 'The acceptance date is in the past.');
    if (until.getTime() > Date.now() + MAX_ACCEPTED_DAYS * 86_400_000) {
      throw new StatusChangeError(400, 'A risk can be accepted for at most a year at a time.');
    }
    acceptedUntil = until.toISOString();
  }

  // Keep the lifecycle in step: reopening a closed finding is `reopened`; anything else maps directly.
  const closed: LifecycleState[] = ['false_positive', 'accepted_risk', 'fixed', 'rechecked', 'resolved'];
  const lifecycle: LifecycleState =
    input.status === 'open'
      ? closed.includes(finding.lifecycleState) ? 'reopened' : finding.lifecycleState
      : lifecycleForStatus(input.status);

  await exec(
    `UPDATE scan_findings SET status = $1, status_reason = $2, status_by = $3, accepted_until = $4, lifecycle_state = $7
      WHERE id = $5 AND tenant_id = $6`,
    [input.status, reason || null, input.userId, acceptedUntil, input.findingId, input.tenantId, lifecycle]
  );

  await writeAudit({
    tenantId: input.tenantId,
    actorUserId: input.userId,
    action: `finding.${input.status}`,
    resourceType: 'finding',
    resourceId: input.findingId,
    metadata: { from: finding.status, to: input.status, reason: reason || null, acceptedUntil },
  });

  return (await getFinding(input.tenantId, input.findingId))!;
}

/** Acceptances that have run out come back as open. Runs daily, and is audited like any change. */
export async function expireAcceptedRisks(tenantId: string): Promise<number> {
  const due = await q<{ id: string; accepted_until: string }>(
    `SELECT id, accepted_until FROM scan_findings
      WHERE tenant_id = $1 AND status = 'accepted_risk' AND accepted_until IS NOT NULL AND accepted_until <= $2`,
    [tenantId, now()]
  );

  for (const row of due) {
    await exec(`UPDATE scan_findings SET status = 'open', lifecycle_state = 'reopened', accepted_until = NULL WHERE id = $1 AND tenant_id = $2`, [
      row.id,
      tenantId,
    ]);
    await writeAudit({
      tenantId,
      actorType: 'system',
      action: 'finding.acceptance_expired',
      resourceType: 'finding',
      resourceId: row.id,
      metadata: { acceptedUntil: row.accepted_until },
    });
  }

  return due.length;
}

/** The fingerprints a branch already had, which is what makes "new in this pull request" possible. */
export async function baselineFingerprints(tenantId: string, projectId: string, excludeScanId?: string): Promise<Set<string>> {
  const rows = await q<{ fingerprint: string }>(
    `SELECT fingerprint FROM scan_findings
      WHERE tenant_id = $1 AND project_id = $2 AND status IN ('open','confirmed','accepted_risk','false_positive')
        AND ($3::text IS NULL OR first_seen_scan <> $3)`,
    [tenantId, projectId, excludeScanId ?? null]
  );
  return new Set(rows.map((r) => r.fingerprint));
}

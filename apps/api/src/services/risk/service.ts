/**
 * Scoring findings with risk engine v2 and keeping the result (Phase 2, WP-2.3).
 *
 * Three moments score findings: the end of every scan, a feed import (EPSS and KEV change daily), and
 * a change to a project's criticality. All three load the same facts in a few queries, decide in
 * inputs.ts, and write in batches: one statement per few hundred findings, never one per finding,
 * because against a remote database every statement is a round trip.
 *
 * The bucket history is kept only for changes of bucket. A finding re-scored every day without moving
 * keeps one current row; "moved up from Attend to Act on 2 Oct, because CVE-... joined KEV" stays
 * readable with the inputs that caused it.
 *
 * Everything here runs inside the caller's tenant transaction. The scan calls it behind a savepoint,
 * so a scoring failure is recorded and never fails the scan.
 */
import { nanoid } from 'nanoid';
import { exec, q, withAdmin, withTenant } from '../../db/client';
import { writeAudit } from '../audit';
import { loadRiskConfig } from './config';
import { algorithmEnabled } from '../algorithms/settings';
import { reachEnabled } from '../reach/assess';
import { adjustRisk, loadVerdictAdjustments } from './verdictAdjust';
import type { BucketName, Reach } from './engine';
import {
  advisoryIdsOf,
  assessFinding,
  cveIdsOf,
  isHandlerPath,
  projectExposureOf,
  type AdvisoryIntel,
  type EpssIntel,
  type FindingFacts,
  type FindingKind,
  type FindingRisk,
  type KevIntel,
  type ProjectExposure,
  type ReachFact,
  type ThreatIntel,
} from './inputs';

const BATCH_ROWS = 500;

export type RescoreTrigger = 'scan' | 'feeds' | 'criticality';

export interface RiskV2Stats {
  ok: boolean;
  engineVersion?: string;
  scored?: number;
  buckets?: Record<BucketName, number>;
  /** Findings whose bucket changed in this run, first assessments included. */
  changed?: number;
  /** Findings that moved to a more urgent bucket. */
  movedUp?: number;
  /** The ids of those findings, so a caller can tell a person which ones got more urgent. */
  promotedFindingIds?: string[];
  projectExposure?: ProjectExposure;
  error?: string;
}

interface ContextRow {
  id: string;
  project_id: string;
  kind: FindingKind;
  rule_id: string;
  severity: string;
  confidence: string;
  cwe: number[] | null;
  extra: Record<string, unknown> | null;
  path: string | null;
  in_history_only: number | null;
  criticality: number;
  declared_route: boolean;
  evidence_cves: unknown;
  probed: boolean;
  current_bucket: BucketName | null;
  current_rank: number | null;
  reach_status: Reach | null;
  reach_path: unknown;
  reach_locations: unknown;
  reach_approximate: boolean | null;
  reach_note: string | null;
}

/** The stored reachability answer of a finding, or null when no scan has asked. */
function reachFactOf(r: ContextRow): ReachFact | null {
  if (!r.reach_status) return null;
  const hops = Array.isArray(r.reach_path) ? r.reach_path.filter((h): h is string => typeof h === 'string') : [];
  const locations = Array.isArray(r.reach_locations)
    ? r.reach_locations.filter((l): l is ReachFact['locations'][number] => typeof l === 'object' && l !== null && typeof (l as { qualname?: unknown }).qualname === 'string')
    : [];
  return { status: r.reach_status, path: hops, locations, approximate: Boolean(r.reach_approximate), note: r.reach_note ?? '' };
}

/** Every finding that is not fixed, in one tenant, or one project of it. */
async function loadFacts(tenantId: string, projectId: string | null): Promise<Array<FindingFacts & { currentBucket: BucketName | null; currentRank: number | null }>> {
  const rows = await q<ContextRow>(
    `SELECT f.id, f.project_id, f.kind, f.rule_id, f.severity, f.confidence, f.cwe, f.extra,
            o.path, sd.in_history_only, p.criticality,
            jsonb_path_exists(f.evidence, '$[*] ? (@.kind == "evidence-correlation" && (@.detail.exposure == "declared" || @.detail.exposure == "observed"))') AS declared_route,
            jsonb_path_query_array(f.evidence, '$[*] ? (@.kind == "dependency").detail.package.cve[*]') AS evidence_cves,
            EXISTS (SELECT 1 FROM security_verifications v
                     WHERE v.tenant_id = f.tenant_id AND v.finding_id = f.id AND v.kind = 'safe-probe' AND v.outcome = 'confirmed') AS probed,
            r.bucket AS current_bucket, r.bucket_rank AS current_rank,
            ra.status AS reach_status, ra.path AS reach_path, ra.locations AS reach_locations,
            ra.approximate AS reach_approximate, ra.note AS reach_note
       FROM scan_findings f
       JOIN projects p ON p.id = f.project_id AND p.tenant_id = f.tenant_id
       LEFT JOIN scan_finding_occurrences o ON o.tenant_id = f.tenant_id AND o.finding_id = f.id AND o.scan_id = f.last_seen_scan
       LEFT JOIN secret_details sd ON sd.tenant_id = f.tenant_id AND sd.finding_id = f.id
       LEFT JOIN finding_risk r ON r.tenant_id = f.tenant_id AND r.finding_id = f.id
       LEFT JOIN LATERAL (
         SELECT ra.status, ra.path, ra.locations, ra.approximate, ra.note FROM reachability_result ra
          WHERE ra.tenant_id = f.tenant_id AND ra.finding_id = f.id
          ORDER BY ra.computed_at DESC LIMIT 1
       ) ra ON true
      WHERE f.tenant_id = $1 AND ($2::text IS NULL OR f.project_id = $2) AND f.status <> 'fixed'`,
    [tenantId, projectId]
  );
  return rows.map((r) => ({
    id: r.id,
    projectId: r.project_id,
    kind: r.kind,
    ruleId: r.rule_id,
    severity: r.severity,
    confidence: r.confidence,
    cwe: r.cwe ?? [],
    path: r.path,
    extra: r.extra ?? {},
    inHistoryOnly: r.in_history_only === null ? null : Number(r.in_history_only) === 1,
    declaredRoute: Boolean(r.declared_route),
    evidenceCves: Array.isArray(r.evidence_cves) ? r.evidence_cves.filter((c): c is string => typeof c === 'string') : [],
    probed: Boolean(r.probed),
    criticality: Number(r.criticality),
    reach: reachFactOf(r),
    currentBucket: r.current_bucket,
    currentRank: r.current_rank === null ? null : Number(r.current_rank),
  }));
}

/** The advisory, EPSS and KEV facts for a set of findings, in three lookups. */
async function loadIntel(findings: readonly FindingFacts[]): Promise<ThreatIntel> {
  const advisories = new Map<string, AdvisoryIntel>();
  const advisoryIds = advisoryIdsOf(findings);
  if (advisoryIds.length) {
    const rows = await q<{ id: string; cvss_score: number | null; aliases: string[]; is_malicious: boolean; has_symbols: boolean }>(
      `SELECT a.id, a.cvss_score, a.aliases, a.is_malicious,
              EXISTS (SELECT 1 FROM vulnerable_symbol s WHERE s.advisory_id = a.id) AS has_symbols
         FROM advisory a WHERE a.id = ANY($1::text[])`,
      [advisoryIds]
    );
    for (const r of rows) advisories.set(r.id, { cvssScore: r.cvss_score, aliases: r.aliases ?? [], isMalicious: r.is_malicious, hasSymbols: r.has_symbols });
  }

  const epss = new Map<string, EpssIntel>();
  const kev = new Map<string, KevIntel>();
  const cves = cveIdsOf(findings, advisories);
  if (cves.length) {
    const scores = await q<{ cve: string; epss: number; percentile: number; score_date: string; model_version: string }>(
      `SELECT DISTINCT ON (cve) cve, epss, percentile, score_date::text AS score_date, model_version
         FROM epss_score WHERE cve = ANY($1::text[]) ORDER BY cve, score_date DESC`,
      [cves]
    );
    for (const r of scores) epss.set(r.cve, { epss: r.epss, percentile: r.percentile, scoreDate: r.score_date, modelVersion: r.model_version });
    const listed = await q<{ cve: string; date_added: string; due_date: string | null; ransomware: boolean }>(
      `SELECT cve, date_added::text AS date_added, due_date::text AS due_date, ransomware
         FROM kev_entry WHERE cve = ANY($1::text[]) AND removed_at IS NULL`,
      [cves]
    );
    for (const r of listed) kev.set(r.cve, { dateAdded: r.date_added, dueDate: r.due_date, ransomware: r.ransomware });
  }
  return { advisories, epss, kev };
}

/** Which feed data a score used: the latest finished import of each feed. */
async function loadFeedVersions(): Promise<Record<string, unknown>> {
  const rows = await q<{ feed: string; finished_at: string; source: string; detail: Record<string, unknown> }>(
    `SELECT DISTINCT ON (feed) feed, finished_at::text AS finished_at, source, detail
       FROM feed_import WHERE finished_at IS NOT NULL ORDER BY feed, finished_at DESC`
  );
  return Object.fromEntries(rows.map((r) => [r.feed, { importedAt: r.finished_at, source: r.source, ...r.detail }]));
}

/**
 * Project exposure for findings scored outside a scan: what the latest scan of each project saw, or
 * failing that an estimate from where its findings are.
 */
async function loadProjectExposure(tenantId: string, findings: ReadonlyArray<FindingFacts>): Promise<Map<string, ProjectExposure>> {
  const projectIds = [...new Set(findings.map((f) => f.projectId))];
  const out = new Map<string, ProjectExposure>();
  if (!projectIds.length) return out;
  const rows = await q<{ project_id: string; exposure: ProjectExposure | null }>(
    `SELECT DISTINCT ON (project_id) project_id, stats->'riskV2'->'projectExposure' AS exposure
       FROM scans
      WHERE tenant_id = $1 AND project_id = ANY($2::text[]) AND status = 'completed' AND stats ? 'riskV2'
      ORDER BY project_id, created_at DESC`,
    [tenantId, projectIds]
  );
  for (const r of rows) if (r.exposure && typeof r.exposure === 'object') out.set(r.project_id, r.exposure);
  for (const projectId of projectIds) {
    if (out.has(projectId)) continue;
    const paths = findings.filter((f) => f.projectId === projectId && f.path).map((f) => f.path as string);
    out.set(projectId, projectExposureOf(paths.filter(isHandlerPath), 0));
  }
  return out;
}

const NO_BUCKETS = (): Record<BucketName, number> => ({ act: 0, attend: 0, track_star: 0, track: 0 });

/** Score the given findings and store the results. Returns what changed, for the stats and the audit. */
async function scoreAndStore(
  tenantId: string,
  findings: ReadonlyArray<FindingFacts & { currentBucket: BucketName | null; currentRank: number | null }>,
  exposureOf: (projectId: string) => ProjectExposure,
  trigger: RescoreTrigger,
  scanId: string | null,
  beforeWrite?: () => Promise<void>
): Promise<Required<Pick<RiskV2Stats, 'engineVersion' | 'scored' | 'buckets' | 'changed' | 'movedUp' | 'promotedFindingIds'>>> {
  const config = { ...loadRiskConfig(), reachEnabled: reachEnabled() };
  const intel = await loadIntel(findings);
  const feeds = await loadFeedVersions();
  const computedAt = new Date().toISOString();

  const scored: Array<{ facts: (typeof findings)[number]; risk: FindingRisk }> = findings.map((facts) => ({
    facts,
    risk: assessFinding(facts, intel, exposureOf(facts.projectId), config),
  }));

  // 04 VERDICT-MEMORY (P2, 22 October 2026): a remembered decision strong enough to act moves the
  // bucket; the KEV and probe rails are checked again in the adjuster. Flag off: nothing here runs.
  if (algorithmEnabled('verdict-memory')) {
    const adjustments = await loadVerdictAdjustments(tenantId, scored.map((s) => s.facts.id));
    const now = new Date(computedAt);
    for (const entry of scored) {
      const adjustment = adjustments.get(entry.facts.id);
      if (adjustment) entry.risk = adjustRisk(entry.risk, adjustment, now);
    }
  }

  if (beforeWrite) await beforeWrite();

  for (let i = 0; i < scored.length; i += BATCH_ROWS) {
    const batch = scored.slice(i, i + BATCH_ROWS);
    await exec(
      `INSERT INTO finding_risk AS r
              (tenant_id, finding_id, bucket, bucket_rank, score, override, inputs, reasons, notes, previous_bucket,
               bucket_since, engine_version, feeds, computed_at)
       SELECT $1, x.finding_id, x.bucket, x.bucket_rank, x.score, x.override, x.inputs, x.reasons, x.notes, NULL,
              $3, $4, $5::jsonb, $3
         FROM jsonb_to_recordset($2::jsonb) AS x(finding_id text, bucket text, bucket_rank smallint, score double precision,
              override text, inputs jsonb, reasons jsonb, notes jsonb)
       ON CONFLICT (tenant_id, finding_id) DO UPDATE SET
              previous_bucket = CASE WHEN r.bucket <> excluded.bucket THEN r.bucket ELSE r.previous_bucket END,
              bucket_since = CASE WHEN r.bucket <> excluded.bucket THEN excluded.computed_at ELSE r.bucket_since END,
              bucket = excluded.bucket, bucket_rank = excluded.bucket_rank, score = excluded.score,
              override = excluded.override, inputs = excluded.inputs, reasons = excluded.reasons, notes = excluded.notes,
              engine_version = excluded.engine_version, feeds = excluded.feeds, computed_at = excluded.computed_at`,
      [
        tenantId,
        JSON.stringify(
          batch.map(({ facts, risk }) => ({
            finding_id: facts.id,
            bucket: risk.bucket,
            bucket_rank: risk.bucketRank,
            score: risk.score,
            override: risk.override,
            inputs: risk.inputs,
            reasons: risk.reasons,
            notes: risk.notes,
          }))
        ),
        computedAt,
        config.engineVersion,
        JSON.stringify(feeds),
      ]
    );

    // History only for a change of bucket, a first assessment included.
    const moved = batch.filter(({ facts, risk }) => facts.currentBucket !== risk.bucket);
    if (moved.length) {
      await exec(
        `INSERT INTO finding_risk_history
                (id, tenant_id, finding_id, bucket, previous_bucket, score, inputs, reasons, engine_version, trigger, scan_id, computed_at)
         SELECT x.id, $1, x.finding_id, x.bucket, x.previous_bucket, x.score, x.inputs, x.reasons, $3, $4, $5, $6
           FROM jsonb_to_recordset($2::jsonb) AS x(id text, finding_id text, bucket text, previous_bucket text,
                score double precision, inputs jsonb, reasons jsonb)`,
        [
          tenantId,
          JSON.stringify(
            moved.map(({ facts, risk }) => ({
              id: nanoid(),
              finding_id: facts.id,
              bucket: risk.bucket,
              previous_bucket: facts.currentBucket,
              score: risk.score,
              inputs: risk.inputs,
              reasons: risk.reasons,
            }))
          ),
          config.engineVersion,
          trigger,
          scanId,
          computedAt,
        ]
      );
    }
  }

  const buckets = NO_BUCKETS();
  let changed = 0;
  let movedUp = 0;
  const promotedFindingIds: string[] = [];
  for (const { facts, risk } of scored) {
    buckets[risk.bucket] += 1;
    if (facts.currentBucket !== risk.bucket) changed += 1;
    if (facts.currentRank !== null && risk.bucketRank > facts.currentRank) {
      movedUp += 1;
      promotedFindingIds.push(facts.id);
    }
  }
  return { engineVersion: config.engineVersion, scored: scored.length, buckets, changed, movedUp, promotedFindingIds };
}

/**
 * The scan step: score every finding of the project, analyzer-only ones included, with the exposure
 * worked out from the files this scan read.
 */
export async function scoreAfterScan(input: {
  tenantId: string;
  projectId: string;
  scanId: string;
  readablePaths: readonly string[];
  declaredRoutes: number;
  beforeWrite?: () => Promise<void>;
}): Promise<RiskV2Stats> {
  const projectExposure = projectExposureOf(input.readablePaths, input.declaredRoutes);
  const findings = await loadFacts(input.tenantId, input.projectId);
  const result = await scoreAndStore(input.tenantId, findings, () => projectExposure, 'scan', input.scanId, input.beforeWrite);
  return { ok: true, ...result, projectExposure };
}

export interface RescoreResult {
  scored: number;
  changed: number;
  movedUp: number;
  buckets: Record<BucketName, number>;
  engineVersion: string;
}

async function rescore(tenantId: string, projectId: string | null, trigger: Exclude<RescoreTrigger, 'scan'>, actorUserId: string | null): Promise<RescoreResult> {
  const findings = await loadFacts(tenantId, projectId);
  const exposure = await loadProjectExposure(tenantId, findings);
  const fallback = projectExposureOf([], 0);
  const result = await scoreAndStore(tenantId, findings, (id) => exposure.get(id) ?? fallback, trigger, null);
  await writeAudit({
    tenantId,
    actorUserId,
    actorType: actorUserId ? 'user' : 'system',
    action: 'risk.rescored',
    resourceType: projectId ? 'project' : 'tenant',
    resourceId: projectId ?? tenantId,
    metadata: { trigger, scored: result.scored, changed: result.changed, movedUp: result.movedUp, buckets: result.buckets, engineVersion: result.engineVersion },
  });
  return result;
}

/** Re-score one project, after its criticality changed. Runs in the caller's transaction. */
export function rescoreProject(tenantId: string, projectId: string, trigger: 'criticality' | 'feeds', actorUserId: string | null = null): Promise<RescoreResult> {
  return rescore(tenantId, projectId, trigger, actorUserId);
}

/** Re-score every finding of one tenant, after new feed data. Runs in the caller's transaction. */
export function rescoreTenant(tenantId: string, trigger: 'feeds'): Promise<RescoreResult> {
  return rescore(tenantId, null, trigger, null);
}

/**
 * Re-score every tenant, each in its own transaction, so one tenant's failure does not stop the
 * others. Tenants are listed through the owning role, the way the audit verifier lists them.
 */
export async function rescoreAllTenants(options: { tenantIds?: readonly string[] } = {}): Promise<Array<{ tenantId: string; result?: RescoreResult; error?: string }>> {
  const tenants = await withAdmin(async (client) => (await client.query<{ id: string }>('SELECT id FROM spectra.tenants ORDER BY created_at')).rows.map((r) => r.id));
  const wanted = options.tenantIds ? tenants.filter((id) => options.tenantIds!.includes(id)) : tenants;
  const out: Array<{ tenantId: string; result?: RescoreResult; error?: string }> = [];
  for (const tenantId of wanted) {
    try {
      out.push({ tenantId, result: await withTenant(tenantId, null, () => rescoreTenant(tenantId, 'feeds')) });
    } catch (error) {
      out.push({ tenantId, error: error instanceof Error ? error.message : String(error) });
    }
  }
  return out;
}

export interface RiskDetail {
  findingId: string;
  risk: {
    bucket: BucketName;
    score: number;
    override: string | null;
    inputs: Record<string, unknown>;
    reasons: string[];
    notes: string[];
    previousBucket: BucketName | null;
    bucketSince: string;
    engineVersion: string;
    feeds: Record<string, unknown>;
    computedAt: string;
  } | null;
  history: Array<{ bucket: BucketName; previousBucket: BucketName | null; score: number; reasons: string[]; trigger: RescoreTrigger; scanId: string | null; computedAt: string }>;
}

/** The current score of one finding and how its bucket got there, newest change first. */
export async function getRiskDetail(tenantId: string, findingId: string): Promise<RiskDetail> {
  const current = await q<{
    bucket: BucketName;
    score: number;
    override: string | null;
    inputs: Record<string, unknown>;
    reasons: string[];
    notes: string[];
    previous_bucket: BucketName | null;
    bucket_since: string;
    engine_version: string;
    feeds: Record<string, unknown>;
    computed_at: string;
  }>(
    `SELECT bucket, score, override, inputs, reasons, notes, previous_bucket, bucket_since, engine_version, feeds, computed_at
       FROM finding_risk WHERE tenant_id = $1 AND finding_id = $2`,
    [tenantId, findingId]
  );
  const history = await q<{ bucket: BucketName; previous_bucket: BucketName | null; score: number; reasons: string[]; trigger: RescoreTrigger; scan_id: string | null; computed_at: string }>(
    `SELECT bucket, previous_bucket, score, reasons, trigger, scan_id, computed_at
       FROM finding_risk_history WHERE tenant_id = $1 AND finding_id = $2
      ORDER BY computed_at DESC, id DESC LIMIT 50`,
    [tenantId, findingId]
  );
  const r = current[0];
  return {
    findingId,
    risk: r
      ? {
          bucket: r.bucket,
          score: r.score,
          override: r.override,
          inputs: r.inputs,
          reasons: r.reasons,
          notes: r.notes,
          previousBucket: r.previous_bucket,
          bucketSince: r.bucket_since,
          engineVersion: r.engine_version,
          feeds: r.feeds,
          computedAt: r.computed_at,
        }
      : null,
    history: history.map((h) => ({ bucket: h.bucket, previousBucket: h.previous_bucket, score: h.score, reasons: h.reasons, trigger: h.trigger, scanId: h.scan_id, computedAt: h.computed_at })),
  };
}

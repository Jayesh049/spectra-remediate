/**
 * One scan, end to end (Phase 1, WP-1.1 and WP-1.6).
 *
 * Files in, findings out: the rules, the secret scanner and the dependency matcher all run over the
 * same snapshot of the repository, every finding is given an identity, and the results are recorded
 * against the scan. Nothing here reaches the network, and every step has a limit: this is the part
 * that handles a repository nobody has vouched for.
 */
import { DEFAULT_LIMITS, type IngestLimits } from './limits';
import { assignFingerprints, hygieneFingerprint } from './fingerprint';
import { scanFiles, type RawFinding } from './sast';
import { scanSecrets, committedEnvFiles, type SecretScanInput } from './secrets';
import { scanDependencies, noLockfileFindings, toCycloneDx } from './dependencies';
import { loadSnapshot, matchAdvisories } from './osv';
import { scoreNormalised } from './risk';
import { languageOfPath } from './tokenize';
import { coverageOf, describeCoverage, inventoryOf, type Coverage, type InventoryEntry } from './inventory';
import { exec, withSavepoint } from '../../db/client';
import { enrichFindings } from '../../analyzers/enrich';
import { assessReachability, reachEnabled, type ReachStats } from '../reach/assess';
import { scoreAfterScan, type RiskV2Stats } from '../risk/service';
import { runPostEnrichAlgorithms } from '../algorithms/postEnrich';
import type { ConfirmedSanitizer } from '../algorithms/ledger';
import type { AnalyzerRegistry } from '../../analyzers/registry';
import type { FingerprintedRawFinding } from '../../analyzers/types';
import {
  createScan,
  ingestFindings,
  normaliseDependencies,
  normaliseHygiene,
  normaliseSast,
  normaliseSecrets,
  recordDependencies,
  updateScan,
  baselineFingerprints,
  BATCH_ROWS,
  type NormalisedFinding,
  type ScanRecord,
  type ScanTrigger,
} from './store';

export interface ScanRequest {
  tenantId: string;
  projectId: string;
  projectName?: string;
  commitSha: string;
  ref?: string | null;
  trigger: ScanTrigger;
  prNumber?: number | null;
  isDefaultBranch?: boolean;
  /** Repository-relative path to file contents. */
  files: Record<string, string>;
  /** Added lines from the history, for the secret scanner. */
  history?: SecretScanInput[];
  /** Files left out before the scan saw them (vendored, binary, too large), from readRepository. */
  skipped?: InventoryEntry[];
  actorUserId?: string | null;
  limits?: IngestLimits;
  osvSnapshotPath?: string;
  /** The weakness analyzers that explain the findings after ingest. Defaults to the registered set. */
  analyzers?: AnalyzerRegistry;
  /** Told which step is running and how far it has got. Optional; a failure in it never stops the scan. */
  onProgress?: (event: ScanProgress) => void;
  /** Risk v2 (Phase 2). On by default; tests can switch it off or make it fail before it writes. */
  riskV2?: { disabled?: boolean; beforeWrite?: () => Promise<void> };
  /**
   * The project's confirmed sanitizers (01 CLEANSE-INFER, P2), computed before the scan by
   * services/algorithms/ledger.ts. Read only when ALG_CLEANSE_INFER_ENABLED is on.
   */
  ledger?: readonly ConfirmedSanitizer[];
}

/** A step of a recorded scan, with a count when the step saves items one by one. */
export interface ScanProgress {
  step: 'scan' | 'findings' | 'explain' | 'libraries' | 'risk';
  done?: number;
  total?: number;
}

export interface ScanSummary {
  scan: ScanRecord;
  findings: NormalisedFinding[];
  /**
   * Fingerprints that are not currently open on this project, which is what a pull request comments
   * on: a finding that was fixed on the main branch and comes back in a branch is new to that branch.
   */
  newFingerprints: string[];
  counts: {
    total: number;
    /** Findings never seen before on this project. A regression is not one of these. */
    new: number;
    /** Findings that had been fixed and are back. */
    reopened: number;
    bySeverity: Record<string, number>;
    byKind: Record<string, number>;
  };
  sbom: Record<string, unknown>;
  stats: Record<string, unknown>;
  /** What was analysed, what was only searched for secrets, and what was skipped and why. */
  coverage: Coverage;
}

/** Everything the scanners find, in one shape, with an identity and a score. */
export function analyseFiles(request: ScanRequest): {
  findings: NormalisedFinding[];
  stats: Record<string, unknown>;
  sbom: Record<string, unknown>;
  coverage: Coverage;
  /** The rule hits with their identities, for the analyzers that explain them. */
  rawSast: FingerprintedRawFinding[];
  /** The files the analysers were allowed to read. */
  readableFiles: Record<string, string>;
} {
  const limits = request.limits ?? DEFAULT_LIMITS;
  const started = Date.now();

  // 0. What is here. Vendored code and binary content are kept away from every analyser, and the
  //    coverage report records them so nothing is left out without a word.
  const inventory = inventoryOf(request.files, request.skipped);
  const coverage = coverageOf(inventory, limits);
  const readable = new Set(inventory.filter((e) => e.kind !== 'skipped').map((e) => e.path));
  const files: Record<string, string> = {};
  for (const [rel, content] of Object.entries(request.files)) if (readable.has(rel)) files[rel] = content;

  // 1. Our own rules.
  const sast = scanFiles(files, limits);
  const fingerprints = assignFingerprints(
    sast.findings.map((f: RawFinding) => ({
      ruleId: f.ruleId,
      language: f.language ?? languageOfPath(f.location.path) ?? 'js',
      location: { path: f.location.path, startLine: f.location.startLine, startCol: f.location.startCol },
    })),
    files
  );

  // 2. Credentials, in the current files and in the history when it was read.
  const secretInputs: SecretScanInput[] = [
    ...Object.entries(files).map(([path, content]) => ({ path, content })),
    ...(request.history ?? []),
  ];
  const secrets = scanSecrets(secretInputs);

  // 3. What the application is made of, and which parts are known to be dangerous.
  const dependencies = scanDependencies(files);
  const snapshot = loadSnapshot(request.osvSnapshotPath);
  const advisories = matchAdvisories(dependencies.dependencies, snapshot);

  // 4. Hygiene: no lockfile, a committed environment file.
  const hygiene = [...noLockfileFindings(dependencies.manifestsWithoutLockfile), ...committedEnvFiles(Object.keys(files))];

  const findings: NormalisedFinding[] = [
    ...normaliseSast(sast.findings, fingerprints),
    ...normaliseSecrets(secrets),
    ...normaliseDependencies(advisories.findings),
    ...normaliseHygiene(hygiene),
  ];

  const scored = findings.map((finding) => ({
    ...finding,
    extra: { ...(finding.extra ?? {}), risk: scoreNormalised(finding) },
  }));

  scored.sort((a, b) => Number((b.extra?.risk as { score: number }).score) - Number((a.extra?.risk as { score: number }).score));

  return {
    findings: scored,
    stats: {
      durationMs: Date.now() - started,
      files: Object.keys(request.files).length,
      analysedFiles: sast.stats.files,
      skippedFiles: sast.stats.skipped,
      bytes: sast.stats.bytes,
      sastFindings: sast.findings.length,
      secretFindings: secrets.length,
      dependencyFindings: advisories.findings.length,
      hygieneFindings: hygiene.length,
      dependencies: dependencies.dependencies.length,
      lockfiles: dependencies.lockfiles,
      advisorySnapshot: advisories.snapshotAge,
      historyLines: (request.history ?? []).length,
      coverage,
      coverageSummary: describeCoverage(coverage),
    },
    sbom: toCycloneDx(dependencies.dependencies, {
      projectName: request.projectName ?? request.projectId,
      projectVersion: request.commitSha.slice(0, 12),
      vulnerabilities: advisories.findings.map((f) => ({
        id: f.advisoryId,
        aliases: f.aliases,
        severity: f.severity,
        cvss: f.cvss,
        cwes: [1395],
        description: f.message,
        recommendation: f.remediation,
        packageName: f.package,
        packageVersion: f.version,
        ecosystem: f.ecosystem,
        manifest: f.manifest,
      })),
    }),
    coverage,
    rawSast: sast.findings.map((f, i) => ({ ...f, fingerprint: fingerprints[i] })),
    readableFiles: files,
  };
}

/**
 * Store each finding's risk score with its inputs. One statement per batch rather than per finding:
 * against a remote database every statement is a round trip. When a fingerprint appears twice the
 * last score wins, as it did when the rows were updated one at a time.
 */
async function saveRiskScores(tenantId: string, projectId: string, findings: readonly NormalisedFinding[]): Promise<void> {
  const byFingerprint = new Map<string, string>();
  for (const finding of findings) {
    const risk = finding.extra?.risk;
    if (risk) byFingerprint.set(finding.fingerprint, JSON.stringify(risk));
  }
  const rows = [...byFingerprint];
  for (let i = 0; i < rows.length; i += BATCH_ROWS) {
    const batch = rows.slice(i, i + BATCH_ROWS);
    await exec(
      `UPDATE scan_findings f SET risk = u.risk::jsonb
         FROM unnest($3::text[], $4::text[]) AS u(fingerprint, risk)
        WHERE f.tenant_id = $1 AND f.project_id = $2 AND f.fingerprint = u.fingerprint`,
      [tenantId, projectId, batch.map(([fingerprint]) => fingerprint), batch.map(([, risk]) => risk)]
    );
  }
}

const TOOL_VERSIONS = {
  'aise-rules': '1.0.0',
  'aise-secrets': '1.0.0',
  'aise-dependencies': '1.0.0',
};

/**
 * Run a scan and record it. The caller is already inside a tenant transaction, so a scan either
 * lands whole or not at all.
 */
export async function runScan(request: ScanRequest): Promise<ScanSummary> {
  const report = (event: ScanProgress) => {
    try {
      request.onProgress?.(event);
    } catch {
      // progress is for the person watching; the scan goes on without it
    }
  };

  report({ step: 'scan' });
  const scan = await createScan({
    tenantId: request.tenantId,
    projectId: request.projectId,
    commitSha: request.commitSha,
    ref: request.ref,
    trigger: request.trigger,
    prNumber: request.prNumber,
    isDefaultBranch: request.isDefaultBranch,
  });

  try {
    await updateScan(request.tenantId, scan.id, { status: 'analysing' });

    const baseline = await baselineFingerprints(request.tenantId, request.projectId);
    const { findings, stats, sbom, coverage, rawSast, readableFiles } = analyseFiles(request);

    await updateScan(request.tenantId, scan.id, { status: 'normalising' });
    report({ step: 'findings', done: 0, total: findings.length });
    const ingest = await ingestFindings(scan, findings, {
      actorUserId: request.actorUserId,
      onProgress: (done, total) => report({ step: 'findings', done, total }),
    });

    // The analyzers explain what the rules found. Their failure is recorded, never fatal to the scan.
    report({ step: 'explain' });
    let enrichment: Record<string, unknown> = {};
    try {
      const enriched = await enrichFindings({
        tenantId: request.tenantId,
        projectId: request.projectId,
        files: readableFiles,
        rawFindings: rawSast,
        registry: request.analyzers,
        scanId: scan.id,
        onProgress: (done, total) => report({ step: 'explain', done, total }),
      });
      enrichment = { analyzers: enriched.ran, analyzerAttached: enriched.attached, analyzerAdvanced: enriched.advanced, analyzerCreated: enriched.created, analyzerErrors: enriched.errors, correlated: enriched.correlated, semantics: enriched.semantics };
    } catch (error) {
      enrichment = { analyzerErrors: [{ analyzer: '*', step: 'analyze', message: error instanceof Error ? error.message : String(error) }] };
    }

    // The algorithm programme (P2, 22 October 2026): confirmed sanitizers lower the findings that pass
    // only through them. Behind its flag; behind a savepoint; a failure is recorded, never fatal.
    const algorithms = await withSavepoint('algorithms', () =>
      runPostEnrichAlgorithms({
        tenantId: request.tenantId,
        projectId: request.projectId,
        scanId: scan.id,
        actorUserId: request.actorUserId,
        rawSast,
        findings,
        files: readableFiles,
        limits: request.limits,
        ledger: request.ledger,
      })
    );
    if (algorithms.ok) enrichment = { ...enrichment, ...algorithms.value };
    else enrichment = { ...enrichment, algorithmsError: algorithms.error.message };

    const dependencies = scanDependencies(
      Object.fromEntries(Object.entries(request.files).filter(([rel]) => coverage.lockfiles.includes(rel)))
    ).dependencies;
    report({ step: 'libraries', done: 0, total: dependencies.length });
    await recordDependencies(scan, dependencies, (done, total) => report({ step: 'libraries', done, total }));

    // The risk score is stored with its inputs, so the order in the list can be explained.
    report({ step: 'risk' });
    await saveRiskScores(request.tenantId, request.projectId, findings);

    // Reachability (Phase 2, WP-2.2): whether each dependency's vulnerable functions can be reached. Behind
    // ALG_REACH_ENABLED (off by default, so nothing changes until it is on); behind a savepoint, so a failure
    // is recorded and never fails the scan. Runs before risk v2, which reads its answers.
    let reachStats: ReachStats | { error: string } | null = null;
    if (reachEnabled()) {
      const reached = await withSavepoint('reachability', () =>
        assessReachability({ tenantId: request.tenantId, projectId: request.projectId, scanId: scan.id, findings, files: readableFiles })
      );
      reachStats = reached.ok ? reached.value : { error: reached.error.message };
    }

    // Risk v2 (Phase 2): a bucket, a score and the reasons, for every finding of the project,
    // analyzer-only ones included. Optional work, behind a savepoint: a failure is recorded in the
    // scan's stats and never fails the scan.
    let riskV2: RiskV2Stats | null = null;
    if (!request.riskV2?.disabled) {
      const declaredRoutes = Number((enrichment.semantics as { endpoints?: number } | undefined)?.endpoints ?? 0);
      const scored = await withSavepoint('risk_v2', () =>
        scoreAfterScan({
          tenantId: request.tenantId,
          projectId: request.projectId,
          scanId: scan.id,
          readablePaths: Object.keys(readableFiles),
          declaredRoutes,
          beforeWrite: request.riskV2?.beforeWrite,
        })
      );
      riskV2 = scored.ok ? scored.value : { ok: false, error: scored.error.message };
    }

    const newFingerprints = findings.map((f) => f.fingerprint).filter((fp) => !baseline.has(fp));
    const bySeverity: Record<string, number> = {};
    const byKind: Record<string, number> = {};
    for (const f of findings) {
      bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
      byKind[f.kind] = (byKind[f.kind] ?? 0) + 1;
    }

    const fullStats = {
      ...stats,
      ...ingest,
      ...enrichment,
      new: ingest.created,
      newOnThisBranch: newFingerprints.length,
      ...(riskV2 ? { riskV2 } : {}),
      ...(reachStats ? { reachability: reachStats } : {}),
    };
    await updateScan(request.tenantId, scan.id, {
      status: 'completed',
      stats: fullStats,
      toolVersions: TOOL_VERSIONS,
      finished: true,
    });

    return {
      scan: { ...scan, status: 'completed', stats: fullStats },
      findings,
      newFingerprints,
      counts: {
        total: findings.length,
        new: ingest.created,
        reopened: ingest.regressed,
        bySeverity,
        byKind,
      },
      sbom,
      stats: fullStats,
      coverage,
    };
  } catch (error) {
    await updateScan(request.tenantId, scan.id, {
      status: 'failed',
      error: error instanceof Error ? error.message : String(error),
      finished: true,
    });
    throw error;
  }
}

/** The hygiene finding a repository gets when there is nothing to scan at all. */
export function emptyRepositoryFinding(): NormalisedFinding[] {
  return normaliseHygiene([
    {
      fingerprint: hygieneFingerprint('aise.hygiene.nothing-to-scan', 'repository'),
      ruleId: 'aise.hygiene.nothing-to-scan',
      title: 'Nothing in this repository could be scanned',
      message: 'No file in a language the scanner reads was found, so this scan says nothing about the code.',
      remediation: 'Check that the right branch was scanned, and tell us which languages this project uses.',
      severity: 'info',
      target: 'repository',
    },
  ]);
}

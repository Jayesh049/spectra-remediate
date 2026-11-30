import fs from 'fs';
import path from 'path';
import { LineIndex, type Language } from '@aisecurity/fix-adapters';
import type { Severity } from '@aisecurity/finding-schema';
import { writeAudit } from '../audit';
import { buildChangeSet, type ChangeSet } from './changeSetService';
import { ARCHIVE_NAME, CHANGELOG_NAME, deliverFixes, type DeliveryResult } from './deliveryService';
import { detectVulnerabilities } from './detector';
import { getEntries, type CatalogueEntryRow } from '../catalogue/store';
import { getArtifactsDir, q, withTenant } from '../../db/client';
import type { AnalysisReporter } from './analysisProgress';
import { detectEngine } from '../../verification/containerRunner';
import { ContainerRuntimeVerifier } from '../../verification/containerVerifier';
import { detectRunProfile } from '../../verification/runProfile';
import { FixJobRunner, type FixTarget, type RuntimeVerifier } from './fixJob';
import { fixJobs, type FixJobView } from './fixJobs';
import { searchSession, type SearchResponse } from './search';
import { WorkflowError } from './errors';
import { FixService, loadSnapshot, type RegenerateResult } from './fixService';
import { RemediationRepository, type FindingRecord, type FixRecord, type SessionRecord, type Stage } from './repository';
import { ProjectWorkspace, sha256, safeRelativePath } from './workspace';
import { scanUploadedProject } from '../scan/projectScan';
import { listFindings, type StoredFinding } from '../scan/store';
import { locateIssue, type LocateResult } from '../reports/locate';
import type { ReportedIssue } from '../reports/store';
import { hostRunSetting } from '../projects/hostRun';
import { fixAll, fixSetDir, type Severity as FixAllSeverity } from './fixAll';
import { fixAllJobs, retestJobs, type FixAllJobView, type RetestJobView } from './fixAllJobs';
import { retestChecksFor, retestReport } from './reportRetest';
import { scanCandidates } from './search/candidates';
import { checksForKey, evidenceCheck } from '../reports/retestChecks';
import { recordReportOutcomes, recordRetest } from '../reports/store';
import type { ProjectCheck } from '../../verification/runtimeCheck';
import { findIisTools, frameworkWebApp } from '../../verification/iisExpressRunner';
import { IisExpressVerifier } from '../../verification/iisExpressVerifier';

type Action = 'approve' | 'generate' | 'changes' | 'regenerate' | 'deliver';

/** The state machine. Every transition is enforced here, not only in the UI. */
const ALLOWED: Record<Action, readonly Stage[]> = {
  approve: ['analyzed'],
  generate: ['approved'],
  changes: ['proposed', 'delivered'],
  regenerate: ['proposed', 'delivered'],
  deliver: ['proposed'],
};

const CONTEXT_LINES = 6;

export interface CodeWindow {
  startLine: number;
  lines: string[];
  flaggedStart: number;
  flaggedEnd: number;
}

export interface FindingView {
  id: string;
  file: string;
  language: Language;
  lineStart: number;
  lineEnd: number;
  name: string;
  attackType: string;
  severity: Severity;
  cweId: string;
  explanation: string;
  ruleIds: string[];
  sink: { line: number; text: string } | null;
  codeWindow: CodeWindow | null;
  fix: null | {
    outcome: 'fix' | 'no_safe_fix';
    strategyId: string | null;
    strategyTitle: string | null;
    attempt: number;
    summary: string;
    whySafer: string;
    feedback: string | null;
    alternativesLeft: number;
  };
}

export interface SessionView {
  id: string;
  projectId: string;
  projectName: string;
  /** Connected from GitHub, so a delivery can be opened as a pull request. */
  isGithubProject: boolean;
  stage: Stage;
  createdAt: string;
  approvedAt: string | null;
  approvedBy: string | null;
  sourceChanged: boolean;
  counts: { findings: number; bySeverity: Record<Severity, number>; fixed: number; unfixed: number; regenerated: number };
  findings: FindingView[];
  delivery: null | { id: string; createdAt: string; outdated: boolean; files: string[] };
  /**
   * Everything else the full scan found in this project (coverage wave 1, 28 Sep 2026): code and
   * secret findings this page has no automatic fix for. Shown so nothing is hidden; fixed by hand.
   */
  reportOnly: ReportOnlyFinding[];
  /** Vulnerable libraries from the same scan, counted here and listed on the Security page. */
  dependencies: { total: number; bySeverity: Record<string, number> };
}

export interface ReportOnlyFinding {
  id: string;
  kind: 'sast' | 'secret';
  ruleId: string;
  title: string;
  message: string;
  remediation: string;
  severity: string;
  cwe: number[];
  file: string;
  line: number;
  snippet: string | null;
}

/** Statuses of scan findings still waiting for someone. */
const OPEN_STATUSES = ['open', 'confirmed'] as const;

export interface DownloadTarget {
  absolutePath: string;
  filename: string;
  contentType: string;
}

/** Facade the routes call. Owns stage rules and audit; delegates the work to services. */
export class RemediationWorkflow {
  constructor(
    private readonly repo: RemediationRepository = new RemediationRepository(),
    private readonly fixes: FixService = new FixService(repo)
  ) {}

  async listProjects(tenantId: string) {
    return (await this.repo.listUploadedProjects(tenantId)).map((p) => ({
      id: p.id,
      name: p.name,
      stack: p.stack,
      createdAt: p.createdAt,
      source: p.source,
      hasSource: new ProjectWorkspace(tenantId, p.id).hasSource(),
    }));
  }

  /**
   * Stage 1: search the project and record every vulnerable statement. `progress`, when given, is
   * told which step is running so the console can show it; the analysis is the same without it.
   */
  async analyze(tenantId: string, userId: string, projectId: string, progress?: AnalysisReporter): Promise<SessionView> {
    // The first query doubles as a measurement of one database round trip, which is what most of
    // the waiting is made of.
    const asked = performance.now();
    const project = await this.repo.getProject(tenantId, projectId);
    progress?.roundTrip(performance.now() - asked);
    if (!project) throw new WorkflowError(404, 'PROJECT_NOT_FOUND', 'Project not found.');
    const ws = new ProjectWorkspace(tenantId, projectId);
    if (!ws.hasSource()) {
      throw new WorkflowError(400, 'NO_SOURCE', 'This project has no uploaded source code to analyze.');
    }

    progress?.step('detect');
    const files = ws.readSources();
    const detected = detectVulnerabilities(files);
    const hashes = Object.fromEntries([...new Set(detected.map((d) => d.file))].map((f) => [f, sha256(files[f])]));

    const session = await this.repo.createSession({ tenantId, projectId, createdBy: userId });
    await this.repo.insertFindings(session, project, detected, hashes);
    // The full scan, so the review also lists what this page cannot fix. A scan that fails leaves
    // the fixable findings as they are; the Security page can run it again.
    try {
      await scanUploadedProject({ tenantId, projectId, projectName: project.name, actorUserId: userId, onProgress: progress?.scan });
    } catch (error) {
      console.warn(`remediation: the full scan of ${projectId} failed: ${(error as Error).message}`);
    }
    progress?.step('review');
    await this.audit(tenantId, userId, 'remediation.analyzed', session.id, { projectId, findings: detected.length });
    return this.view(tenantId, session.id);
  }

  /** Stage 2 data: the review screen. */
  async view(tenantId: string, sessionId: string): Promise<SessionView> {
    const session = await this.session(tenantId, sessionId);
    const project = await this.repo.getProject(tenantId, session.projectId);
    const findings = await this.repo.listFindings(session.id);
    const current = await this.repo.currentFixes(session.id);
    const ws = new ProjectWorkspace(tenantId, session.projectId);

    let sourceChanged = false;
    let snapshot: ReturnType<typeof loadSnapshot> | null = null;
    try {
      snapshot = loadSnapshot(ws, findings);
    } catch (err) {
      if (!(err instanceof WorkflowError) || err.code !== 'SOURCE_CHANGED') throw err;
      sourceChanged = true;
    }

    const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) bySeverity[f.severity] += 1;
    const fixList = [...current.values()];

    const bundle = session.currentDeliveryId ? await this.repo.getBundle(tenantId, session.currentDeliveryId) : null;
    const { reportOnly, dependencies } = await this.reportOnly(tenantId, session.projectId, findings);

    return {
      id: session.id,
      projectId: session.projectId,
      projectName: project?.name ?? 'Project',
      isGithubProject: project?.source === 'github',
      stage: session.stage,
      createdAt: session.createdAt,
      approvedAt: session.approvedAt,
      approvedBy: await this.repo.userEmail(session.approvedBy),
      sourceChanged,
      counts: {
        findings: findings.length,
        bySeverity,
        fixed: fixList.filter((f) => f.outcome === 'fix').length,
        unfixed: fixList.filter((f) => f.outcome === 'no_safe_fix').length,
        regenerated: fixList.filter((f) => f.attempt > 1).length,
      },
      findings: findings.map((f) => this.findingView(f, current.get(f.findingId), snapshot)),
      delivery: bundle
        ? {
            id: bundle.id,
            createdAt: bundle.createdAt,
            outdated: session.stage !== 'delivered',
            files: bundle.filesChanged.map((c) => c.path),
          }
        : null,
      reportOnly,
      dependencies,
    };
  }

  /**
   * The project's open scan findings that this page does not fix: every code and secret finding not
   * already one of the fixable findings above (same file, a line inside it, same CWE), and a count of
   * vulnerable libraries.
   */
  private async reportOnly(
    tenantId: string,
    projectId: string,
    fixable: readonly FindingRecord[]
  ): Promise<{ reportOnly: ReportOnlyFinding[]; dependencies: SessionView['dependencies'] }> {
    const status = [...OPEN_STATUSES];
    const [sast, secrets, libraries] = await Promise.all([
      listFindings(tenantId, { projectId, kind: 'sast', status, limit: 500 }),
      listFindings(tenantId, { projectId, kind: 'secret', status, limit: 200 }),
      listFindings(tenantId, { projectId, kind: 'dependency', status, limit: 1000 }),
    ]);

    const covered = (f: StoredFinding) =>
      fixable.some(
        (r) =>
          r.file === f.occurrence?.path &&
          f.occurrence.startLine >= r.lineStart &&
          f.occurrence.startLine <= r.lineEnd &&
          f.cwe.some((cwe) => r.cweId === `CWE-${cwe}`)
      );

    const reportOnly = [...sast, ...secrets]
      .filter((f) => f.occurrence && !covered(f))
      .map((f) => ({
        id: f.id,
        kind: f.kind as ReportOnlyFinding['kind'],
        ruleId: f.ruleId,
        title: f.title,
        message: f.message,
        remediation: f.remediation,
        severity: f.severity,
        cwe: f.cwe,
        file: f.occurrence!.path,
        line: f.occurrence!.startLine,
        snippet: f.occurrence!.snippet,
      }));

    const bySeverity: Record<string, number> = {};
    for (const f of libraries) bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
    return { reportOnly, dependencies: { total: libraries.length, bySeverity } };
  }

  /** Search the session's project for a vulnerability: real findings only, each checked against the file now. */
  async search(tenantId: string, sessionId: string, text: string, limit?: number): Promise<SearchResponse> {
    const session = await this.session(tenantId, sessionId);
    return searchSession(this.repo, session, text, { limit });
  }

  /**
   * Fix every finding of the chosen severities, then retest them together (fixAll.ts). Answers at once
   * with a job to follow; the work runs outside the request, in short tenant transactions.
   */
  async startFixAll(
    tenantId: string,
    userId: string,
    sessionId: string,
    severities: readonly FixAllSeverity[],
    options?: Readonly<Record<string, string>>,
    only?: readonly string[]
  ): Promise<FixAllJobView> {
    const session = await this.session(tenantId, sessionId);
    const projectId = session.projectId;
    const runtime = await this.runtimeFor(tenantId, projectId);
    // The tester's own request, replayed for the finding a reported issue was tied to.
    const issues = await q<{ id: string; title: string; request_text: string | null; linked_findings: string[] }>(
      `SELECT id, title, request_text, linked_findings FROM reported_issues WHERE tenant_id = $1 AND project_id = $2`,
      [tenantId, projectId]
    );
    const job = fixAllJobs.start({ tenantId, userId, sessionId: session.id });
    const inTenant = <T>(fn: () => Promise<T>) => withTenant(tenantId, userId, fn);

    void (async () => {
      const files = new ProjectWorkspace(tenantId, projectId).readSources();
      const candidates = await inTenant(() => scanCandidates(tenantId, projectId));
      const evidenceChecks: Record<string, ProjectCheck[]> = {};
      for (const issue of issues) {
        for (const findingId of issue.linked_findings ?? []) {
          const key = candidates.find((c) => c.ref.id === findingId)?.evidence.configKey;
          const expect = key ? checksForKey(key, files)[0]?.expect ?? null : null;
          const check = evidenceCheck({ id: issue.id, title: issue.title, request: issue.request_text }, expect);
          if (check) (evidenceChecks[findingId] ??= []).push(check);
        }
      }
      const result = await fixAll({ tenantId, projectId, severities, options, jobId: job.id, evidenceChecks, only }, { inTenant, runtime, progress: job.progress });
      await inTenant(async () => {
        await recordReportOutcomes(tenantId, job.id, issues, result);
        await writeAudit({
          tenantId,
          actorUserId: userId,
          action: 'remediation.fix_all',
          resourceType: 'remediation_session',
          resourceId: session.id,
          metadata: { jobId: job.id, severities, counts: result.counts, fixSet: result.fixSet?.id ?? null },
        });
      });
      job.finish(result);
    })().catch((error) => {
      const message = error instanceof WorkflowError ? error.message : 'Fix all could not be completed because of a server error.';
      if (!(error instanceof WorkflowError)) console.warn(`remediation: fix-all ${job.id} failed: ${(error as Error).message}`);
      job.fail(message);
    });
    return fixAllJobs.get(tenantId, userId, job.id)!;
  }

  /**
   * Retest a reported issue on the application as uploaded, without fixing it (reportRetest.ts).
   * Answers at once with a job to follow: starting the application takes tens of seconds.
   */
  async startRetest(tenantId: string, userId: string, issue: ReportedIssue): Promise<RetestJobView> {
    if (!issue.sessionId) throw new WorkflowError(409, 'NO_ANALYSIS', 'The analysis this issue was reported against is gone. Analyze the project again.');
    if (!issue.linkedFindings.length) throw new WorkflowError(409, 'NOT_LOCATED', 'Find this issue in the code first, so SPECTRA knows what to retest.');
    const session = await this.session(tenantId, issue.sessionId);
    const projectId = session.projectId;
    const ws = new ProjectWorkspace(tenantId, projectId);
    if (!ws.hasSource()) throw new WorkflowError(400, 'NO_SOURCE', "This project's files were removed, so it cannot be run. Upload it again.");
    const runtime = await this.runtimeFor(tenantId, projectId);
    const job = retestJobs.start({ tenantId, userId, sessionId: session.id });
    const inTenant = <T>(fn: () => Promise<T>) => withTenant(tenantId, userId, fn);

    void (async () => {
      const files = ws.readSources();
      const candidates = await inTenant(() => scanCandidates(tenantId, projectId));
      const checks = retestChecksFor(issue, candidates, files);
      job.progress({ step: 'retest', detail: 'Running the application as uploaded and asking it the retest checks.', done: 0, total: 1 });
      const result = await retestReport({ checks, files, jobId: job.id }, runtime);
      await inTenant(async () => {
        await recordRetest(tenantId, issue.id, job.id, result);
        await writeAudit({
          tenantId,
          actorUserId: userId,
          action: 'remediation.report_retest',
          resourceType: 'reported_issue',
          resourceId: issue.id,
          metadata: { jobId: job.id, verdict: result.verdict, checks: result.results.length },
        });
      });
      job.finish(result);
    })().catch((error) => {
      const message = error instanceof WorkflowError ? error.message : 'The retest could not be completed because of a server error.';
      if (!(error instanceof WorkflowError)) console.warn(`remediation: retest ${job.id} failed: ${(error as Error).message}`);
      job.fail(message);
    });
    return retestJobs.get(tenantId, userId, job.id)!;
  }

  /** A fix set's archive, for the session's project. */
  async fixSetArchive(tenantId: string, sessionId: string, setId: string): Promise<DownloadTarget> {
    const session = await this.session(tenantId, sessionId);
    const dir = fixSetDir(tenantId, session.projectId, setId);
    const file = dir ? path.join(dir, `${setId}.zip`) : null;
    if (!file || !fs.existsSync(file)) throw new WorkflowError(404, 'FIX_SET_NOT_FOUND', 'That set of fixed files is not here (it may have been removed when the project\'s space was freed).');
    return { absolutePath: file, filename: `${setId}.zip`, contentType: 'application/zip' };
  }

  /** Find a reported issue (an audit's finding, with its evidence) in the analysed code. */
  async locateReport(tenantId: string, issue: ReportedIssue): Promise<LocateResult> {
    if (!issue.sessionId) {
      throw new WorkflowError(409, 'NO_ANALYSIS', 'The analysis this issue was reported against is gone. Analyze the project again, then find it in the code.');
    }
    const session = await this.session(tenantId, issue.sessionId);
    return locateIssue(this.repo, session, issue);
  }

  /**
   * Start fixing one vulnerability and proving it. Answers as soon as the job is accepted: the work
   * runs outside this request, in short transactions of its own, because building and testing an
   * application takes minutes and this request's transaction must not be held open for that.
   */
  async startFix(tenantId: string, userId: string, sessionId: string, target: FixTarget, options?: Readonly<Record<string, string>>): Promise<FixJobView> {
    const session = await this.session(tenantId, sessionId);
    const { id, reporter } = fixJobs.start({ tenantId, userId, sessionId: session.id, target });
    const runner = new FixJobRunner(this.repo, (fn) => withTenant(tenantId, userId, fn), await this.runtimeFor(tenantId, session.projectId));

    // Deliberately not awaited: the console follows the job through GET /remediation/fix-jobs/:id.
    void runner
      .run({ tenantId, sessionId: session.id, target, jobId: id, options }, reporter)
      .then(async (result) => {
        fixJobs.finish(id, result);
        await withTenant(tenantId, userId, () =>
          writeAudit({
            tenantId,
            actorUserId: userId,
            action: result.verdict === 'proven' ? 'remediation.fix_proven' : 'remediation.fix_not_proven',
            resourceType: 'remediation_session',
            resourceId: session.id,
            metadata: { jobId: id, target, file: result.file, strategyId: result.proposal?.strategyId ?? null, attempts: result.attempts.length },
          })
        ).catch(() => undefined);
      })
      .catch((error) => {
        const message = error instanceof WorkflowError ? error.message : 'The fix could not be completed because of a server error.';
        if (!(error instanceof WorkflowError)) console.warn(`remediation: fix job ${id} failed: ${(error as Error).message}`);
        fixJobs.fail(id, message);
      });

    return fixJobs.get(tenantId, userId, id)!;
  }

  /**
   * The container runs for a project, when this computer can do them: a container engine that is
   * ready, and a project whose stack is recognised. Otherwise null, and the job records that those
   * checks did not run and why, rather than counting them as passed.
   */
  private async runtimeFor(tenantId: string, projectId: string): Promise<RuntimeVerifier | null> {
    // A classic ASP.NET application runs only on Windows and IIS: under IIS Express on this
    // computer, when an owner or admin allowed that for the project. Otherwise its retest says why
    // it did not run. SPECTRA_HOST_RUN=off switches this off (the tests do).
    if ((process.env.SPECTRA_HOST_RUN ?? '').toLowerCase() !== 'off') {
      const ws = new ProjectWorkspace(tenantId, projectId);
      if (ws.hasSource() && frameworkWebApp(ws.readSources())) {
        const notRun = (detail: string): RuntimeVerifier => ({
          verify: async () => [{ check: 'app-answers', status: 'not_run', detail }],
          probe: async () => ({ ran: false, detail, results: [] }),
        });
        if (!(await hostRunSetting(tenantId, projectId)).allowed) {
          return notRun('This is a Windows application (.NET Framework), and running it on this computer is off for this project. An owner or admin can allow it under the project, and the fix will then be retested on the running application.');
        }
        const tools = await findIisTools();
        if (!tools.iisExpress) return notRun(`This Windows application could not be run here: ${tools.missing.join(' ')}`);
        return new IisExpressVerifier(path.join(getArtifactsDir(), tenantId, projectId, 'src'), tools);
      }
    }
    // Building and running a project is minutes of work and needs an engine, so it can be switched
    // off: the tests do that, and a deployment without containers sets it too. The checks then
    // report that they did not run, with the reason.
    if ((process.env.SPECTRA_CONTAINERS ?? '').toLowerCase() === 'off') return null;
    try {
      const engine = await detectEngine();
      if (!engine?.ready) return null;
      const profile = detectRunProfile(new ProjectWorkspace(tenantId, projectId).readSources());
      return profile ? new ContainerRuntimeVerifier(engine, profile) : null;
    } catch {
      return null;
    }
  }

  /** One catalogue entry in full: what it is, how it happens, how to mitigate it. */
  async catalogueEntry(cweId: number): Promise<CatalogueEntryRow> {
    const [entry] = await getEntries([cweId]);
    if (!entry) throw new WorkflowError(404, 'CATALOGUE_ENTRY_NOT_FOUND', `CWE-${cweId} is not in the vulnerability catalogue.`);
    return entry;
  }

  /** Human-in-the-loop gate between review and fix generation. */
  async approve(tenantId: string, userId: string, sessionId: string): Promise<SessionView> {
    const session = await this.session(tenantId, sessionId);
    this.assertStage(session, 'approve');
    await this.repo.approve(session.id, userId);
    await this.audit(tenantId, userId, 'remediation.approved', session.id, {
      findings: (await this.repo.listFindings(session.id)).length,
    });
    return this.view(tenantId, session.id);
  }

  /** Stage 3: one proposal per finding. Nothing is written to disk. */
  async generate(tenantId: string, userId: string, sessionId: string): Promise<{ session: SessionView; changeSet: ChangeSet }> {
    const session = await this.session(tenantId, sessionId);
    this.assertStage(session, 'generate');
    const ws = new ProjectWorkspace(tenantId, session.projectId);
    const saved = await this.fixes.generateAll(session, ws);
    await this.audit(tenantId, userId, 'remediation.fixes_generated', session.id, {
      fixed: saved.filter((f) => f.outcome === 'fix').length,
      unfixed: saved.filter((f) => f.outcome === 'no_safe_fix').length,
    });
    const updated = await this.session(tenantId, sessionId);
    return { session: await this.view(tenantId, sessionId), changeSet: await buildChangeSet(this.repo, updated, ws) };
  }

  /** Stage 4: proposed changes per file. */
  async changes(tenantId: string, sessionId: string): Promise<ChangeSet> {
    const session = await this.session(tenantId, sessionId);
    this.assertStage(session, 'changes');
    return buildChangeSet(this.repo, session, new ProjectWorkspace(tenantId, session.projectId));
  }

  /** Stage 6: an alternative for one finding only. */
  async regenerate(
    tenantId: string,
    userId: string,
    sessionId: string,
    findingId: string,
    feedback: string | null
  ): Promise<{ result: RegenerateResult; session: SessionView; changeSet: ChangeSet }> {
    const session = await this.session(tenantId, sessionId);
    this.assertStage(session, 'regenerate');
    const ws = new ProjectWorkspace(tenantId, session.projectId);
    const result = await this.fixes.regenerate(session, ws, findingId, feedback);
    await this.audit(tenantId, userId, 'remediation.fix_regenerated', session.id, {
      findingId,
      exhausted: result.exhausted,
      strategyId: result.fix?.strategyId ?? null,
      attempt: result.fix?.attempt ?? null,
      withFeedback: Boolean(feedback),
    });
    const updated = await this.session(tenantId, sessionId);
    return { result, session: await this.view(tenantId, sessionId), changeSet: await buildChangeSet(this.repo, updated, ws) };
  }

  /** Stage 5: write the fixed files as a separate set. Requires explicit confirmation. */
  async deliver(tenantId: string, userId: string, sessionId: string, confirm: unknown): Promise<{ delivery: DeliveryResult; session: SessionView }> {
    if (confirm !== true) {
      throw new WorkflowError(400, 'CONFIRMATION_REQUIRED', 'Confirm that you reviewed the proposed changes before delivering them.');
    }
    const session = await this.session(tenantId, sessionId);
    this.assertStage(session, 'deliver');
    const project = await this.repo.getProject(tenantId, session.projectId);
    if (!project) throw new WorkflowError(404, 'PROJECT_NOT_FOUND', 'Project not found.');

    const delivery = await deliverFixes(this.repo, session, project, new ProjectWorkspace(tenantId, session.projectId));
    await this.audit(tenantId, userId, 'remediation.delivered', session.id, {
      deliveryId: delivery.deliveryId,
      files: delivery.files.length,
      originalsVerified: delivery.originalsVerified,
    });
    return { delivery, session: await this.view(tenantId, sessionId) };
  }

  /** One fixed file from a delivery; the path must be listed in that delivery. */
  async deliveryFile(tenantId: string, userId: string, deliveryId: string, requested: string): Promise<DownloadTarget> {
    const bundle = await this.bundle(tenantId, deliveryId);
    const rel = safeRelativePath(requested);
    if (!rel || !bundle.filesChanged.some((f) => f.path === rel)) {
      throw new WorkflowError(404, 'FILE_NOT_IN_DELIVERY', 'That file is not part of this delivery.');
    }
    const abs = new ProjectWorkspace(tenantId, bundle.projectId).fixedFilePath(deliveryId, rel);
    if (!abs) throw new WorkflowError(404, 'ARTIFACT_MISSING', 'The fixed file is missing from storage.');
    await this.audit(tenantId, userId, 'remediation.downloaded', deliveryId, { part: 'file', path: rel });
    return { absolutePath: abs, filename: path.posix.basename(rel), contentType: 'application/octet-stream' };
  }

  async deliveryArtifact(tenantId: string, userId: string, deliveryId: string, part: 'archive' | 'changelog'): Promise<DownloadTarget> {
    const bundle = await this.bundle(tenantId, deliveryId);
    const name = part === 'archive' ? ARCHIVE_NAME : CHANGELOG_NAME;
    const abs = new ProjectWorkspace(tenantId, bundle.projectId).deliveryArtifactPath(deliveryId, name);
    if (!abs) throw new WorkflowError(404, 'ARTIFACT_MISSING', 'This delivery artifact is missing from storage.');
    await this.audit(tenantId, userId, 'remediation.downloaded', deliveryId, { part });
    return {
      absolutePath: abs,
      filename: name,
      contentType: part === 'archive' ? 'application/zip' : 'text/markdown; charset=utf-8',
    };
  }

  private findingView(f: FindingRecord, fix: FixRecord | undefined, snapshot: ReturnType<typeof loadSnapshot> | null): FindingView {
    const content = snapshot?.files[f.file];
    const index = content !== undefined ? new LineIndex(content) : null;

    let codeWindow: CodeWindow | null = null;
    if (index) {
      const startLine = Math.max(1, f.lineStart - CONTEXT_LINES);
      const endLine = Math.min(index.lineCount, f.lineEnd + CONTEXT_LINES);
      const windowLines: string[] = [];
      for (let l = startLine; l <= endLine; l++) windowLines.push(index.lineText(l));
      codeWindow = { startLine, lines: windowLines, flaggedStart: f.lineStart, flaggedEnd: f.lineEnd };
    }

    return {
      id: f.findingId,
      file: f.file,
      language: f.language,
      lineStart: f.lineStart,
      lineEnd: f.lineEnd,
      name: f.name,
      attackType: f.attackType,
      severity: f.severity,
      cweId: f.cweId,
      explanation: f.explanation,
      ruleIds: f.ruleIds,
      sink: f.sinkLine && index ? { line: f.sinkLine, text: index.lineText(f.sinkLine).trim() } : null,
      codeWindow,
      fix: fix
        ? {
            outcome: fix.outcome,
            strategyId: fix.strategyId,
            strategyTitle: fix.strategyTitle,
            attempt: fix.attempt,
            summary: fix.summary,
            whySafer: fix.whySafer,
            feedback: fix.feedback,
            alternativesLeft: snapshot ? this.fixes.alternativesLeft(f, snapshot, fix) : 0,
          }
        : null,
    };
  }

  private async session(tenantId: string, sessionId: string): Promise<SessionRecord> {
    const session = await this.repo.getSession(tenantId, sessionId);
    if (!session) throw new WorkflowError(404, 'SESSION_NOT_FOUND', 'Remediation session not found.');
    return session;
  }

  private async bundle(tenantId: string, deliveryId: string) {
    const bundle = await this.repo.getBundle(tenantId, deliveryId);
    if (!bundle) throw new WorkflowError(404, 'DELIVERY_NOT_FOUND', 'Delivery not found.');
    if (new Date(bundle.expiresAt).getTime() < Date.now()) {
      throw new WorkflowError(410, 'DELIVERY_EXPIRED', 'This delivery has expired. Deliver the fixes again.');
    }
    return bundle;
  }

  private assertStage(session: SessionRecord, action: Action): void {
    if (ALLOWED[action].includes(session.stage)) return;
    if (action === 'generate' && session.stage === 'analyzed') {
      throw new WorkflowError(409, 'NOT_APPROVED', 'Review and approve the findings before fixes are generated.');
    }
    throw new WorkflowError(409, 'INVALID_STAGE', `Cannot ${action} while the session is at the "${session.stage}" stage.`);
  }

  private async audit(tenantId: string, userId: string, action: string, resourceId: string, metadata: Record<string, unknown>) {
    await writeAudit({ tenantId, actorUserId: userId, action, resourceType: 'remediation_session', resourceId, metadata });
  }
}

/**
 * Fix one vulnerability, then prove it (Remediate search, 4 Oct 2026).
 *
 * The person picks a finding from the search and asks for it to be fixed. This tries SPECTRA's fix
 * patterns for that kind, one at a time, and keeps the first one that passes every check that could
 * run: the fix engine's guards, the static proof (the weakness is gone, nothing new appeared, the
 * file still parses), and, when a container engine is there and the project's run profile is
 * confirmed, the application built, its own tests, and its own checks before and after the change.
 *
 * If a pattern fails a check, the next pattern is tried. Every pattern edits only the flagged
 * statement or setting, so the application's architecture is never reshaped. If none passes, the
 * answer is "no proven fix", with what each attempt failed on. Nothing is ever called fixed on the
 * strength of a pattern having been applied.
 *
 * The work runs outside the request, in short tenant transactions of its own, because building and
 * testing an application takes minutes and a database transaction must not be held open for that.
 */
import { nanoid } from 'nanoid';
import {
  composeFile,
  createDefaultRegistry,
  filePatch,
  ScopedFixEngine,
  type FixContext,
  type FixProposal,
  type ScopedProposal,
} from '@aisecurity/fix-adapters';
import { WorkflowError } from './errors';
import { configTarget } from './configTarget';
import { fixContext, loadSnapshot, proposalOf, verifyComposition } from './fixService';
import { proofBaseline, proveStatically, type ProofCheck, type ProofTarget } from './fixProof';
import { locateFixable, locateScanFinding, type LocationCheck } from './search/locate';
import { scanCandidates } from './search/candidates';
import type { RemediationRepository, FindingRecord, NewFix } from './repository';
import { ProjectWorkspace, sha256 } from './workspace';
import type { CheckOutcome, ProjectCheck, RuntimeEvidence } from '../../verification/runtimeCheck';
import { approachesFor, isMissingKey } from './missingTargets';

export type FixTarget = { kind: 'remediation' | 'scan'; id: string };

export interface AttemptEvidence {
  attempt: number;
  strategyId: string;
  strategyTitle: string;
  verdict: 'proven' | 'failed';
  checks: Array<ProofCheck | RuntimeEvidence>;
}

export interface FixProposalRecord {
  file: string;
  sourceSha256: string;
  strategyId: string;
  strategyTitle: string;
  summary: string;
  whySafer: string;
  diff: string;
  edits: FixProposal['edits'];
  helpers: FixProposal['helpers'];
  /** Files the fix adds beside the edited one (project-relative paths), such as an error page. */
  added?: Array<{ path: string; content: string }>;
}

export interface FixJobResult {
  verdict: 'proven' | 'no_proven_fix';
  target: FixTarget;
  file: string | null;
  location: LocationCheck | null;
  attempts: AttemptEvidence[];
  proposal: FixProposalRecord | null;
  /** Why no fix was proven, in plain words, when that is the answer. */
  reason: string | null;
}

/**
 * The application built, tested and run, before and after the change. Supplied by the caller so the
 * job can be tested without a container engine, and so a machine without one simply has none.
 */
export interface RuntimeVerifier {
  verify(input: {
    files: Readonly<Record<string, string>>;
    file: string;
    fixed: string;
    jobId: string;
    /** Every file the change writes, when it is more than `file`: other edited files, added files. */
    changes?: Readonly<Record<string, string>>;
    /** Checks for this change beyond the project's own, run before and after (an audit's retest). */
    checks?: ProjectCheck[];
  }): Promise<RuntimeEvidence[]>;
  /**
   * Run the application as uploaded, once, and ask it `checks`: is a reported problem there now?
   * Optional: a verifier that cannot do this leaves it out, and the retest says it was not run.
   */
  probe?(input: { files: Readonly<Record<string, string>>; checks: ProjectCheck[]; jobId: string }): Promise<RuntimeProbe>;
}

export interface RuntimeProbe {
  /** False when the application could not be started; `detail` says why. */
  ran: boolean;
  detail: string;
  results: CheckOutcome[];
}

/** Project-relative paths for the files a proposal adds, leaving out any that already exist. */
export function addedFiles(file: string, proposal: Pick<FixProposal, 'files'>, files: Readonly<Record<string, string>>): Record<string, string> {
  const dir = file.includes('/') ? file.slice(0, file.lastIndexOf('/') + 1) : '';
  const out: Record<string, string> = {};
  for (const f of proposal.files ?? []) {
    const path = `${dir}${f.path}`;
    // An existing file is the person's own: it is used as it is, never replaced.
    if (!Object.keys(files).some((p) => p.toLowerCase() === path.toLowerCase())) out[path] = f.content;
  }
  return out;
}

export type JobStep = 'locate' | 'propose' | 'prove' | 'runtime' | 'save';

export interface JobReporter {
  step(step: JobStep, detail: string): void;
  attempt(evidence: AttemptEvidence): void;
}

const NO_REPORTER: JobReporter = { step: () => undefined, attempt: () => undefined };

interface ResolvedTarget {
  file: string;
  content: string;
  location: LocationCheck;
  proofTarget: ProofTarget;
  /** The fix engine's view of the code to change. */
  context: FixContext;
  /** Set when the target is one of the session's own findings, so the fix is saved as one. */
  record: FindingRecord | null;
  /** Fixes already accepted for other findings in the same file, so a new one composes with them. */
  others: ScopedProposal[];
}

/** Runs the fix loop. Database work goes through `inTenant`, one short transaction at a time. */
export class FixJobRunner {
  constructor(
    private readonly repo: RemediationRepository,
    private readonly inTenant: <T>(fn: () => Promise<T>) => Promise<T>,
    private readonly runtime: RuntimeVerifier | null = null,
    private readonly engine: ScopedFixEngine = new ScopedFixEngine(createDefaultRegistry())
  ) {}

  async run(
    input: {
      tenantId: string;
      sessionId: string;
      target: FixTarget;
      jobId: string;
      /** Choices for fixes that need one (CORS origins, the Content-Security-Policy). */
      options?: Readonly<Record<string, string>>;
      /** Retest checks for this finding (an audit's request), run before and after with the project's own. */
      checks?: ProjectCheck[];
    },
    report: JobReporter = NO_REPORTER
  ): Promise<FixJobResult> {
    report.step('locate', 'Finding the vulnerability in the code as it is now.');
    const session = await this.inTenant(() => this.repo.getSession(input.tenantId, input.sessionId));
    if (!session) throw new WorkflowError(404, 'SESSION_NOT_FOUND', 'Remediation session not found.');

    const ws = new ProjectWorkspace(input.tenantId, session.projectId);
    const files = ws.readSources();
    const targets = await this.resolve(input.tenantId, session.id, session.projectId, input.target, ws, files, input.options);
    const first = targets[0];

    if (first.location.status === 'changed' || first.location.status === 'file_missing') {
      return { verdict: 'no_proven_fix', target: input.target, file: first.file, location: first.location, attempts: [], proposal: null, reason: `${first.location.detail} Nothing was changed.` };
    }

    const baseline = proofBaseline(files);
    const attempts: AttemptEvidence[] = [];
    const tried = new Set<string>();
    const refusals: string[] = [];
    let attempt = 0;

    // One approach at a time (where the fix goes), and within it one pattern at a time, in the
    // engine's order: least behaviour change first. A later approach is tried only when every pattern
    // of the earlier ones failed a check.
    for (const target of targets) {
      for (;;) {
        report.step('propose', `Trying fix pattern ${attempt + 1}${targets.length > 1 ? ` in ${target.file}` : ''}.`);
        const file = { file: target.file, language: target.context.language };
        const proposed = this.engine.propose(target.context, {
          exclude: tried,
          verify: (p) => verifyComposition(file, target.content, [...target.others, { findingId: input.target.id, scope: target.context.scope, proposal: p }]),
        });
        if (proposed.kind !== 'fix') {
          if (!attempts.length) refusals.push(proposed.reason);
          break;
        }

        attempt += 1;
        const proposal = proposed.proposal;
        tried.add(proposal.strategyId);
        for (const rejected of proposed.rejected) tried.add(rejected.strategyId);

        const composed = composeFile({ language: target.context.language, original: target.content, proposals: [...target.others, { findingId: input.target.id, scope: target.context.scope, proposal }] });
        if (!composed.ok) {
          attempts.push({ attempt, strategyId: proposal.strategyId, strategyTitle: proposal.strategyTitle, verdict: 'failed', checks: [{ check: 'guards', status: 'failed', detail: `The change could not be combined with the other fixes in this file: ${composed.reason}` }] });
          report.attempt(attempts[attempts.length - 1]);
          continue;
        }
        const added = addedFiles(target.file, proposal, files);
        const changes = { [target.file]: composed.fixed, ...added };

        report.step('prove', `Checking that ${proposal.strategyTitle.toLowerCase()} closes the weakness and opens nothing else.`);
        const guards = verifyComposition(file, target.content, [...target.others, { findingId: input.target.id, scope: target.context.scope, proposal }]);
        const proof = await proveStatically({ files, baseline, file: target.file, fixed: composed.fixed, target: target.proofTarget, guards, changes });
        const checks: Array<ProofCheck | RuntimeEvidence> = [...proof.checks];

        if (proof.passed && this.runtime) {
          report.step('runtime', 'Running the application before and after the change, and checking what it answers.');
          try {
            checks.push(...(await this.runtime.verify({ files, file: target.file, fixed: composed.fixed, jobId: input.jobId, changes, checks: input.checks })));
          } catch (error) {
            checks.push({ check: 'app-answers', status: 'not_run', detail: `The application could not be run: ${error instanceof Error ? error.message : String(error)}` });
          }
        } else if (proof.passed) {
          checks.push({ check: 'app-answers', status: 'not_run', detail: 'No way to run this application is set up on this machine, so it was not built, tested or run.' });
        }

        const failed = checks.some((c) => c.status === 'failed');
        const evidence: AttemptEvidence = { attempt, strategyId: proposal.strategyId, strategyTitle: proposal.strategyTitle, verdict: failed ? 'failed' : 'proven', checks };
        attempts.push(evidence);
        report.attempt(evidence);
        if (failed) continue;

        report.step('save', 'Keeping the proven fix.');
        const record: FixProposalRecord = {
          file: target.file,
          sourceSha256: sha256(target.content),
          strategyId: proposal.strategyId,
          strategyTitle: proposal.strategyTitle,
          summary: proposal.summary,
          whySafer: proposal.whySafer,
          diff: [filePatch(target.file, target.content, composed.fixed).unified, ...Object.entries(added).map(([p, c]) => filePatch(p, '', c).unified)].join('\n'),
          edits: proposal.edits,
          helpers: proposal.helpers,
          ...(Object.keys(added).length ? { added: Object.entries(added).map(([path, content]) => ({ path, content })) } : {}),
        };
        if (target.record) await this.saveAsSessionFix(session.id, target.record, proposal, [...tried]);
        await this.inTenant(() => this.saveEvidence(input, session.id, attempts, record));
        return { verdict: 'proven', target: input.target, file: target.file, location: target.location, attempts, proposal: record, reason: null };
      }
    }

    const reason = attempts.length
      ? `No other fix pattern passed every check. ${attempts.map((a) => `${a.strategyId}: ${failedDetail(a)}`).join(' ')}`
      : refusals.join(' ') || 'No fix pattern applies here.';
    return { verdict: 'no_proven_fix', target: input.target, file: first.file, location: first.location, attempts, proposal: null, reason };
  }

  /**
   * What is being fixed: one of the session's findings, or a scan finding such as a setting. A
   * missing protection can be fixed in more than one place; those places come back in the order
   * they are tried.
   */
  private async resolve(
    tenantId: string,
    sessionId: string,
    projectId: string,
    target: FixTarget,
    ws: ProjectWorkspace,
    files: Readonly<Record<string, string>>,
    options?: Readonly<Record<string, string>>
  ): Promise<ResolvedTarget[]> {
    if (target.kind === 'remediation') {
      const findings = await this.inTenant(() => this.repo.listFindings(sessionId));
      const finding = findings.find((f) => f.findingId === target.id);
      if (!finding) throw new WorkflowError(404, 'FINDING_NOT_FOUND', 'That finding is not part of this session.');
      const location = locateFixable(ws, finding);
      const snapshot = location.status === 'verified' ? loadSnapshot(ws, findings.filter((f) => f.file === finding.file)) : { files: { ...files }, facts: { npmDependencies: new Set<string>() } };
      const current = await this.inTenant(() => this.repo.currentFixes(sessionId));
      const others: ScopedProposal[] = findings
        .filter((o) => o.file === finding.file && o.findingId !== finding.findingId)
        .flatMap((o) => {
          const fix = current.get(o.findingId);
          return fix?.outcome === 'fix' ? [{ findingId: o.findingId, scope: { start: o.scopeStart, end: o.scopeEnd, startLine: o.lineStart, endLine: o.lineEnd }, proposal: proposalOf(fix) }] : [];
        });
      return [
        {
          file: finding.file,
          content: snapshot.files[finding.file],
          location,
          proofTarget: { kind: 'code', vulnClass: finding.vulnClass, cwe: [Number(finding.cweId.replace(/\D/g, '')) || 0], startLine: finding.lineStart, endLine: finding.lineEnd },
          context: fixContext(finding, snapshot),
          record: finding,
          others,
        },
      ];
    }

    const candidates = await this.inTenant(() => scanCandidates(tenantId, projectId));
    const found = candidates.find((c) => c.ref.id === target.id);
    if (!found) throw new WorkflowError(404, 'FINDING_NOT_FOUND', 'That finding is not open on this project.');
    if (!found.evidence.file || files[found.evidence.file] === undefined) {
      throw new WorkflowError(409, 'FILE_MISSING', `${found.evidence.file ?? 'The file'} is not in the uploaded source.`);
    }
    const location = locateScanFinding(ws, found.evidence);
    const key = found.evidence.configKey;
    if (!key) throw new WorkflowError(422, 'NO_FIX_PATTERN', `There is no automatic fix pattern for ${found.ruleIds[0]} yet. The guide says how to fix it by hand.`);
    const proofTarget: ProofTarget = { kind: 'config', key, cwe: found.cwe };
    if (isMissingKey(key)) {
      const { approaches, reason } = approachesFor(key, found.evidence.file, files, options);
      if (!approaches.length) throw new WorkflowError(422, 'NO_FIX_PATTERN', reason ?? `There is no fix pattern for ${key}.`);
      return approaches.map((a) => ({ file: a.file, content: a.content, location, proofTarget, context: a.context, record: null, others: [] }));
    }
    const content = files[found.evidence.file];
    const config = configTarget(found.evidence.file, content, key, location.line ?? found.evidence.line);
    if (!config.ok) throw new WorkflowError(422, 'NO_FIX_PATTERN', config.reason);
    return [{ file: found.evidence.file, content, location, proofTarget, context: config.context, record: null, others: [] }];
  }

  /** A fix for one of the session's findings is saved the way the existing review and delivery read it. */
  private async saveAsSessionFix(sessionId: string, finding: FindingRecord, proposal: FixProposal, tried: string[]): Promise<void> {
    const history = await this.inTenant(() => this.repo.fixHistory(sessionId, finding.findingId));
    const fix: NewFix = {
      findingId: finding.findingId,
      attempt: (history[history.length - 1]?.attempt ?? 0) + 1,
      outcome: 'fix',
      strategyId: proposal.strategyId,
      strategyTitle: proposal.strategyTitle,
      edits: proposal.edits,
      helpers: proposal.helpers,
      tried,
      summary: proposal.summary,
      whySafer: proposal.whySafer,
      remediationClass: proposal.remediationClass,
      compatRisk: proposal.compatRisk,
      controlIntroduced: proposal.controlIntroduced,
      validation: proposal.validation,
      feedback: null,
    };
    await this.inTenant(async () => {
      await this.repo.saveFixes(sessionId, [fix]);
      // The review and delivery screens read a session at this stage; analysis itself is untouched.
      await this.repo.setStage(sessionId, 'proposed');
    });
  }

  private async saveEvidence(input: { tenantId: string; jobId: string; target: FixTarget }, sessionId: string, attempts: readonly AttemptEvidence[], proposal: FixProposalRecord | null): Promise<void> {
    const { exec } = await import('../../db/client');
    for (const a of attempts) {
      await exec(
        `INSERT INTO remediation_fix_evidence (id, tenant_id, session_id, job_id, target_kind, target_id, attempt, strategy_id, verdict, checks, proposal, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,$12)`,
        [
          nanoid(),
          input.tenantId,
          sessionId,
          input.jobId,
          input.target.kind,
          input.target.id,
          a.attempt,
          a.strategyId,
          a.verdict,
          JSON.stringify(a.checks),
          JSON.stringify(a.verdict === 'proven' && proposal ? proposal : {}),
          new Date().toISOString(),
        ]
      );
    }
  }
}

function failedDetail(a: AttemptEvidence): string {
  return a.checks.find((c) => c.status === 'failed')?.detail ?? 'a check did not pass';
}

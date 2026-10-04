import {
  DEFAULT_COMPAT_RISK,
  DEFAULT_REMEDIATION_CLASS,
  ScopedFixEngine,
  composeFile,
  createDefaultRegistry,
  runGuards,
  type CodeScope,
  type FixContext,
  type FixProposal,
  type GuardVerdict,
  type ProjectFacts,
  type ScopedProposal,
} from '@aisecurity/fix-adapters';
import { WorkflowError } from './errors';
import { parseFeedback } from './feedbackPreferences';
import type { FindingRecord, FixRecord, NewFix, RemediationRepository, SessionRecord } from './repository';
import { sha256, type ProjectWorkspace } from './workspace';

export interface SourceSnapshot {
  files: Record<string, string>;
  facts: ProjectFacts;
}

export interface RegenerateResult {
  fix: FixRecord | null;
  /** True when no untried strategy produced a safe fix; the current fix is left in place. */
  exhausted: boolean;
  reason: string | null;
  /** Untried strategies that could still be offered next time. */
  alternativesLeft: number;
  /** What the feedback text was understood to ask for. */
  understood: string[];
}

/**
 * Reads the originals and proves they are the exact bytes that were analyzed,
 * so stored offsets still point at the right code.
 */
export function loadSnapshot(ws: ProjectWorkspace, findings: readonly FindingRecord[]): SourceSnapshot {
  const files = ws.readSources();
  for (const f of findings) {
    const content = files[f.file];
    if (content === undefined || sha256(content) !== f.sourceSha256) {
      throw new WorkflowError(
        409,
        'SOURCE_CHANGED',
        `${f.file} has changed since it was analyzed. Start a new analysis so the findings match the code.`
      );
    }
  }

  const deps = new Set<string>();
  for (const [p, content] of Object.entries(files)) {
    if (p !== 'package.json' && !p.endsWith('/package.json')) continue;
    try {
      const pkg = JSON.parse(content);
      for (const name of Object.keys({ ...pkg.dependencies, ...pkg.devDependencies, ...pkg.peerDependencies })) deps.add(name);
    } catch {
      /* an unreadable manifest just contributes nothing */
    }
  }
  return { files, facts: { npmDependencies: deps } };
}

export function scopeOf(f: FindingRecord): CodeScope {
  return { start: f.scopeStart, end: f.scopeEnd, startLine: f.lineStart, endLine: f.lineEnd };
}

export function fixContext(f: FindingRecord, snapshot: SourceSnapshot): FixContext {
  return {
    filePath: f.file,
    language: f.language,
    content: snapshot.files[f.file],
    scope: scopeOf(f),
    vulnClass: f.vulnClass,
    match: { start: f.matchStart, end: f.matchEnd },
    project: snapshot.facts,
  };
}

export function proposalOf(fix: FixRecord): FixProposal {
  return {
    strategyId: fix.strategyId ?? '',
    strategyTitle: fix.strategyTitle ?? '',
    edits: fix.edits,
    helpers: fix.helpers,
    summary: fix.summary,
    whySafer: fix.whySafer,
    // A fix recorded before it was classified is treated the conservative way, never as auto-applicable.
    remediationClass: fix.remediationClass ?? DEFAULT_REMEDIATION_CLASS,
    compatRisk: fix.compatRisk ?? DEFAULT_COMPAT_RISK,
    controlIntroduced: fix.controlIntroduced,
    validation: fix.validation,
  };
}

/**
 * Compose proposals for one file and run every guard against all of their scopes together.
 * Takes only the file and its language, so a caller that is fixing something other than one of the
 * session's findings (a configuration setting) can use the same checks.
 */
export function verifyComposition(f: Pick<FindingRecord, 'file' | 'language'>, content: string, proposals: readonly ScopedProposal[]): GuardVerdict {
  const composed = composeFile({ language: f.language, original: content, proposals });
  if (!composed.ok) return { ok: false, guard: 'compose', reason: composed.reason };
  return runGuards({
    filePath: f.file,
    language: f.language,
    original: content,
    fixed: composed.fixed,
    scopes: proposals.map((p) => p.scope),
    helperBlock: composed.helperBlock,
  });
}

const unique = (ids: readonly string[]) => [...new Set(ids.filter(Boolean))];

/** Generates and regenerates fixes; never writes source files. */
export class FixService {
  constructor(
    private readonly repo: RemediationRepository,
    private readonly engine: ScopedFixEngine = new ScopedFixEngine(createDefaultRegistry())
  ) {}

  /** One proposal per finding. Findings in the same file are checked together, so their fixes compose. */
  async generateAll(session: SessionRecord, ws: ProjectWorkspace): Promise<FixRecord[]> {
    const findings = await this.repo.listFindings(session.id);
    const snapshot = loadSnapshot(ws, findings);
    const acceptedByFile = new Map<string, ScopedProposal[]>();
    const fixes: NewFix[] = [];

    for (const f of findings) {
      const accepted = acceptedByFile.get(f.file) ?? [];
      const ctx = fixContext(f, snapshot);
      const result = this.engine.propose(ctx, {
        verify: (proposal) => verifyComposition(f, ctx.content, [...accepted, { findingId: f.findingId, scope: ctx.scope, proposal }]),
      });
      const rejectedIds = result.rejected.map((r) => r.strategyId);

      if (result.kind === 'fix') {
        accepted.push({ findingId: f.findingId, scope: ctx.scope, proposal: result.proposal });
        acceptedByFile.set(f.file, accepted);
        fixes.push(fixRecord(f, 1, result.proposal, [...rejectedIds, result.proposal.strategyId], null));
      } else {
        fixes.push(noFixRecord(f, 1, result.reason, rejectedIds, null));
      }
    }

    const saved = await this.repo.saveFixes(session.id, fixes);
    await this.repo.setStage(session.id, 'proposed');
    return saved;
  }

  /** An alternative for exactly one finding; every other finding's fix is left untouched. */
  async regenerate(session: SessionRecord, ws: ProjectWorkspace, findingId: string, feedback: string | null): Promise<RegenerateResult> {
    const findings = await this.repo.listFindings(session.id);
    const finding = findings.find((f) => f.findingId === findingId);
    if (!finding) throw new WorkflowError(404, 'FINDING_NOT_FOUND', 'That finding is not part of this session.');

    const snapshot = loadSnapshot(ws, findings.filter((f) => f.file === finding.file));
    const current = await this.repo.currentFixes(session.id);
    const history = await this.repo.fixHistory(session.id, findingId);
    const tried = new Set<string>(history.flatMap((h) => h.tried));
    const { preference, understood } = parseFeedback(feedback);

    const others: ScopedProposal[] = findings
      .filter((o) => o.file === finding.file && o.findingId !== findingId)
      .flatMap((o) => {
        const fix = current.get(o.findingId);
        return fix?.outcome === 'fix' ? [{ findingId: o.findingId, scope: scopeOf(o), proposal: proposalOf(fix) }] : [];
      });

    const ctx = fixContext(finding, snapshot);
    const result = this.engine.propose(ctx, {
      exclude: tried,
      preference,
      verify: (proposal) => verifyComposition(finding, ctx.content, [...others, { findingId, scope: ctx.scope, proposal }]),
    });

    if (result.kind === 'no_safe_fix') {
      return {
        fix: current.get(findingId) ?? null,
        exhausted: true,
        reason: tried.size
          ? 'No other safe alternative is left for this finding, so the current fix stays in place.'
          : result.reason,
        alternativesLeft: 0,
        understood,
      };
    }

    const attempt = (history[history.length - 1]?.attempt ?? 0) + 1;
    const nowTried = unique([...tried, ...result.rejected.map((r) => r.strategyId), result.proposal.strategyId]);
    const [saved] = await this.repo.saveFixes(session.id, [fixRecord(finding, attempt, result.proposal, nowTried, feedback)]);
    if (session.stage === 'delivered') await this.repo.setStage(session.id, 'proposed');

    return {
      fix: saved,
      exhausted: false,
      reason: null,
      alternativesLeft: this.engine.candidateIds(ctx).filter((id) => !nowTried.includes(id)).length,
      understood,
    };
  }

  /** Untried strategies for a finding, used by the review screen to label Regenerate. */
  alternativesLeft(f: FindingRecord, snapshot: SourceSnapshot, fix: FixRecord | undefined): number {
    const tried = new Set(fix?.tried ?? []);
    return this.engine.candidateIds(fixContext(f, snapshot)).filter((id) => !tried.has(id)).length;
  }
}

function fixRecord(f: FindingRecord, attempt: number, p: FixProposal, tried: string[], feedback: string | null): NewFix {
  return {
    findingId: f.findingId,
    attempt,
    outcome: 'fix',
    strategyId: p.strategyId,
    strategyTitle: p.strategyTitle,
    edits: p.edits,
    helpers: p.helpers,
    tried: unique(tried),
    summary: p.summary,
    whySafer: p.whySafer,
    remediationClass: p.remediationClass,
    compatRisk: p.compatRisk,
    controlIntroduced: p.controlIntroduced,
    validation: p.validation,
    feedback,
  };
}

function noFixRecord(f: FindingRecord, attempt: number, reason: string, tried: string[], feedback: string | null): NewFix {
  return {
    findingId: f.findingId,
    attempt,
    outcome: 'no_safe_fix',
    strategyId: null,
    strategyTitle: null,
    edits: [],
    helpers: [],
    tried: unique(tried),
    summary: reason,
    whySafer: '',
    remediationClass: 'MANUAL_REMEDIATION',
    compatRisk: null,
    controlIntroduced: '',
    validation: [],
    feedback,
  };
}

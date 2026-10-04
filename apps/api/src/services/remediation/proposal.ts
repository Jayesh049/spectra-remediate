/**
 * Remediation proposals for the real-time engine's findings (Phase 11).
 *
 * The bridge between a `SecurityFinding` (file, lines, taint trace) and the scoped fix engine's
 * `FixContext` (statement scope, match span, vulnerability class), and from the engine's answer to
 * the mandate's `Remediation` record: classification, compatibility risk, before/after diff, reason,
 * control introduced, rollback (original sha256 + reverse patch), validation procedure and the
 * section-by-section explanation. Nothing here writes a file: a proposal is a description of a change.
 */
import { createHash } from 'node:crypto';
import {
  LineIndex,
  ScopeLocator,
  ScopedFixEngine,
  composeFile,
  createDefaultRegistry,
  filePatch,
  isAutoApplicable,
  languageOf,
  type CodeScope,
  type FixContext,
  type FixProposal,
  type Span,
  type VulnClass,
} from '@aisecurity/fix-adapters';
import { nanoid } from 'nanoid';
import { manualSqlRemediationExplanation, sqlParameterisationExplanation } from '../../security-core/explain';
import type { ChangeExplanation, Remediation, SecurityFinding } from '../../security-core';

export interface TraceStepLike {
  path: string;
  line: number;
  label: string;
}

/** What the bridge needs to know about where the weakness sits; the raw rule hit supplies the detail. */
export interface ProposalSource {
  ruleId: string;
  file: string;
  startLine: number;
  endLine: number;
  /** 1-based columns from the rule engine, when it recorded them. */
  startCol?: number;
  endCol?: number;
  trace?: readonly TraceStepLike[];
  /** The rule engine's sink label, e.g. "sink: Entity Framework raw SQL". */
  sink?: string;
}

export interface ProposeInput {
  finding: Pick<SecurityFinding, 'id' | 'ruleId' | 'where' | 'fingerprint'>;
  source?: Partial<ProposalSource>;
  files: Readonly<Record<string, string>>;
  engine?: ScopedFixEngine;
  npmDependencies?: ReadonlySet<string>;
}

const defaultEngine = new ScopedFixEngine(createDefaultRegistry());

/** The fix engine's class for a rule hit, or null when no strategy family exists for it yet. */
export function vulnClassFor(ruleId: string, sink?: string): VulnClass | null {
  if (/\.sqli\./.test(ruleId) || /sql-injection|sqli/.test(ruleId)) {
    return /entity framework|fromsql|executesql|sqlquery/i.test(sink ?? '') ? 'ef-raw-sql' : 'sql-string-building';
  }
  return null;
}

/**
 * The statement holding the sink, widened over the same-file steps of the trace that carry the value
 * (a local built two lines up), so a strategy may rewrite the string where it is built. Method
 * parameters and sources are not statements to edit and are left out.
 */
export function fixContextFor(source: ProposalSource, files: Readonly<Record<string, string>>, npmDependencies: ReadonlySet<string> = new Set()): FixContext | null {
  const content = files[source.file];
  if (content === undefined) return null;
  const vulnClass = vulnClassFor(source.ruleId, source.sink);
  if (!vulnClass) return null;

  const language = languageOf(source.file);
  const lines = new LineIndex(content);
  const locator = new ScopeLocator(content, language);

  let match: Span;
  if (source.startCol && source.endCol) {
    match = { start: lines.startOf(source.startLine) + source.startCol - 1, end: lines.startOf(source.endLine) + source.endCol - 1 };
  } else {
    match = { start: lines.startOf(source.startLine), end: lines.endOf(source.endLine) };
  }
  // The rule engine anchors a member call on its `.`; the strategies look for the member name.
  while (match.start < match.end && /[\s.]/.test(content[match.start])) match.start += 1;
  while (match.end > match.start && /\s/.test(content[match.end - 1])) match.end -= 1;
  if (match.end <= match.start) return null;

  let scope: CodeScope = locator.locate(match);
  for (const step of source.trace ?? []) {
    if (step.path !== source.file || !/^carries\b/i.test(step.label)) continue;
    if (step.line >= scope.startLine || step.line < scope.startLine - 40) continue;
    const carrier = locator.locate({ start: lines.startOf(step.line), end: lines.endOf(step.line) });
    scope = {
      start: Math.min(scope.start, carrier.start),
      end: Math.max(scope.end, carrier.end),
      startLine: Math.min(scope.startLine, carrier.startLine),
      endLine: Math.max(scope.endLine, carrier.endLine),
    };
  }

  return { filePath: source.file, language, content, scope, vulnClass, match, project: { npmDependencies } };
}

function sha256(text: string): string {
  return createHash('sha256').update(text).digest('hex');
}

function sourceOf(input: ProposeInput): ProposalSource | null {
  const where = input.finding.where;
  const file = input.source?.file ?? where.file;
  const startLine = input.source?.startLine ?? where.startLine;
  const endLine = input.source?.endLine ?? where.endLine ?? startLine;
  if (!file || !startLine) return null;
  return {
    ruleId: input.source?.ruleId ?? input.finding.ruleId,
    file,
    startLine,
    endLine: endLine ?? startLine,
    startCol: input.source?.startCol,
    endCol: input.source?.endCol,
    trace: input.source?.trace,
    sink: input.source?.sink,
  };
}

/** "EF Core FromSqlRaw", "SqliteCommand", "Dapper Query": the API named from the strategy and the code. */
function apiLabel(proposal: FixProposal, scopeText: string): string {
  if (proposal.strategyId.startsWith('ef-')) return `EF Core ${/\b(FromSqlRaw|ExecuteSqlRawAsync|ExecuteSqlRaw|SqlQueryRaw)\b/.exec(scopeText)?.[1] ?? 'raw SQL'}`;
  if (proposal.strategyId === 'ado-net-parameters') return /\bnew\s+([A-Za-z_][\w.]*Command)\b/.exec(scopeText)?.[1] ?? 'the ADO.NET command';
  if (proposal.strategyId === 'dapper-parameters') return `Dapper ${/\.\s*((?:Query|Execute)\w*)\s*[<(]/.exec(scopeText)?.[1] ?? 'Query'}`;
  return proposal.strategyTitle;
}

/** The values the summary says were bound: "binding a, b as parameters" / "Replaced a, b in ...". */
function boundValues(proposal: FixProposal): string[] {
  const m = /(?:binding|Replaced|passed) (.+?) (?:as parameters|in the)/.exec(proposal.summary);
  return m ? m[1].split(',').map((s) => s.trim()).filter(Boolean) : [];
}

/**
 * Ask the fix engine for the finding and shape the answer as a `Remediation`. A refusal is still a
 * remediation (MANUAL_REMEDIATION with the engine's reason and guidance) so the finding never lacks
 * a next step; only a finding with no file content, or a class no strategy family covers, gets null.
 */
export function proposeRemediation(input: ProposeInput): Remediation | null {
  const source = sourceOf(input);
  if (!source) return null;
  const ctx = fixContextFor(source, input.files, input.npmDependencies);
  if (!ctx) return null;

  const engine = input.engine ?? defaultEngine;
  const result = engine.propose(ctx);
  const createdAt = new Date().toISOString();
  const originalFinding = { ruleId: source.ruleId, file: source.file, startLine: source.startLine, endLine: source.endLine };
  const before = ctx.content;
  const scopeText = before.slice(ctx.scope.start, ctx.scope.end);

  if (result.kind === 'no_safe_fix') {
    const explanation = manualSqlRemediationExplanation(result.guidance);
    return {
      id: nanoid(),
      findingId: input.finding.id,
      classification: 'MANUAL_REMEDIATION',
      compatibilityRisk: result.guidance ? 'MEDIUM' : 'HIGH',
      strategyId: 'manual',
      title: 'Manual remediation required',
      originalFinding,
      proposedChange: { file: source.file, before, after: before, unifiedDiff: '' },
      reason: result.reason,
      securityControlIntroduced: result.guidance ?? 'A person must choose the control; no mechanical rewrite is safe here.',
      rollback: { originalSha256: sha256(before), reversePatch: '' },
      validationProcedure: [
        'Apply the change by hand in a branch.',
        'Build the project and run its functional tests.',
        'Re-run the security scan on the changed tree: this finding must no longer be reported.',
        "Send ' OR '1'='1 and a value outside the permitted set to the endpoint: both must be refused or matched literally.",
      ],
      explanation,
      autoApplicable: false,
      createdAt,
    };
  }

  const composed = composeFile({ language: ctx.language, original: before, proposals: [{ findingId: input.finding.id, scope: ctx.scope, proposal: result.proposal }] });
  if (!composed.ok) return null;
  const after = composed.fixed;
  const patch = filePatch(source.file, before, after);
  const reverse = filePatch(source.file, after, before);
  const explanation: ChangeExplanation = sqlParameterisationExplanation({
    api: apiLabel(result.proposal, scopeText),
    values: boundValues(result.proposal),
    procedureCall: /"\s*(?:EXEC(?:UTE)?|CALL)\b/i.test(scopeText),
  });

  return {
    id: nanoid(),
    findingId: input.finding.id,
    classification: result.proposal.remediationClass,
    compatibilityRisk: result.proposal.compatRisk,
    strategyId: result.proposal.strategyId,
    title: result.proposal.strategyTitle,
    originalFinding,
    proposedChange: { file: source.file, before, after, unifiedDiff: patch.unified },
    reason: result.proposal.whySafer,
    securityControlIntroduced: result.proposal.controlIntroduced,
    rollback: { originalSha256: sha256(before), reversePatch: reverse.unified },
    validationProcedure: result.proposal.validation,
    explanation,
    autoApplicable: isAutoApplicable(result.proposal.remediationClass, result.proposal.compatRisk),
    createdAt,
  };
}

/** Whether a proposal can still be applied to `content`: the bytes must be the ones it was made from. */
export function proposalMatches(remediation: Remediation, content: string): boolean {
  return sha256(content) === remediation.rollback.originalSha256;
}

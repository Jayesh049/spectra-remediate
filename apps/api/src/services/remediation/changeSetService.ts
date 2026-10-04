import {
  composeFile,
  filePatch,
  isAutoApplicable,
  type CompatRisk,
  type Language,
  type PatchHunk,
  type RemediationClass,
} from '@aisecurity/fix-adapters';
import type { Severity } from '@aisecurity/finding-schema';
import { WorkflowError } from './errors';
import { loadSnapshot, proposalOf, scopeOf } from './fixService';
import type { FindingRecord, FixRecord, RemediationRepository, SessionRecord } from './repository';
import type { ProjectWorkspace } from './workspace';

export interface ChangeEntry {
  findingId: string;
  name: string;
  attackType: string;
  severity: Severity;
  cweId: string;
  lineStart: number;
  lineEnd: number;
  strategyId: string;
  strategyTitle: string;
  attempt: number;
  summary: string;
  whySafer: string;
  feedback: string | null;
  /** Phase 11: how much a person must be involved, and how likely the change is to affect something else. */
  remediationClass: RemediationClass;
  compatRisk: CompatRisk;
  /** Whether the engine may apply it without a per-fix decision (SAFE_TO_AUTOFIX at LOW or MEDIUM risk). */
  autoApplicable: boolean;
  controlIntroduced: string;
  validation: string[];
}

/** A fix the engine will show but never write: HIGH compatibility risk stays a proposal for a person. */
export interface ProposalOnlyEntry {
  findingId: string;
  name: string;
  file: string;
  lineStart: number;
  lineEnd: number;
  severity: Severity;
  strategyId: string;
  strategyTitle: string;
  remediationClass: RemediationClass;
  compatRisk: CompatRisk;
  summary: string;
  whySafer: string;
  unifiedDiff: string;
  reason: string;
}

export interface FileChangeView {
  path: string;
  language: Language;
  before: string;
  after: string;
  hunks: PatchHunk[];
  unifiedDiff: string;
  additions: number;
  deletions: number;
  changes: ChangeEntry[];
  helpersAdded: Array<{ id: string; name: string }>;
  helperBlock: { startLine: number; endLine: number } | null;
}

export interface UnfixedEntry {
  findingId: string;
  name: string;
  file: string;
  lineStart: number;
  lineEnd: number;
  severity: Severity;
  reason: string;
}

export interface ChangeSet {
  files: FileChangeView[];
  unfixed: UnfixedEntry[];
  /** Fixes that exist but are not part of the delivery tree because their compatibility risk is HIGH. */
  proposalOnly: ProposalOnlyEntry[];
  totals: { files: number; fixed: number; unfixed: number; proposalOnly: number; additions: number; deletions: number };
}

const HIGH_RISK_REASON =
  'This change carries a HIGH compatibility risk, so the engine never applies it. Review the proposed diff and apply it by hand after the validation steps.';

function proposalOnlyEntry(f: FindingRecord, fix: FixRecord, before: string): ProposalOnlyEntry {
  const proposal = proposalOf(fix);
  const composed = composeFile({ language: f.language, original: before, proposals: [{ findingId: f.findingId, scope: scopeOf(f), proposal }] });
  return {
    findingId: f.findingId,
    name: f.name,
    file: f.file,
    lineStart: f.lineStart,
    lineEnd: f.lineEnd,
    severity: f.severity,
    strategyId: proposal.strategyId,
    strategyTitle: proposal.strategyTitle,
    remediationClass: proposal.remediationClass,
    compatRisk: proposal.compatRisk,
    summary: fix.summary,
    whySafer: fix.whySafer,
    unifiedDiff: composed.ok ? filePatch(f.file, before, composed.fixed).unified : '',
    reason: HIGH_RISK_REASON,
  };
}

/**
 * Proposed changes per file: the original, the composed fixed text and a
 * structured diff. Nothing is written anywhere; this only describes what a
 * delivery would contain. A fix whose compatibility risk is HIGH is described
 * (`proposalOnly`) but never composed into the tree: that rule holds for every
 * caller, so the delivery step cannot be talked into applying one.
 */
export async function buildChangeSet(repo: RemediationRepository, session: SessionRecord, ws: ProjectWorkspace): Promise<ChangeSet> {
  const findings = await repo.listFindings(session.id);
  const current = await repo.currentFixes(session.id);
  const snapshot = loadSnapshot(ws, findings);

  const byFile = new Map<string, typeof findings>();
  const unfixed: UnfixedEntry[] = [];
  const proposalOnly: ProposalOnlyEntry[] = [];
  for (const f of findings) {
    const fix = current.get(f.findingId);
    if (fix?.outcome === 'fix' && fix.compatRisk === 'HIGH') {
      proposalOnly.push(proposalOnlyEntry(f, fix, snapshot.files[f.file]));
    } else if (fix?.outcome === 'fix') {
      const list = byFile.get(f.file) ?? [];
      list.push(f);
      byFile.set(f.file, list);
    } else {
      unfixed.push({
        findingId: f.findingId,
        name: f.name,
        file: f.file,
        lineStart: f.lineStart,
        lineEnd: f.lineEnd,
        severity: f.severity,
        reason: fix?.summary ?? 'No fix has been generated for this finding yet.',
      });
    }
  }

  const files: FileChangeView[] = [];
  for (const [path, fileFindings] of byFile) {
    const before = snapshot.files[path];
    const composed = composeFile({
      language: fileFindings[0].language,
      original: before,
      proposals: fileFindings.map((f) => ({ findingId: f.findingId, scope: scopeOf(f), proposal: proposalOf(current.get(f.findingId)!) })),
    });
    if (!composed.ok) {
      throw new WorkflowError(409, 'COMPOSE_CONFLICT', `The fixes for ${path} no longer fit together: ${composed.reason}`);
    }

    const patch = filePatch(path, before, composed.fixed);
    files.push({
      path,
      language: fileFindings[0].language,
      before,
      after: composed.fixed,
      hunks: patch.hunks,
      unifiedDiff: patch.unified,
      additions: patch.additions,
      deletions: patch.deletions,
      helpersAdded: composed.helpersAdded.map((h) => ({ id: h.id, name: h.name })),
      helperBlock: composed.helperBlock,
      changes: fileFindings.map((f) => {
        const fix = current.get(f.findingId)!;
        const proposal = proposalOf(fix);
        return {
          findingId: f.findingId,
          name: f.name,
          attackType: f.attackType,
          severity: f.severity,
          cweId: f.cweId,
          lineStart: f.lineStart,
          lineEnd: f.lineEnd,
          strategyId: fix.strategyId ?? '',
          strategyTitle: fix.strategyTitle ?? '',
          attempt: fix.attempt,
          summary: fix.summary,
          whySafer: fix.whySafer,
          feedback: fix.feedback,
          remediationClass: proposal.remediationClass,
          compatRisk: proposal.compatRisk,
          autoApplicable: isAutoApplicable(proposal.remediationClass, proposal.compatRisk),
          controlIntroduced: proposal.controlIntroduced,
          validation: proposal.validation,
        };
      }),
    });
  }

  return {
    files,
    unfixed,
    proposalOnly,
    totals: {
      files: files.length,
      fixed: files.reduce((n, f) => n + f.changes.length, 0),
      unfixed: unfixed.length,
      proposalOnly: proposalOnly.length,
      additions: files.reduce((n, f) => n + f.additions, 0),
      deletions: files.reduce((n, f) => n + f.deletions, 0),
    },
  };
}

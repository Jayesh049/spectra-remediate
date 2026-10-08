/**
 * Fix every finding of the severities a person chose, then retest them together (5 Oct 2026).
 *
 * One finding at a time, each fix made on top of the ones before it, so fixes to the same file merge
 * (one <customHeaders>, not two) instead of fighting. Each one must pass the static proof against the
 * project as it stands at that point. Then the application runs twice, as uploaded and with every fix,
 * and each fix's own retest checks say whether the running application changed. A fix whose retest
 * still fails is replaced by the next approach for that kind (removing the Server header in code
 * when IIS will not), or taken out. What cannot be fixed safely is listed with the reason: a leaked
 * secret, a password the person chose to keep as report-only, a library, a kind with no pattern.
 * The uploaded files are never written; the fixed files are delivered as a set to download.
 */
import fs from 'node:fs';
import path from 'node:path';
import AdmZip from 'adm-zip';
import { nanoid } from 'nanoid';
import { composeFile, createDefaultRegistry, ScopedFixEngine, type FixContext } from '@aisecurity/fix-adapters';
import { getArtifactsDir } from '../../db/client';
import { checksForKey } from '../reports/retestChecks';
import type { ProjectCheck, RetestResult, RuntimeEvidence } from '../../verification/runtimeCheck';
import { configTarget } from './configTarget';
import { WorkflowError } from './errors';
import { addedFiles, type RuntimeVerifier } from './fixJob';
import { proofBaseline, proveStatically, type ProofCheck } from './fixProof';
import { checkAlone } from '@aisecurity/fix-adapters';
import { approachesFor, isMissingKey } from './missingTargets';
import { scanCandidates, type ScanCandidate } from './search/candidates';
import { CONFIG_FIX_CLASSES } from './search/fixability';
import { locateScanFinding } from './search/locate';
import { ProjectWorkspace } from './workspace';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FixAllStatus = 'fixed_retested' | 'fixed_not_retested' | 'no_proven_fix' | 'skipped';

export interface FixAllItem {
  ref: { kind: 'scan'; id: string };
  title: string;
  severity: Severity;
  ruleId: string;
  file: string | null;
  line: number | null;
  status: FixAllStatus;
  /** Why it was skipped or not proven, or what the retest said, in plain words. */
  reason: string | null;
  strategy: string | null;
  summary: string | null;
  /** The file the fix changed (it can differ from the one the finding points at). */
  fixedIn: string | null;
  checks: ProofCheck[];
  retest: RetestResult[];
}

export interface FixAllResult {
  items: FixAllItem[];
  counts: Record<FixAllStatus, number>;
  runtime: RuntimeEvidence[];
  fixSet: { id: string; files: Array<{ path: string; added: boolean }>; archive: string } | null;
}

export interface FixAllProgress {
  step: 'plan' | 'fix' | 'retest' | 'deliver';
  detail: string;
  done: number;
  total: number;
}

/** The order fixes are made in: settings first, then what each section gains. */
const ORDER = ['compilation.debug', 'customErrors.mode', 'customErrors.page', 'httpRuntime.enableVersionHeader', 'customHeaders.X-Powered-By', 'securityHeaders', 'serverHeader', 'httpMethods.trace', 'mvc.versionHeader', 'cors.allowAnyOrigin'];
const rank = (key: string | null | undefined) => (key ? (ORDER.indexOf(key) >= 0 ? ORDER.indexOf(key) : ORDER.length) : ORDER.length + 1);

/** Why a finding is not fixed automatically, or null when it can be. */
export function whyNotFixed(c: ScanCandidate): string | null {
  const key = c.evidence.configKey;
  if (key === 'connectionStrings' || /ConnectionStrings\./.test(key ?? '')) {
    return 'Report only, as chosen: the password in the connection string must be changed on the database server, and kept out of the file.';
  }
  if (c.evidence.kind === 'secret') return 'A secret cannot be fixed by editing code: revoke it, issue a new one, and keep it out of the files.';
  if (c.evidence.kind === 'dependency') return 'A library is fixed by upgrading it; library upgrades come with the library step.';
  if (key && (isMissingKey(key) || CONFIG_FIX_CLASSES[key])) return null;
  if (key) return `There is no automatic fix pattern for the ${key} setting yet. The guide says how to fix it by hand.`;
  return 'There is no automatic fix pattern for this kind yet. The guide says how to fix it by hand.';
}

interface Step {
  item: number;
  key: string;
  approach: number;
}

const engine = new ScopedFixEngine(createDefaultRegistry());

/** The fix contexts for one finding against the files as they are now, in the order to try them. */
function contextsFor(c: ScanCandidate, work: Readonly<Record<string, string>>, options?: Readonly<Record<string, string>>): { contexts: Array<{ file: string; context: FixContext }>; reason: string | null } {
  const key = c.evidence.configKey!;
  if (isMissingKey(key)) {
    const { approaches, reason } = approachesFor(key, c.evidence.file ?? '', work, options);
    return { contexts: approaches.map((a) => ({ file: a.file, context: a.context })), reason };
  }
  const file = c.evidence.file ?? '';
  if (work[file] === undefined) return { contexts: [], reason: `${file} is not in the upload.` };
  const target = configTarget(file, work[file], key, c.evidence.line);
  return target.ok ? { contexts: [{ file, context: target.context }], reason: null } : { contexts: [], reason: target.reason };
}

/** One fix, made on top of `work`, proven against `work`. The changed files, or why not. */
async function fixOne(
  c: ScanCandidate,
  work: Readonly<Record<string, string>>,
  approach: number,
  options: Readonly<Record<string, string>> | undefined
): Promise<{ changes: Record<string, string>; file: string; strategy: string; summary: string; checks: ProofCheck[] } | { reason: string; checks: ProofCheck[]; already?: boolean }> {
  const { contexts, reason } = contextsFor(c, work, options);
  const target = contexts[approach];
  if (!target) return { reason: reason ?? 'No other place to fix it.', checks: [] };
  const tried = new Set<string>();
  let lastChecks: ProofCheck[] = [];
  let lastReason = '';
  for (;;) {
    const proposed = engine.propose(target.context, { exclude: tried });
    if (proposed.kind !== 'fix') {
      const already = /already/i.test(proposed.reason);
      return { reason: lastReason || proposed.reason, checks: lastChecks, already: already && !lastReason };
    }
    tried.add(proposed.proposal.strategyId);
    const composed = composeFile({ language: target.context.language, original: target.context.content, proposals: [{ findingId: c.ref.id, scope: target.context.scope, proposal: proposed.proposal }] });
    if (!composed.ok) {
      lastReason = `The change could not be made: ${composed.reason}`;
      continue;
    }
    const changes = { [target.file]: composed.fixed, ...addedFiles(target.file, proposed.proposal, work) };
    const proof = await proveStatically({
      files: work,
      baseline: proofBaseline(work),
      file: target.file,
      fixed: composed.fixed,
      target: { kind: 'config', key: c.evidence.configKey!, cwe: c.cwe },
      guards: checkAlone(target.context, proposed.proposal),
      changes,
    });
    lastChecks = proof.checks;
    if (proof.passed) return { changes, file: target.file, strategy: proposed.proposal.strategyTitle, summary: proposed.proposal.summary, checks: proof.checks };
    lastReason = proof.checks.filter((k) => k.status === 'failed').map((k) => k.detail).join(' ');
  }
}

export interface FixAllInput {
  tenantId: string;
  projectId: string;
  severities: readonly Severity[];
  options?: Readonly<Record<string, string>>;
  jobId: string;
  /** Extra retest checks per finding id: the tester's own request for a reported issue. */
  evidenceChecks?: Readonly<Record<string, ProjectCheck[]>>;
  /** Only these findings (a reported issue's), whatever their severity. */
  only?: readonly string[];
}

export async function fixAll(
  input: FixAllInput,
  deps: { inTenant: <T>(fn: () => Promise<T>) => Promise<T>; runtime: RuntimeVerifier | null; progress?: (p: FixAllProgress) => void }
): Promise<FixAllResult> {
  const report = (p: FixAllProgress) => {
    try {
      deps.progress?.(p);
    } catch {
      /* progress is for the person watching */
    }
  };
  const ws = new ProjectWorkspace(input.tenantId, input.projectId);
  if (!ws.hasSource()) throw new WorkflowError(400, 'NO_SOURCE', 'This project\'s files were removed, so nothing can be fixed. Upload it again.');
  const original = ws.readSources();
  const wanted = new Set(input.severities);
  const only = input.only ? new Set(input.only) : null;
  const candidates = (await deps.inTenant(() => scanCandidates(input.tenantId, input.projectId))).filter((c) => (only ? only.has(c.ref.id) : wanted.has(c.severity as Severity)));
  report({ step: 'plan', detail: `${candidates.length} finding(s) of the chosen severities.`, done: 0, total: candidates.length });

  const items: FixAllItem[] = candidates.map((c) => ({
    ref: c.ref,
    title: c.title,
    severity: c.severity as Severity,
    ruleId: c.ruleIds[0] ?? '',
    file: c.file,
    line: c.line,
    status: 'skipped',
    reason: whyNotFixed(c),
    strategy: null,
    summary: null,
    fixedIn: null,
    checks: [],
    retest: [],
  }));

  const fixable = candidates
    .map((c, i) => ({ c, i }))
    .filter(({ c, i }) => !items[i].reason)
    .filter(({ c, i }) => {
      const where = locateScanFinding(ws, c.evidence);
      if (where.status === 'changed' || where.status === 'file_missing') {
        items[i].status = 'no_proven_fix';
        items[i].reason = `${where.detail} Nothing was changed.`;
        return false;
      }
      return true;
    })
    .sort((a, b) => rank(a.c.evidence.configKey) - rank(b.c.evidence.configKey) || (a.c.file ?? '').localeCompare(b.c.file ?? '') || (a.c.line ?? 0) - (b.c.line ?? 0));

  /** Make the fixes in order, each on top of the last; the approach chosen for each item. */
  const build = async (approachFor: ReadonlyMap<number, number>, removed: ReadonlySet<number>) => {
    let work: Record<string, string> = { ...original };
    const steps: Step[] = [];
    let done = 0;
    for (const { c, i } of fixable) {
      report({ step: 'fix', detail: `Fixing: ${c.title}`, done: done++, total: fixable.length });
      if (removed.has(i)) continue;
      const approach = approachFor.get(i) ?? 0;
      const made = await fixOne(c, work, approach, input.options);
      if ('changes' in made) {
        work = { ...work, ...made.changes };
        steps.push({ item: i, key: c.evidence.configKey!, approach });
        Object.assign(items[i], { status: 'fixed_not_retested', reason: heldOut.get(i) ?? null, strategy: made.strategy, summary: made.summary, fixedIn: made.file, checks: made.checks });
      } else if (made.already) {
        // An earlier fix in this run already did it (the security headers fix added X-Frame-Options).
        Object.assign(items[i], { status: 'fixed_not_retested', reason: `Already done by an earlier fix in this set: ${made.reason}`, checks: made.checks });
      } else {
        Object.assign(items[i], { status: 'no_proven_fix', reason: made.reason, checks: made.checks });
      }
    }
    return { work, steps };
  };

  const approachFor = new Map<number, number>();
  const removed = new Set<number>();
  /** C# fixes kept in the set but left out of the run, because the upload does not build without them either. */
  const heldOut = new Map<number, string>();
  let { work, steps } = await build(approachFor, removed);
  let runtime: RuntimeEvidence[] = [];
  let rounds = 3;

  // Retest the set on the running application; try the next approach where a retest still fails.
  for (let round = 0; deps.runtime && round < rounds; round += 1) {
    const running = steps.filter((s) => !heldOut.has(s.item));
    if (!running.length) break;
    const checks: ProjectCheck[] = [];
    for (const s of running) {
      const c = candidates[s.item];
      for (const check of [...checksForKey(s.key, original), ...(input.evidenceChecks?.[c.ref.id] ?? [])]) checks.push({ ...check, id: `${s.item}:${check.id}`.slice(0, 64) });
    }
    report({ step: 'retest', detail: round ? 'Running the application again with the other approach.' : 'Running the application as uploaded and with every fix.', done: 0, total: 1 });
    const changes = changedFiles(original, work);
    if (heldOut.size) for (const file of Object.keys(changes)) if (/\.cs$/i.test(file)) delete changes[file];
    const first = Object.keys(changes)[0];
    try {
      runtime = await deps.runtime.verify({ files: original, file: first, fixed: changes[first], changes, checks, jobId: `${input.jobId}-${round}` });
    } catch (error) {
      runtime = [{ check: 'app-answers', status: 'not_run', detail: `The application could not be run: ${error instanceof Error ? error.message : String(error)}` }];
    }
    const results = ((runtime.find((e) => e.check === 'retest')?.evidence?.results ?? []) as RetestResult[]).filter((r) => /^\d+:/.test(r.id));
    const answers = runtime.find((e) => e.check === 'app-answers');
    const behaviour = ((runtime.find((e) => e.check === 'retest')?.evidence?.results ?? []) as RetestResult[]).filter((r) => r.verdict === 'broke');

    /** The next place for this kind (in code rather than web.config), or out of the set. */
    const nextOrOut = (s: Step, why: string) => {
      const next = s.approach + 1;
      if (contextsFor(candidates[s.item], original, input.options).contexts.length > next) {
        approachFor.set(s.item, next);
      } else {
        removed.add(s.item);
        items[s.item].status = 'no_proven_fix';
        items[s.item].reason = why;
      }
    };

    // The upload does not build as it is, so no C# fix can run: keep them, proven statically, and
    // retest the others without them. This happens once, and does not use up a round.
    if (answers?.status === 'not_run' && answers.evidence?.cause === 'source_does_not_build' && !heldOut.size) {
      for (const s of running.filter((s) => /\.cs$/i.test(items[s.item].fixedIn ?? ''))) {
        heldOut.set(s.item, `The static proof passed, but this C# change was not run. ${String(answers.evidence.problem ?? answers.detail)}`);
        items[s.item].reason = heldOut.get(s.item)!;
      }
      if (heldOut.size) {
        rounds += 1;
        continue;
      }
    }

    // The fixed copy did not answer, or a page that worked before broke: one fix is to blame, not all.
    // Fixes that changed C# (a build, a new method) are suspected first, otherwise the latest one.
    if (answers?.status === 'failed' || behaviour.length) {
      const cs = running.filter((s) => /\.cs$/i.test(items[s.item].fixedIn ?? ''));
      const suspects = cs.length ? cs : running.slice(-1);
      for (const s of suspects) nextOrOut(s, `With this fix the application stopped answering as before: ${answers?.status === 'failed' ? answers.detail : behaviour.map((b) => `${b.title} (${b.detail})`).join('; ')}`);
      ({ work, steps } = await build(approachFor, removed));
      continue;
    }

    let again = false;
    for (const s of running) {
      const own = results.filter((r) => Number(r.id.split(':')[0]) === s.item);
      items[s.item].retest = own;
      const failed = own.some((r) => r.verdict === 'still_open' || r.verdict === 'broke');
      const closed = own.some((r) => r.verdict === 'closed');
      if (!failed) {
        items[s.item].status = closed ? 'fixed_retested' : 'fixed_not_retested';
        items[s.item].reason = closed ? null : own.length ? 'The running copy did not show the problem before the fix, so the retest cannot prove this one; the static proof did.' : runtimeReason(runtime);
        continue;
      }
      nextOrOut(s, `The running application still shows the problem with this fix: ${own.map((r) => r.detail).join(' ')}`);
      again = true;
    }
    if (!again) break;
    ({ work, steps } = await build(approachFor, removed));
    for (const i of removed) {
      items[i].status = 'no_proven_fix';
      items[i].reason ??= 'The running application still showed the problem with every approach.';
    }
  }
  if (!deps.runtime) for (const s of steps) items[s.item].reason ??= 'The application was not run here, so this fix is proven by the static checks only.';

  // The fixed files, as a set to download. The upload itself is never written.
  report({ step: 'deliver', detail: 'Writing the fixed files.', done: 0, total: 1 });
  const changes = changedFiles(original, work);
  const fixSet = Object.keys(changes).length ? writeFixSet(input, original, changes, items) : null;

  const counts = { fixed_retested: 0, fixed_not_retested: 0, no_proven_fix: 0, skipped: 0 } as Record<FixAllStatus, number>;
  for (const item of items) counts[item.status] += 1;
  return { items, counts, runtime, fixSet };
}

/** Why a fix that raised no retest failure is not shown fixed on the running application. */
function runtimeReason(runtime: readonly RuntimeEvidence[]): string {
  const retest = runtime.find((e) => e.check === 'retest');
  if (retest && retest.status !== 'not_run') return 'There is no retest check for this kind of finding, so the static proof is what shows it fixed.';
  return retest?.detail ?? runtime.find((e) => e.check === 'app-answers' && e.status === 'not_run')?.detail ?? 'There is no retest check for this kind of finding.';
}

function changedFiles(original: Readonly<Record<string, string>>, work: Readonly<Record<string, string>>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [file, content] of Object.entries(work)) if (original[file] !== content) out[file] = content;
  return out;
}

const SET_ID = /^fixall-[A-Za-z0-9_-]{6,64}$/;

/** Where a fix set lives, or null for an id that is not one. */
export function fixSetDir(tenantId: string, projectId: string, id: string): string | null {
  return SET_ID.test(id) ? path.join(getArtifactsDir(), tenantId, projectId, 'deliveries', id) : null;
}

function writeFixSet(input: FixAllInput, original: Readonly<Record<string, string>>, changes: Readonly<Record<string, string>>, items: readonly FixAllItem[]): FixAllResult['fixSet'] {
  const id = `fixall-${input.jobId}`.replace(/[^\w-]/g, '').slice(0, 72) || `fixall-${nanoid()}`;
  const dir = fixSetDir(input.tenantId, input.projectId, id)!;
  fs.mkdirSync(path.join(dir, 'files'), { recursive: true });
  const zip = new AdmZip();
  const files: Array<{ path: string; added: boolean }> = [];
  for (const [rel, content] of Object.entries(changes)) {
    const target = path.join(dir, 'files', rel);
    if (!target.startsWith(path.join(dir, 'files'))) continue;
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content);
    zip.addFile(rel, Buffer.from(content, 'utf8'));
    files.push({ path: rel, added: original[rel] === undefined });
  }
  const changelog = securityChanges(items, files);
  zip.addFile('SECURITY_CHANGES.md', Buffer.from(changelog, 'utf8'));
  fs.writeFileSync(path.join(dir, 'SECURITY_CHANGES.md'), changelog);
  const archive = path.join(dir, `${id}.zip`);
  zip.writeZip(archive);
  fs.writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify({ id, createdAt: new Date().toISOString(), files, items: items.map((i) => ({ ruleId: i.ruleId, title: i.title, status: i.status })) }, null, 2));
  return { id, files, archive: `${id}.zip` };
}

const STATUS_WORDS: Record<FixAllStatus, string> = {
  fixed_retested: 'Fixed, and retested on the running application',
  fixed_not_retested: 'Fixed, proven by the static checks (not retested on a running copy)',
  no_proven_fix: 'Not fixed: no fix passed every check',
  skipped: 'Not fixed automatically',
};

function securityChanges(items: readonly FixAllItem[], files: ReadonlyArray<{ path: string; added: boolean }>): string {
  const lines = ['# Security changes', '', 'Made by SPECTRA. Your uploaded files were not changed: these are the fixed copies.', '', '## Files', ''];
  for (const f of files) lines.push(`- ${f.path}${f.added ? ' (new)' : ''}`);
  for (const status of ['fixed_retested', 'fixed_not_retested', 'no_proven_fix', 'skipped'] as FixAllStatus[]) {
    const group = items.filter((i) => i.status === status);
    if (!group.length) continue;
    lines.push('', `## ${STATUS_WORDS[status]} (${group.length})`, '');
    for (const i of group) {
      lines.push(`- **${i.title}** (${i.severity}) at ${i.file ?? 'the project'}${i.line ? `:${i.line}` : ''}`);
      if (i.summary) lines.push(`  - Change: ${i.summary}${i.fixedIn && i.fixedIn !== i.file ? ` (in ${i.fixedIn})` : ''}`);
      for (const r of i.retest) lines.push(`  - Retest: ${r.title}: ${r.verdict.replace('_', ' ')}`);
      if (i.reason) lines.push(`  - ${i.reason}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

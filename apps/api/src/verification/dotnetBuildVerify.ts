/**
 * Post-fix verification for .NET projects (Phase 12; mandate section 19).
 *
 *   FIX -> BUILD -> FUNCTIONAL TEST -> SECURITY RE-CHECK -> REGRESSION -> COMPARE -> RESOLVED
 *
 * Everything happens in a fresh temporary copy of the project; the source tree the proposal was made
 * from is opened read-only and never written. The harness is fail-closed: `resolved` is returned only
 * when the proposal applied to the exact bytes it was made from, the build succeeded, no test that
 * passed before the fix fails after it, the analyzer no longer reports the finding, the security
 * tests for it pass, and no new finding appeared. Anything the harness could not establish (no
 * `dotnet`, a timeout, unreadable results) is `manual_verification_required`, never a pass.
 *
 * Only proposals the engine may apply are applied: SAFE_TO_AUTOFIX at LOW or MEDIUM risk, or a
 * REVIEW_BEFORE_FIX proposal a named person approved. HIGH risk and MANUAL_REMEDIATION are never
 * applied here, whoever asks.
 */
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cp, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { nanoid } from 'nanoid';
import { isAutoApplicable } from '@aisecurity/fix-adapters';
import type { Remediation, SecurityFinding, VerificationResult } from '../security-core';
import { assignFingerprints } from '../services/scan/fingerprint';
import { scanFiles } from '../services/scan/sast';
import { languageOfPath } from '../services/scan/tokenize';

export interface CommandResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  timedOut: boolean;
  /** Set when the executable could not be started at all. */
  spawnError?: string;
}

/** Runs one command; injectable so the harness's logic can be tested without a .NET SDK. */
export type CommandRunner = (command: string, args: string[], options: { cwd: string; env: NodeJS.ProcessEnv; timeoutMs: number }) => Promise<CommandResult>;

export interface DotnetVerifyInput {
  finding: Pick<SecurityFinding, 'id' | 'fingerprint' | 'ruleId' | 'where'>;
  remediation: Remediation;
  /** The directory the `include` subtrees are relative to (a repository root). Read only. */
  sourceRoot: string;
  /** Subtrees to copy, relative to `sourceRoot`. Project references between them keep working. */
  include: string[];
  /** Where the analysed project sits inside `sourceRoot`; `remediation.proposedChange.file` is relative to it. */
  projectDir: string;
  /** Project or solution to build, relative to `sourceRoot`. */
  buildTarget: string;
  /** Test project, relative to `sourceRoot`. Without one the functional-test step is skipped and the result cannot be `resolved`. */
  testTarget?: string;
  /** `dotnet test --filter` for the security tests that must pass once this finding is fixed. */
  securityTestFilter?: string;
  /** Environment for the test runs, e.g. SPECTRA_EXPECT_SECURE=true for the lab. */
  env?: Record<string, string>;
  /** The person who approved applying a REVIEW_BEFORE_FIX proposal. */
  approvedBy?: string | null;
  timeoutMs?: number;
  keepTempDir?: boolean;
  run?: CommandRunner;
  /** Directory to create the temporary copy in; defaults to the OS temp dir. */
  tempRoot?: string;
}

export type VerifyStatus = 'resolved' | 'verification_failed' | 'manual_verification_required';

export interface DotnetVerifyReport {
  status: VerifyStatus;
  steps: VerificationResult[];
  summary: string;
  tempDir: string | null;
  /** Repository-relative path of the file the proposal was applied to, or null when it was not applied. */
  appliedTo: string | null;
}

export interface TestOutcome {
  name: string;
  outcome: 'Passed' | 'Failed' | 'NotExecuted' | string;
}

const EXCLUDED_DIRS = new Set(['bin', 'obj', '.git', 'node_modules', 'TestResults', '.vs']);
const DEFAULT_TIMEOUT_MS = 10 * 60 * 1000;

export async function verifyDotnetFix(input: DotnetVerifyInput): Promise<DotnetVerifyReport> {
  const steps: VerificationResult[] = [];
  const run = input.run ?? spawnRunner;
  const timeoutMs = input.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const scope: VerificationResult['scope'] = { host: 'local-temp-copy', authorizedBy: 'lab' };
  const step = (kind: VerificationResult['kind'], outcome: VerificationResult['outcome'], summary: string, detail: Record<string, unknown>, startedAt: string): VerificationResult => {
    const result: VerificationResult = {
      id: nanoid(),
      findingId: input.finding.id,
      kind,
      outcome,
      summary,
      detail,
      scope,
      nonDestructive: true,
      reproducible: true,
      startedAt,
      finishedAt: new Date().toISOString(),
      evidenceIds: [],
    };
    steps.push(result);
    return result;
  };
  const now = () => new Date().toISOString();

  // ---- Gate: may this proposal be applied at all? -----------------------------------------------
  const gate = applyGate(input.remediation, input.approvedBy ?? null);
  if (!gate.ok) {
    step('build', 'skipped', `Not applied: ${gate.reason}`, { classification: input.remediation.classification, compatibilityRisk: input.remediation.compatibilityRisk, approvedBy: input.approvedBy ?? null }, now());
    return { status: 'manual_verification_required', steps, summary: gate.reason, tempDir: null, appliedTo: null };
  }

  // ---- Temporary copy ----------------------------------------------------------------------------
  const tempDir = await mkdtemp(path.join(input.tempRoot ?? os.tmpdir(), 'spectra-verify-'));
  let appliedTo: string | null = null;
  try {
    for (const sub of input.include) {
      const from = path.join(input.sourceRoot, sub);
      await stat(from);
      await cp(from, path.join(tempDir, sub), { recursive: true, filter: (source) => !EXCLUDED_DIRS.has(path.basename(source)) });
    }

    const projectPath = path.join(tempDir, input.projectDir);
    const baselineFiles = await readTree(projectPath);
    const baselineFindings = staticFindings(baselineFiles);

    // ---- Baseline test run (before the fix), so the comparison is against this machine, today. -----
    const env: NodeJS.ProcessEnv = { ...process.env, ...(input.env ?? {}), DOTNET_CLI_TELEMETRY_OPTOUT: '1', DOTNET_NOLOGO: '1' };
    let baselineTests: TestOutcome[] | null = null;
    if (input.testTarget) {
      const startedAt = now();
      const resultsDir = path.join(tempDir, 'TestResults', 'baseline');
      const result = await run('dotnet', ['test', path.join(tempDir, input.testTarget), '--nologo', '--logger', 'trx;LogFileName=baseline.trx', '--results-directory', resultsDir], { cwd: tempDir, env, timeoutMs });
      if (result.spawnError || result.timedOut) {
        step('functional-test', 'skipped', `Baseline test run could not complete: ${result.spawnError ?? 'timed out'}`, commandDetail(result), startedAt);
        return finish('manual_verification_required', 'The baseline test run could not complete, so nothing can be compared.');
      }
      baselineTests = await readTrx(resultsDir);
      if (!baselineTests) {
        step('functional-test', 'skipped', 'Baseline test run produced no readable results', commandDetail(result), startedAt);
        return finish('manual_verification_required', 'The baseline test results could not be read.');
      }
    }

    // ---- FIX: apply the proposal to the copy, only onto the exact bytes it was made from. ----------
    const target = path.join(projectPath, input.remediation.proposedChange.file);
    const buildStarted = now();
    const current = await readFile(target, 'utf8').catch(() => null);
    if (current === null || sha256(current) !== input.remediation.rollback.originalSha256) {
      step('build', 'failed', `The proposal was made from a different version of ${input.remediation.proposedChange.file}; it was not applied.`, { expectedSha256: input.remediation.rollback.originalSha256, actualSha256: current === null ? null : sha256(current) }, buildStarted);
      return finish('verification_failed', 'Source changed since the proposal was generated.');
    }
    await writeFile(target, input.remediation.proposedChange.after, 'utf8');
    appliedTo = path.posix.join(input.projectDir.replace(/\\/g, '/'), input.remediation.proposedChange.file);

    // ---- BUILD -------------------------------------------------------------------------------------
    const build = await run('dotnet', ['build', path.join(tempDir, input.buildTarget), '--nologo', '-v', 'q'], { cwd: tempDir, env, timeoutMs });
    if (build.spawnError || build.timedOut) {
      step('build', 'skipped', `Build could not complete: ${build.spawnError ?? 'timed out'}`, commandDetail(build), buildStarted);
      return finish('manual_verification_required', 'The build could not be run.');
    }
    if (build.exitCode !== 0) {
      step('build', 'failed', `dotnet build failed (exit ${build.exitCode}) after applying the fix`, { ...commandDetail(build), errors: compilerErrors(build) }, buildStarted);
      return finish('verification_failed', 'The fixed tree does not build.');
    }
    step('build', 'passed', `dotnet build succeeded with the fix applied to ${input.remediation.proposedChange.file}`, commandDetail(build), buildStarted);

    // ---- FUNCTIONAL TEST -----------------------------------------------------------------------------
    let afterTests: TestOutcome[] | null = null;
    if (input.testTarget && baselineTests) {
      const startedAt = now();
      const resultsDir = path.join(tempDir, 'TestResults', 'after');
      const result = await run('dotnet', ['test', path.join(tempDir, input.testTarget), '--nologo', '--logger', 'trx;LogFileName=after.trx', '--results-directory', resultsDir], { cwd: tempDir, env, timeoutMs });
      if (result.spawnError || result.timedOut) {
        step('functional-test', 'skipped', `Test run could not complete: ${result.spawnError ?? 'timed out'}`, commandDetail(result), startedAt);
        return finish('manual_verification_required', 'The test run after the fix could not complete.');
      }
      afterTests = await readTrx(resultsDir);
      if (!afterTests) {
        step('functional-test', 'skipped', 'Test run produced no readable results', commandDetail(result), startedAt);
        return finish('manual_verification_required', 'The test results after the fix could not be read.');
      }
      const comparison = compareTests(baselineTests, afterTests);
      const outcome = comparison.regressions.length === 0 && afterTests.length > 0 ? 'passed' : 'failed';
      step(
        'functional-test',
        outcome,
        outcome === 'passed'
          ? `${comparison.passedAfter}/${afterTests.length} tests pass; no test that passed before the fix fails after it${comparison.improvements.length ? ` (${comparison.improvements.length} now pass that failed before)` : ''}`
          : `${comparison.regressions.length} test(s) passed before the fix and fail after it: ${comparison.regressions.slice(0, 5).join(', ')}`,
        { ...comparison, exitCode: result.exitCode, durationMs: result.durationMs },
        startedAt,
      );
      if (outcome === 'failed') return finish('verification_failed', 'The fix broke tests that passed before it.');
    } else {
      step('functional-test', 'skipped', 'No test project was given, so functional behaviour was not checked', {}, now());
    }

    // ---- SECURITY RE-CHECK: the analyzer over the fixed tree, then the security tests for the finding.
    const recheckStarted = now();
    const fixedFiles = await readTree(projectPath);
    const fixedFindings = staticFindings(fixedFiles);
    const stillThere = fixedFindings.find((f) => f.fingerprint === input.finding.fingerprint);
    const changedFile = input.remediation.proposedChange.file.replace(/\\/g, '/');
    const sameRuleInFile = fixedFindings.filter((f) => f.ruleId === input.finding.ruleId && f.path === changedFile && overlapsChange(f, input.remediation));
    const staticOutcome = !stillThere && sameRuleInFile.length === 0 ? 'passed' : 'failed';
    step(
      'security-recheck',
      staticOutcome,
      staticOutcome === 'passed'
        ? `Static re-check: ${input.finding.ruleId} is no longer reported at ${changedFile}:${input.remediation.originalFinding.startLine}`
        : `Static re-check: the weakness is still reported in ${changedFile} after the fix`,
      { mode: 'static', fingerprintStillPresent: Boolean(stillThere), remaining: sameRuleInFile.map((f) => `${f.path}:${f.startLine}`), findingsAfter: fixedFindings.length },
      recheckStarted,
    );
    if (staticOutcome === 'failed') return finish('verification_failed', 'The analyzer still reports the weakness after the fix.');

    if (input.securityTestFilter && input.testTarget) {
      const startedAt = now();
      const result = await run('dotnet', ['test', path.join(tempDir, input.testTarget), '--nologo', '--no-build', '--filter', input.securityTestFilter], { cwd: tempDir, env, timeoutMs });
      if (result.spawnError || result.timedOut) {
        step('security-recheck', 'skipped', `Security tests could not complete: ${result.spawnError ?? 'timed out'}`, { mode: 'tests', filter: input.securityTestFilter, ...commandDetail(result) }, startedAt);
        return finish('manual_verification_required', 'The security tests could not be run.');
      }
      const counts = testCounts(result.stdout);
      const outcome = result.exitCode === 0 && counts.total > 0 ? 'passed' : 'failed';
      step(
        'security-recheck',
        outcome,
        outcome === 'passed'
          ? `Security tests (${input.securityTestFilter}) pass against the fixed twin: ${counts.passed}/${counts.total}`
          : `Security tests (${input.securityTestFilter}) ${counts.total === 0 ? 'matched nothing' : `failed: ${counts.failed}/${counts.total}`}`,
        { mode: 'tests', filter: input.securityTestFilter, ...counts, exitCode: result.exitCode, durationMs: result.durationMs },
        startedAt,
      );
      if (outcome === 'failed') return finish('verification_failed', 'The security tests still fail against the fixed tree.');
    }

    // ---- REGRESSION: no finding that was not there before. -------------------------------------------
    const regressionStarted = now();
    const baselinePrints = new Set(baselineFindings.map((f) => f.fingerprint));
    const introduced = fixedFindings.filter((f) => !baselinePrints.has(f.fingerprint));
    const removed = baselineFindings.filter((f) => !fixedFindings.some((g) => g.fingerprint === f.fingerprint));
    const regressionOutcome = introduced.length === 0 ? 'passed' : 'failed';
    step(
      'regression',
      regressionOutcome,
      regressionOutcome === 'passed'
        ? `No new finding in the fixed tree (${removed.length} removed, ${fixedFindings.length} remain)`
        : `${introduced.length} new finding(s) appeared after the fix: ${introduced.slice(0, 5).map((f) => `${f.ruleId} at ${f.path}:${f.startLine}`).join('; ')}`,
      { introduced: introduced.map((f) => ({ ruleId: f.ruleId, path: f.path, line: f.startLine })), removed: removed.map((f) => ({ ruleId: f.ruleId, path: f.path, line: f.startLine })), baseline: baselineFindings.length, after: fixedFindings.length },
      regressionStarted,
    );
    if (regressionOutcome === 'failed') return finish('verification_failed', 'The fix introduced new findings.');

    // ---- COMPARE: the whole picture, before and after. -----------------------------------------------
    const allPassed = steps.every((s) => s.outcome === 'passed' || s.outcome === 'skipped');
    const functionalChecked = Boolean(input.testTarget && afterTests);
    const compareOutcome = allPassed && functionalChecked ? 'passed' : 'failed';
    step(
      'compare',
      compareOutcome,
      compareOutcome === 'passed'
        ? `Before: ${baselineFindings.length} finding(s), ${baselineTests ? passedCount(baselineTests) : '?'} passing test(s). After: ${fixedFindings.length} finding(s), ${afterTests ? passedCount(afterTests) : '?'} passing test(s). Build, tests, re-check and regression all passed.`
        : functionalChecked
          ? 'At least one step did not pass'
          : 'Functional behaviour was not tested, so the fix cannot be called resolved',
      { findingsBefore: baselineFindings.length, findingsAfter: fixedFindings.length, testsBefore: baselineTests ? summarise(baselineTests) : null, testsAfter: afterTests ? summarise(afterTests) : null },
      now(),
    );
    if (compareOutcome !== 'passed') return finish(functionalChecked ? 'verification_failed' : 'manual_verification_required', 'Verification did not reach a full pass.');
    return finish('resolved', `Fix verified in a temporary copy: build, functional tests, security re-check and regression all passed for ${changedFile}.`);
  } finally {
    if (!input.keepTempDir) await rm(tempDir, { recursive: true, force: true }).catch(() => undefined);
  }

  function finish(status: VerifyStatus, summary: string): DotnetVerifyReport {
    return { status, steps, summary, tempDir: input.keepTempDir ? tempDir : null, appliedTo };
  }
}

/** The one rule about applying: SAFE_TO_AUTOFIX at LOW/MEDIUM, or REVIEW_BEFORE_FIX with a named approver. */
export function applyGate(remediation: Remediation, approvedBy: string | null): { ok: true } | { ok: false; reason: string } {
  if (remediation.classification === 'MANUAL_REMEDIATION') {
    return { ok: false, reason: 'the remediation is MANUAL_REMEDIATION; there is no mechanical change to apply' };
  }
  if (remediation.compatibilityRisk === 'HIGH') {
    return { ok: false, reason: 'the change carries a HIGH compatibility risk and is never applied by the engine' };
  }
  if (isAutoApplicable(remediation.classification, remediation.compatibilityRisk)) return { ok: true };
  if (remediation.classification === 'REVIEW_BEFORE_FIX' && approvedBy) return { ok: true };
  return { ok: false, reason: 'the change is REVIEW_BEFORE_FIX and nobody has approved it' };
}

// ------------------------------------------------------------------------------------------------

interface StaticFinding {
  fingerprint: string;
  ruleId: string;
  path: string;
  startLine: number;
  endLine: number;
}

/** The rule engine's findings over a tree with their line-independent fingerprints. */
export function staticFindings(files: Record<string, string>): StaticFinding[] {
  const sast = scanFiles(files);
  const fingerprints = assignFingerprints(
    sast.findings.map((f) => ({
      ruleId: f.ruleId,
      language: f.language ?? languageOfPath(f.location.path) ?? 'js',
      location: { path: f.location.path, startLine: f.location.startLine, startCol: f.location.startCol },
    })),
    files,
  );
  return sast.findings.map((f, i) => ({ fingerprint: fingerprints[i], ruleId: f.ruleId, path: f.location.path, startLine: f.location.startLine, endLine: f.location.endLine }));
}

/** Does a finding sit inside the lines the proposal touched (with a little slack for inserted lines)? */
function overlapsChange(finding: StaticFinding, remediation: Remediation): boolean {
  const from = remediation.originalFinding.startLine - 2;
  const to = remediation.originalFinding.endLine + 4;
  return finding.startLine >= from && finding.startLine <= to;
}

export async function readTree(root: string, base = root): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  const entries = await readdir(root, { withFileTypes: true });
  for (const entry of entries) {
    if (EXCLUDED_DIRS.has(entry.name)) continue;
    const full = path.join(root, entry.name);
    if (entry.isDirectory()) Object.assign(out, await readTree(full, base));
    else if (/\.(cs|cshtml|razor|config|json|xml|csproj|props|targets)$/i.test(entry.name)) {
      out[path.relative(base, full).replace(/\\/g, '/')] = await readFile(full, 'utf8');
    }
  }
  return out;
}

function sha256(text: string): string {
  return createHash('sha256').update(text).digest('hex');
}

/** The .trx files under a results directory, parsed into per-test outcomes. Null when there is none. */
export async function readTrx(resultsDir: string): Promise<TestOutcome[] | null> {
  let names: string[];
  try {
    names = (await readdir(resultsDir)).filter((n) => n.endsWith('.trx'));
  } catch {
    return null;
  }
  if (!names.length) return null;
  const outcomes: TestOutcome[] = [];
  for (const name of names) outcomes.push(...parseTrx(await readFile(path.join(resultsDir, name), 'utf8')));
  return outcomes;
}

export function parseTrx(xml: string): TestOutcome[] {
  const out: TestOutcome[] = [];
  const re = /<UnitTestResult\b([^>]*)>/g;
  for (let m = re.exec(xml); m; m = re.exec(xml)) {
    const attrs = m[1];
    const name = /\btestName="([^"]*)"/.exec(attrs)?.[1];
    const outcome = /\boutcome="([^"]*)"/.exec(attrs)?.[1];
    if (name && outcome) out.push({ name: decodeXml(name), outcome });
  }
  return out;
}

function decodeXml(text: string): string {
  return text.replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
}

export interface TestComparison {
  passedBefore: number;
  passedAfter: number;
  failedAfter: number;
  /** Passed before the fix, fail after it: the fix broke something. */
  regressions: string[];
  /** Failed before the fix, pass after it: what the fix repaired. */
  improvements: string[];
  /** Ran before, missing after: a test that vanished cannot be called passing. */
  missing: string[];
}

export function compareTests(before: TestOutcome[], after: TestOutcome[]): TestComparison {
  const afterBy = new Map(after.map((t) => [t.name, t.outcome]));
  const regressions: string[] = [];
  const improvements: string[] = [];
  const missing: string[] = [];
  for (const t of before) {
    const now = afterBy.get(t.name);
    if (now === undefined) {
      if (t.outcome === 'Passed') missing.push(t.name);
      continue;
    }
    if (t.outcome === 'Passed' && now !== 'Passed') regressions.push(t.name);
    if (t.outcome !== 'Passed' && now === 'Passed') improvements.push(t.name);
  }
  return {
    passedBefore: passedCount(before),
    passedAfter: passedCount(after),
    failedAfter: after.filter((t) => t.outcome === 'Failed').length,
    regressions: [...regressions, ...missing.map((n) => `${n} (missing after the fix)`)],
    improvements,
    missing,
  };
}

function passedCount(tests: TestOutcome[]): number {
  return tests.filter((t) => t.outcome === 'Passed').length;
}

function summarise(tests: TestOutcome[]): { total: number; passed: number; failed: number } {
  return { total: tests.length, passed: passedCount(tests), failed: tests.filter((t) => t.outcome === 'Failed').length };
}

/** `Passed! - Failed: 0, Passed: 4, Skipped: 0, Total: 4` from the console logger, or `Total tests: N` on older SDKs. */
export function testCounts(stdout: string): { total: number; passed: number; failed: number } {
  const totals = { total: 0, passed: 0, failed: 0 };
  const re = /Failed:\s*(\d+),\s*Passed:\s*(\d+),\s*Skipped:\s*(\d+),\s*Total:\s*(\d+)/g;
  for (let m = re.exec(stdout); m; m = re.exec(stdout)) {
    totals.failed += Number(m[1]);
    totals.passed += Number(m[2]);
    totals.total += Number(m[4]);
  }
  if (!totals.total) {
    const total = /Total tests:\s*(\d+)/.exec(stdout);
    const passed = /Passed:\s*(\d+)/.exec(stdout);
    const failed = /Failed:\s*(\d+)/.exec(stdout);
    if (total) totals.total = Number(total[1]);
    if (passed) totals.passed = Number(passed[1]);
    if (failed) totals.failed = Number(failed[1]);
  }
  return totals;
}

function compilerErrors(result: CommandResult): string[] {
  return [...new Set((result.stdout + '\n' + result.stderr).split(/\r?\n/).filter((l) => /\berror\s+[A-Z]{1,3}\d+\b/.test(l)).map((l) => l.trim()))].slice(0, 20);
}

function commandDetail(result: CommandResult): Record<string, unknown> {
  const tail = (text: string) => text.split(/\r?\n/).filter(Boolean).slice(-30).join('\n');
  return { exitCode: result.exitCode, durationMs: result.durationMs, timedOut: result.timedOut, stdoutTail: tail(result.stdout), stderrTail: tail(result.stderr), ...(result.spawnError ? { spawnError: result.spawnError } : {}) };
}

/** The real runner: spawn without a shell, capture both streams, kill on timeout. */
export const spawnRunner: CommandRunner = (command, args, options) =>
  new Promise((resolve) => {
    const started = Date.now();
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(command, args, { cwd: options.cwd, env: options.env, shell: false, windowsHide: true });
    } catch (error) {
      resolve({ exitCode: null, stdout, stderr, durationMs: Date.now() - started, timedOut, spawnError: error instanceof Error ? error.message : String(error) });
      return;
    }
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill();
    }, options.timeoutMs);
    child.stdout?.on('data', (chunk: Buffer) => (stdout += chunk.toString('utf8')));
    child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString('utf8')));
    child.on('error', (error) => {
      clearTimeout(timer);
      resolve({ exitCode: null, stdout, stderr, durationMs: Date.now() - started, timedOut, spawnError: error.message });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ exitCode: code, stdout, stderr, durationMs: Date.now() - started, timedOut });
    });
  });

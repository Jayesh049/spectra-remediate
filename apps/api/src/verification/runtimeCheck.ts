/**
 * What the running application says about a fix (Remediate search, 4 Oct 2026).
 *
 * The static proof shows the weakness is gone from the code. This shows the application still works,
 * run twice in the container: once on the project as it is, once with the fix applied.
 *
 * Three sources of evidence, all of them the project's own:
 *   1. it answers      the app starts and answers on the paths it answered on before;
 *   2. its own tests   the project's test command, before and after (verification/containerRunner);
 *   3. its own checks  named checks the project carries in spectra.checks.json, written by the team
 *                      that owns the code, run before and after.
 * SPECTRA never writes requests of its own here: every request sent comes from the project.
 *
 * A check that cannot run (no test command, no checks file, the app did not start) is recorded as
 * not run, with the reason. It is never counted as a pass.
 */

export type CheckStatus = 'passed' | 'failed' | 'not_run';

/**
 * One check a project carries in spectra.checks.json. `kind` says how to read it:
 *   behaviour  the application works: it must pass before the fix and still pass after;
 *   security   the weakness is closed: it must pass after the fix, and failing before is the
 *              evidence that the fix is what changed it.
 */
export interface ProjectCheck {
  id: string;
  title: string;
  kind: 'behaviour' | 'security';
  request: {
    method: string;
    path: string;
    headers?: Record<string, string>;
    body?: string;
  };
  expect: {
    status?: number[];
    bodyContains?: string[];
    bodyExcludes?: string[];
  };
}

export interface CheckOutcome {
  id: string;
  title: string;
  kind: ProjectCheck['kind'];
  status: CheckStatus;
  detail: string;
}

const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
const MAX_CHECKS = 100;
const MAX_BODY = 64 * 1024;

/**
 * Read spectra.checks.json from the project. Anything malformed is refused with the reason rather
 * than half-read, so a project cannot be told its checks ran when they did not.
 */
export function parseProjectChecks(text: string): { checks: ProjectCheck[] } | { error: string } {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch (error) {
    return { error: `spectra.checks.json is not valid JSON: ${error instanceof Error ? error.message : String(error)}` };
  }
  const list = Array.isArray(data) ? data : (data as { checks?: unknown })?.checks;
  if (!Array.isArray(list)) return { error: 'spectra.checks.json must be a list of checks, or an object with a "checks" list.' };
  if (list.length > MAX_CHECKS) return { error: `spectra.checks.json has ${list.length} checks; at most ${MAX_CHECKS} are run.` };

  const checks: ProjectCheck[] = [];
  const ids = new Set<string>();
  for (const [i, raw] of list.entries()) {
    const at = `check ${i + 1}`;
    if (!raw || typeof raw !== 'object') return { error: `${at} is not an object.` };
    const c = raw as Record<string, unknown>;
    const id = typeof c.id === 'string' ? c.id.trim() : '';
    if (!/^[\w.-]{1,64}$/.test(id)) return { error: `${at} needs an id of letters, digits, dots, dashes or underscores.` };
    if (ids.has(id)) return { error: `two checks share the id "${id}".` };
    ids.add(id);
    if (c.kind !== 'behaviour' && c.kind !== 'security') return { error: `${at} (${id}) needs kind "behaviour" or "security".` };
    const request = c.request as Record<string, unknown> | undefined;
    if (!request || typeof request !== 'object') return { error: `${at} (${id}) needs a request.` };
    const method = String(request.method ?? 'GET').toUpperCase();
    if (!METHODS.includes(method)) return { error: `${at} (${id}) uses method ${method}; allowed: ${METHODS.join(', ')}.` };
    const path = typeof request.path === 'string' ? request.path : '';
    if (!path.startsWith('/')) return { error: `${at} (${id}) needs a request path starting with "/".` };
    if (request.body !== undefined && (typeof request.body !== 'string' || request.body.length > MAX_BODY)) {
      return { error: `${at} (${id}) has a body that is not text or is larger than ${MAX_BODY} bytes.` };
    }
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries((request.headers as Record<string, unknown>) ?? {})) {
      if (typeof v !== 'string') return { error: `${at} (${id}) header ${k} must be text.` };
      headers[k] = v;
    }
    const expect = (c.expect as Record<string, unknown>) ?? {};
    const strings = (value: unknown, field: string): string[] | string => {
      if (value === undefined) return [];
      if (!Array.isArray(value) || value.some((s) => typeof s !== 'string')) return `${at} (${id}) ${field} must be a list of text.`;
      return value as string[];
    };
    const contains = strings(expect.bodyContains, 'bodyContains');
    if (typeof contains === 'string') return { error: contains };
    const excludes = strings(expect.bodyExcludes, 'bodyExcludes');
    if (typeof excludes === 'string') return { error: excludes };
    const status = expect.status === undefined ? [] : Array.isArray(expect.status) ? expect.status : [expect.status];
    if (status.some((s) => typeof s !== 'number' || !Number.isInteger(s) || s < 100 || s > 599)) return { error: `${at} (${id}) expect.status must be HTTP status numbers.` };
    if (!status.length && !contains.length && !excludes.length) return { error: `${at} (${id}) says nothing to check: give expect.status, bodyContains or bodyExcludes.` };

    checks.push({
      id,
      title: typeof c.title === 'string' && c.title.trim() ? c.title.trim() : id,
      kind: c.kind,
      request: { method, path, headers, body: typeof request.body === 'string' ? request.body : undefined },
      expect: { status: status as number[], bodyContains: contains, bodyExcludes: excludes },
    });
  }
  return { checks };
}

const READ_LIMIT = 256 * 1024;

/** Run the project's checks against the running app. Every request comes from the project's own file. */
export async function runProjectChecks(
  baseUrl: string,
  checks: readonly ProjectCheck[],
  options: { timeoutMs?: number; fetchImpl?: typeof fetch } = {}
): Promise<CheckOutcome[]> {
  const call = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 20_000;
  const outcomes: CheckOutcome[] = [];

  for (const check of checks) {
    const head = { id: check.id, title: check.title, kind: check.kind };
    let response: Response;
    try {
      response = await call(`${baseUrl}${check.request.path}`, {
        method: check.request.method,
        headers: check.request.headers,
        body: check.request.body,
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (error) {
      outcomes.push({ ...head, status: 'not_run', detail: `The app did not answer: ${error instanceof Error ? error.message : String(error)}` });
      continue;
    }
    const body = (await response.text().catch(() => '')).slice(0, READ_LIMIT);
    const reasons: string[] = [];
    const { status, bodyContains = [], bodyExcludes = [] } = check.expect;
    if (status?.length && !status.includes(response.status)) reasons.push(`answered ${response.status}, expected ${status.join(' or ')}`);
    for (const text of bodyContains) if (!body.includes(text)) reasons.push(`the answer does not contain ${JSON.stringify(text)}`);
    for (const text of bodyExcludes) if (body.includes(text)) reasons.push(`the answer still contains ${JSON.stringify(text)}`);
    outcomes.push(
      reasons.length
        ? { ...head, status: 'failed', detail: `${check.request.method} ${check.request.path}: ${reasons.join('; ')}.` }
        : { ...head, status: 'passed', detail: `${check.request.method} ${check.request.path}: answered as the project expects.` }
    );
  }
  return outcomes;
}

export interface RuntimeEvidence {
  check: 'app-answers' | 'project-tests' | 'project-checks';
  status: CheckStatus;
  detail: string;
  evidence?: Record<string, unknown>;
}

export interface RunOutcome {
  /** Did the application answer at all after it was started? */
  answered: boolean;
  /** The project's own test command: passed, failed, or not run. */
  tests: CheckStatus;
  testDetail: string;
  /** The project's own checks, by id. */
  checks: CheckOutcome[];
  checksDetail: string;
}

/**
 * Compare the run before the fix with the run after it. The rules, in plain words:
 *   - the app must still answer;
 *   - a test or check that passed before must pass after: a fix may not break what worked;
 *   - a security check must pass after. One that failed before and passes now is the strongest
 *     evidence the fix changed the application's behaviour, and is reported as such.
 */
export function compareRuns(before: RunOutcome, after: RunOutcome): RuntimeEvidence[] {
  const evidence: RuntimeEvidence[] = [];

  evidence.push(
    !before.answered
      ? { check: 'app-answers', status: 'not_run', detail: 'The application did not answer before the fix either, so starting it proves nothing about this change.' }
      : after.answered
        ? { check: 'app-answers', status: 'passed', detail: 'The application started and answered after the fix, as it did before.' }
        : { check: 'app-answers', status: 'failed', detail: 'The application answered before the fix but not after it.' }
  );

  evidence.push(
    before.tests === 'not_run' || after.tests === 'not_run'
      ? { check: 'project-tests', status: 'not_run', detail: before.testDetail || after.testDetail || 'The project has no test command.' }
      : before.tests === 'failed'
        ? { check: 'project-tests', status: 'not_run', detail: `The project's own tests already failed before the fix, so they cannot say whether this change broke anything. ${before.testDetail}` }
        : after.tests === 'passed'
          ? { check: 'project-tests', status: 'passed', detail: "The project's own tests passed before the fix and still pass after it." }
          : { check: 'project-tests', status: 'failed', detail: `The project's own tests passed before the fix and fail after it. ${after.testDetail}` }
  );

  if (!before.checks.length && !after.checks.length) {
    evidence.push({ check: 'project-checks', status: 'not_run', detail: before.checksDetail || after.checksDetail || 'The project carries no spectra.checks.json.' });
    return evidence;
  }

  const beforeById = new Map(before.checks.map((c) => [c.id, c]));
  const broke: string[] = [];
  const stillFailing: string[] = [];
  const closed: string[] = [];
  const ran: string[] = [];
  for (const now of after.checks) {
    const was = beforeById.get(now.id);
    if (now.status === 'not_run') continue;
    ran.push(now.id);
    if (now.status === 'failed') {
      if (was?.status === 'passed') broke.push(`${now.id} (${now.detail})`);
      else if (now.kind === 'security') stillFailing.push(`${now.id} (${now.detail})`);
      continue;
    }
    if (now.kind === 'security' && was?.status === 'failed') closed.push(now.id);
  }

  const detail = [
    closed.length ? `${closed.length} of the project's security checks failed before the fix and pass after it: ${closed.join(', ')}.` : '',
    broke.length ? `The fix broke ${broke.length} check(s) that passed before: ${broke.join('; ')}.` : '',
    stillFailing.length ? `${stillFailing.length} security check(s) still fail: ${stillFailing.join('; ')}.` : '',
  ]
    .filter(Boolean)
    .join(' ');

  evidence.push(
    !ran.length
      ? { check: 'project-checks', status: 'not_run', detail: "None of the project's checks could run against the application." }
      : broke.length || stillFailing.length
        ? { check: 'project-checks', status: 'failed', detail, evidence: { broke, stillFailing } }
        : { check: 'project-checks', status: 'passed', detail: detail || `All ${ran.length} of the project's checks pass, as they did before.`, evidence: { closed, ran } }
  );
  return evidence;
}

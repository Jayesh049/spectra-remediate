/**
 * What the running application says about a fix (Remediate search, 4 Oct 2026): reading the checks a
 * project carries, running them, and comparing the run before the fix with the run after it. A fix
 * that breaks the app, breaks a check, or leaves a security check failing is never called proven.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { compareRuns, parseProjectChecks, runProjectChecks, type CheckOutcome, type ProjectCheck, type RunOutcome } from '../src/verification/runtimeCheck';

const checksFile = (checks: unknown[]) => JSON.stringify({ checks });

const LOGIN: ProjectCheck = {
  id: 'login-works',
  title: 'A customer can sign in',
  kind: 'behaviour',
  request: { method: 'POST', path: '/api/login', headers: { 'content-type': 'application/json' }, body: '{"user":"demo"}' },
  expect: { status: [200], bodyContains: ['token'] },
};

const run = (over: Partial<RunOutcome> = {}): RunOutcome => ({ answered: true, tests: 'passed', testDetail: '', checks: [], checksDetail: '', ...over });
const outcome = (id: string, status: CheckOutcome['status'], kind: CheckOutcome['kind'] = 'security'): CheckOutcome => ({ id, title: id, kind, status, detail: `${id} ${status}` });

describe('the checks a project carries', () => {
  test('a well-formed file is read, with its defaults', () => {
    const result = parseProjectChecks(checksFile([{ id: 'home', kind: 'behaviour', request: { path: '/' }, expect: { status: 200 } }]));
    assert.ok('checks' in result, JSON.stringify(result));
    if (!('checks' in result)) return;
    assert.deepEqual(result.checks[0], {
      id: 'home',
      title: 'home',
      kind: 'behaviour',
      request: { method: 'GET', path: '/', headers: {}, body: undefined },
      expect: { status: [200], bodyContains: [], bodyExcludes: [] },
    });
  });

  test('a file that cannot be trusted is refused with the reason, never half-read', () => {
    const refusals: Array<[string, RegExp]> = [
      ['{ not json', /not valid JSON/],
      [JSON.stringify({ checks: 'all of them' }), /must be a list/],
      [checksFile([{ id: 'a b', kind: 'behaviour', request: { path: '/' }, expect: { status: 200 } }]), /needs an id/],
      [checksFile([{ id: 'x', kind: 'guess', request: { path: '/' }, expect: { status: 200 } }]), /kind "behaviour" or "security"/],
      [checksFile([{ id: 'x', kind: 'security', request: { path: 'nope' }, expect: { status: 200 } }]), /path starting with/],
      [checksFile([{ id: 'x', kind: 'security', request: { method: 'TRACE', path: '/' }, expect: { status: 200 } }]), /method TRACE/],
      [checksFile([{ id: 'x', kind: 'security', request: { path: '/' }, expect: {} }]), /says nothing to check/],
      [checksFile([{ id: 'x', kind: 'security', request: { path: '/' }, expect: { status: 999 } }]), /HTTP status numbers/],
      [checksFile([{ id: 'x', kind: 'security', request: { path: '/' }, expect: { status: 200 } }, { id: 'x', kind: 'security', request: { path: '/a' }, expect: { status: 200 } }]), /share the id/],
    ];
    for (const [text, expected] of refusals) {
      const result = parseProjectChecks(text);
      assert.ok('error' in result, text.slice(0, 40));
      if ('error' in result) assert.match(result.error, expected, text.slice(0, 60));
    }
  });
});

describe('running the project\'s checks', () => {
  const answer = (body: string, status = 200) => (async () => new Response(body, { status })) as unknown as typeof fetch;

  test('a check passes when the answer is what the project expects', async () => {
    const [result] = await runProjectChecks('http://127.0.0.1:1', [LOGIN], { fetchImpl: answer('{"token":"abc"}') });
    assert.equal(result.status, 'passed');
  });

  test('the wrong status, a missing phrase or a phrase that should be gone each fail, and say why', async () => {
    const [wrongStatus] = await runProjectChecks('http://127.0.0.1:1', [LOGIN], { fetchImpl: answer('{"token":"abc"}', 500) });
    assert.equal(wrongStatus.status, 'failed');
    assert.match(wrongStatus.detail, /answered 500, expected 200/);

    const [missing] = await runProjectChecks('http://127.0.0.1:1', [LOGIN], { fetchImpl: answer('{}') });
    assert.match(missing.detail, /does not contain "token"/);

    const leak: ProjectCheck = { ...LOGIN, id: 'no-stack', kind: 'security', expect: { bodyExcludes: ['at System.'] } };
    const [still] = await runProjectChecks('http://127.0.0.1:1', [leak], { fetchImpl: answer('Error: at System.Data...') });
    assert.equal(still.status, 'failed');
    assert.match(still.detail, /still contains "at System\."/);
  });

  test('an app that does not answer makes the check "not run", never a pass or a fail', async () => {
    const [result] = await runProjectChecks('http://127.0.0.1:1', [LOGIN], {
      fetchImpl: (async () => {
        throw new Error('ECONNREFUSED');
      }) as unknown as typeof fetch,
    });
    assert.equal(result.status, 'not_run');
    assert.match(result.detail, /did not answer/);
  });

  test('the request sent is exactly the one the project wrote', async () => {
    const seen: Array<{ url: string; init: RequestInit }> = [];
    await runProjectChecks('http://127.0.0.1:9', [LOGIN], {
      fetchImpl: (async (url: string, init: RequestInit) => {
        seen.push({ url, init });
        return new Response('{"token":"x"}');
      }) as unknown as typeof fetch,
    });
    assert.equal(seen[0].url, 'http://127.0.0.1:9/api/login');
    assert.equal(seen[0].init.method, 'POST');
    assert.equal(seen[0].init.body, '{"user":"demo"}');
    assert.deepEqual(seen[0].init.headers, { 'content-type': 'application/json' });
  });
});

describe('comparing the run before the fix with the run after', () => {
  const find = (list: ReturnType<typeof compareRuns>, check: string) => list.find((e) => e.check === check)!;

  test('the app still answers, the tests still pass, the checks still pass', () => {
    const evidence = compareRuns(run({ checks: [outcome('a', 'passed', 'behaviour')] }), run({ checks: [outcome('a', 'passed', 'behaviour')] }));
    assert.deepEqual(evidence.map((e) => e.status), ['passed', 'passed', 'passed']);
  });

  test('a security check that failed before and passes now is reported as the evidence it is', () => {
    const evidence = compareRuns(run({ checks: [outcome('sqli', 'failed')] }), run({ checks: [outcome('sqli', 'passed')] }));
    const checks = find(evidence, 'project-checks');
    assert.equal(checks.status, 'passed');
    assert.match(checks.detail, /failed before the fix and pass after it: sqli/);
  });

  test('a fix that stops the app answering fails', () => {
    assert.equal(find(compareRuns(run(), run({ answered: false })), 'app-answers').status, 'failed');
  });

  test("a fix that breaks the project's own tests fails", () => {
    const evidence = find(compareRuns(run(), run({ tests: 'failed', testDetail: 'npm test exited with 1.' })), 'project-tests');
    assert.equal(evidence.status, 'failed');
    assert.match(evidence.detail, /passed before the fix and fail after/);
  });

  test('a fix that breaks a check that passed before fails', () => {
    const evidence = find(compareRuns(run({ checks: [outcome('cart', 'passed', 'behaviour')] }), run({ checks: [outcome('cart', 'failed', 'behaviour')] })), 'project-checks');
    assert.equal(evidence.status, 'failed');
    assert.match(evidence.detail, /broke 1 check/);
  });

  test('a security check that still fails after the fix fails', () => {
    const evidence = find(compareRuns(run({ checks: [outcome('sqli', 'failed')] }), run({ checks: [outcome('sqli', 'failed')] })), 'project-checks');
    assert.equal(evidence.status, 'failed');
    assert.match(evidence.detail, /still fail/);
  });

  test('tests that already failed before the fix cannot judge it, and say so', () => {
    const evidence = find(compareRuns(run({ tests: 'failed', testDetail: 'two tests were already red.' }), run({ tests: 'failed' })), 'project-tests');
    assert.equal(evidence.status, 'not_run');
    assert.match(evidence.detail, /already failed before the fix/);
  });

  test('nothing to run is "not run" with the reason, never a pass', () => {
    const evidence = compareRuns(run({ answered: false, tests: 'not_run', testDetail: 'The project has no test command.', checksDetail: 'no spectra.checks.json' }), run({ answered: false, tests: 'not_run' }));
    assert.deepEqual(evidence.map((e) => e.status), ['not_run', 'not_run', 'not_run']);
    assert.match(find(evidence, 'app-answers').detail, /did not answer before the fix either/);
  });
});

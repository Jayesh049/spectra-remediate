/**
 * Checks without scripts (7 October 2026): the one evaluator the runtime checks and the API client
 * share, the jsonEquals expectation, strict reading of a request's checks, and how outcomes are worded.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { evaluateChecks, parseChecks } from '../src/services/apiClient/checks';
import { ApiClientError } from '../src/services/apiClient/errors';
import type { SendResult } from '../src/services/apiClient/send';
import { evaluateExpect, jsonPathValue, sameJson } from '../src/verification/runtimeCheck';

const headers = (pairs: Record<string, string> = {}) => new Headers(pairs);

describe('evaluateExpect: the words the project reads, unchanged', () => {
  test('status, statusBelow, body and header expectations keep their wording', () => {
    const response = { status: 500, headers: headers({ server: 'Kestrel', 'content-type': 'text/html' }), body: 'Server error: stack trace' };
    const reasons = evaluateExpect({ status: [200, 204], statusBelow: 500, bodyContains: ['ok'], bodyExcludes: ['stack trace'], headersAbsent: ['Server'], headersPresent: ['X-Content-Type-Options'] }, response);
    assert.deepEqual(reasons, [
      'answered 500, expected 200 or 204',
      'answered 500, expected a status below 500',
      'the answer does not contain "ok"',
      'the answer still contains "stack trace"',
      'the answer still has the Server header (Kestrel)',
      'the answer has no X-Content-Type-Options header',
    ]);
    assert.deepEqual(evaluateExpect({ status: [200] }, { status: 200, headers: headers(), body: '' }), []);
  });

  test('jsonEquals reads a value at a path, in JSON terms', () => {
    const body = JSON.stringify({ ok: true, data: { items: [{ id: 7, tags: ['a', 'b'] }], count: 1 }, name: 'x' });
    const response = { status: 200, headers: headers(), body };
    assert.deepEqual(evaluateExpect({ jsonEquals: [{ path: 'ok', value: true }, { path: 'data.items[0].id', value: 7 }, { path: 'data.items[0].tags', value: ['a', 'b'] }] }, response), []);
    assert.deepEqual(evaluateExpect({ jsonEquals: [{ path: 'data.count', value: '1' }] }, response), ["the answer's JSON at data.count is 1, expected \"1\""]);
    assert.deepEqual(evaluateExpect({ jsonEquals: [{ path: 'data.missing', value: 1 }] }, response), ["the answer's JSON has nothing at data.missing"]);
    assert.deepEqual(evaluateExpect({ jsonEquals: [{ path: 'ok', value: true }] }, { ...response, body: 'not json' }), ['the answer is not JSON, so ok cannot be read']);
    assert.deepEqual(evaluateExpect({ jsonEquals: [{ path: '', value: { ok: true, name: 'x', data: { count: 1, items: [{ tags: ['a', 'b'], id: 7 }] } } }] }, response), [], 'key order does not matter');
  });

  test('jsonPathValue and sameJson', () => {
    const doc = { a: { b: [10, { c: null }] }, 'd-e': 1 };
    assert.deepEqual(jsonPathValue(doc, 'a.b[1].c'), { found: true, value: null });
    assert.deepEqual(jsonPathValue(doc, '$.a.b[0]'), { found: true, value: 10 });
    assert.deepEqual(jsonPathValue(doc, 'a.b.1'), { found: true, value: { c: null } });
    assert.deepEqual(jsonPathValue(doc, 'd-e'), { found: true, value: 1 });
    assert.deepEqual(jsonPathValue(doc, 'a.x'), { found: false });
    assert.deepEqual(jsonPathValue(doc, 'a.b[5]'), { found: false });
    assert.deepEqual(jsonPathValue(doc, 'a.b.c'), { found: false }, 'a name is not an index');
    assert.deepEqual(jsonPathValue(doc, ''), { found: true, value: doc });
    assert.equal(sameJson({ a: 1, b: [1, 2] }, { b: [1, 2], a: 1 }), true);
    assert.equal(sameJson(1, '1'), false);
    assert.equal(sameJson(null, undefined), false);
  });
});

describe('reading the checks a request carries', () => {
  test('defaults and the stored shape', () => {
    const checks = parseChecks([{ expect: { status: 200 } }, { id: 'has-token', title: '  Token present ', expect: { jsonEquals: [{ path: 'ok', value: true }], headersPresent: ['content-type'] } }]);
    assert.deepEqual(checks, [
      { id: 'check-1', title: '', expect: { status: [200] } },
      { id: 'has-token', title: 'Token present', expect: { headersPresent: ['content-type'], jsonEquals: [{ path: 'ok', value: true }] } },
    ]);
    assert.deepEqual(parseChecks(undefined), []);
  });

  test('anything malformed is refused whole, with the reason', () => {
    const refusals: Array<[unknown, RegExp]> = [
      ['all', /must be a list/],
      [[{ id: 'a b', expect: { status: 200 } }], /needs an id/],
      [[{ id: 'x', expect: { status: 200 } }, { id: 'x', expect: { status: 201 } }], /share the id/],
      [[{ expect: {} }], /says nothing to check/],
      [[{ expect: { status: 999 } }], /HTTP status numbers/],
      [[{ expect: { statusBelow: 'x' } }], /statusBelow/],
      [[{ expect: { bodyContains: [1] } }], /bodyContains must be a list of text/],
      [[{ expect: { jsonEquals: [{ value: 1 }] } }], /need a path/],
      [[{ expect: { jsonEquals: [{ path: 'a b', value: 1 }] } }], /not a path/],
      [[{ expect: { jsonEquals: [{ path: 'a' }] } }], /needs a value/],
      [Array.from({ length: 51 }, () => ({ expect: { status: 200 } })), /at most 50/],
    ];
    for (const [input, expected] of refusals) {
      assert.throws(() => parseChecks(input), (error: unknown) => error instanceof ApiClientError && error.status === 400 && error.code === 'INVALID_CHECKS' && expected.test(error.message), JSON.stringify(input).slice(0, 60));
    }
  });
});

describe('judging an answer', () => {
  const result = (over: Partial<SendResult> = {}): SendResult => ({
    status: 200,
    statusText: 'OK',
    headers: [
      { key: 'Content-Type', value: 'application/json' },
      { key: 'Set-Cookie', value: 'a=1' },
      { key: 'Set-Cookie', value: 'b=2' },
    ],
    body: { kind: 'text', text: '{"ok":true,"items":[{"id":7}]}', bytes: 29, truncated: false, contentType: 'application/json' },
    timing: { totalMs: 12, firstByteMs: 8 },
    requestBytes: 100,
    redirects: [],
    target: { kind: 'loopback' },
    finalUrl: 'http://localhost:4000/json?x=1',
    sent: { method: 'GET', url: 'http://localhost:4000/json?x=1', headers: [], body: { kind: 'none', bytes: 0, truncated: false, contentType: null } },
    ...over,
  });

  test('passed and failed outcomes name the request and the reasons', () => {
    const checks = parseChecks([
      { id: 'ok', expect: { status: 200, jsonEquals: [{ path: 'items[0].id', value: 7 }], headersPresent: ['set-cookie'] } },
      { id: 'strict', expect: { status: 201, bodyExcludes: ['ok'] } },
    ]);
    const outcomes = evaluateChecks(checks, result());
    assert.deepEqual(outcomes[0], { id: 'ok', title: 'Status is 200, Has a set-cookie header and 1 more', kind: 'behaviour', status: 'passed', detail: 'GET /json?x=1: answered as expected.' });
    assert.deepEqual(outcomes[1], { id: 'strict', title: 'Status is 201, Body does not contain "ok"', kind: 'behaviour', status: 'failed', detail: 'GET /json?x=1: answered 200, expected 201; the answer still contains "ok".' });
  });

  test('a binary answer cannot satisfy a body expectation, and says so', () => {
    const checks = parseChecks([{ id: 'body', expect: { bodyContains: ['ok'] } }, { id: 'status', expect: { status: 200 } }]);
    const outcomes = evaluateChecks(checks, result({ body: { kind: 'base64', base64: 'AAEC', bytes: 3, truncated: false, contentType: 'application/octet-stream' } }));
    assert.equal(outcomes[0].status, 'failed');
    assert.match(outcomes[0].detail, /the answer does not contain "ok"; the answer is binary, so its body cannot be read as text\./);
    assert.equal(outcomes[1].status, 'passed');
  });
});

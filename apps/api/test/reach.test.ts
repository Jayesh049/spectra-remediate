/**
 * Reachability on the Node side (Phase 2, WP-2.2): the flag, the client's fail-closed rules, the limits on
 * what is sent, and the real Python sidecar's /v1/reach answering over HTTP with its token.
 *
 * No database is touched here: the rows are written by the scan, which the scan tests cover. The sidecar
 * is the real one (apps/ml-python), started for this run.
 */
import assert from 'node:assert/strict';
import { after, afterEach, before, describe, test } from 'node:test';
import { callReach, REACH_ENGINE_VERSION, ReachUnavailable, sidecarConfig } from '../src/services/reach/client';
import { assessReachability, MAX_PY_FILE_CHARS, MAX_PY_FILES, pythonFilesOf, reachEnabled, reachablePath } from '../src/services/reach/assess';
import { freePort, startSidecar, type Sidecar } from './helpers/sidecar';

const VIEW = [
  'import yaml',
  'from flask import Flask, request',
  'app = Flask(__name__)',
  '',
  '@app.route("/import", methods=["POST"])',
  'def import_config():',
  '    return yaml.load(request.data)',
  '',
].join('\n');

const realFetch = globalThis.fetch;
let sidecar: Sidecar | null = null;

before(async () => {
  sidecar = await startSidecar();
});

// Every stub is undone after its test, so the real-sidecar tests never talk to a stub.
afterEach(() => {
  globalThis.fetch = realFetch;
});

after(async () => {
  globalThis.fetch = realFetch;
  await sidecar?.stop();
});

function stubFetch(answer: (url: string, init: RequestInit) => Response | Promise<Response>): void {
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => answer(String(input), init ?? {})) as typeof fetch;
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const ENV = (url: string, token: string | null = 'stub-token') => ({
  AI_PYTHON_ENABLED: 'true',
  AI_PYTHON_URL: url,
  ...(token ? { AI_PYTHON_TOKEN: token } : {}),
});

const QUERY = [{ id: 'fp-1', symbols: ['yaml.load'] }];
const FILES = [{ path: 'app/views.py', content: VIEW }];

describe('the flag', () => {
  test('ALG_REACH_ENABLED turns reachability on only for the exact text true', () => {
    assert.equal(reachEnabled({}), false);
    assert.equal(reachEnabled({ ALG_REACH_ENABLED: 'false' }), false);
    assert.equal(reachEnabled({ ALG_REACH_ENABLED: 'TRUE' }), false);
    assert.equal(reachEnabled({ ALG_REACH_ENABLED: 'true' }), true);
  });

  test('the sidecar is configured only when it is enabled and has a URL', () => {
    assert.equal(sidecarConfig({}), null);
    assert.equal(sidecarConfig({ AI_PYTHON_ENABLED: 'true' }), null, 'no URL');
    assert.equal(sidecarConfig({ AI_PYTHON_ENABLED: 'false', AI_PYTHON_URL: 'http://x' }), null);
    assert.equal(sidecarConfig({ AI_PYTHON_ENABLED: 'true', AI_PYTHON_URL: 'http://x/' })?.url, 'http://x');
  });
});

describe('what is sent to the sidecar', () => {
  test('only Python paths that the sidecar will accept', () => {
    for (const ok of ['app/views.py', 'src/app/__init__.py', 'x.py']) assert.equal(reachablePath(ok), true, ok);
    for (const bad of ['../x.py', '/x.py', 'C:/x.py', 'a\\b.py', 'a//b.py', 'a/./b.py', 'readme.md', '']) assert.equal(reachablePath(bad), false, bad);
  });

  test('non-Python and unsafe paths are left out, and an oversize file is a reason not to ask', () => {
    const picked = pythonFilesOf({ 'app/views.py': VIEW, 'README.md': 'x', '../escape.py': 'x' });
    assert.deepEqual(picked.files.map((f) => f.path), ['app/views.py']);
    assert.equal(picked.reason, null);

    const big = pythonFilesOf({ 'big.py': 'x'.repeat(MAX_PY_FILE_CHARS + 1) });
    assert.deepEqual(big.files, []);
    assert.match(big.reason ?? '', /larger than the reachability limit/);

    const many: Record<string, string> = {};
    for (let i = 0; i <= MAX_PY_FILES; i += 1) many[`m${i}.py`] = '';
    assert.match(pythonFilesOf(many).reason ?? '', /more Python files/);
  });

  test('a malicious package is never sent, so no question and no answer for it', async () => {
    const stats = await assessReachability({
      tenantId: 'unused',
      projectId: 'unused',
      scanId: 'unused',
      files: { 'app/views.py': VIEW },
      findings: [
        {
          fingerprint: 'fp-bad',
          kind: 'dependency',
          ruleId: 'x',
          title: 't',
          message: 'm',
          remediation: 'r',
          cwe: [],
          owasp: [],
          severity: 'high',
          confidence: 'high',
          occurrence: { path: 'requirements.txt', startLine: 0, endLine: 0, snippet: '' },
          extra: { advisoryId: 'MAL-1', ecosystem: 'PyPI', package: 'yaml', malicious: true },
        } as never,
      ],
    });
    assert.equal(stats.skippedMalicious, 1);
    assert.equal(stats.assessed, 0);
    assert.equal(stats.source, 'none');
  });
});

describe('the client fails closed', () => {
  test('not configured: every question is unknown, with the reason', async () => {
    await assert.rejects(callReach(FILES, QUERY, {}), (e: unknown) => e instanceof ReachUnavailable && /not configured/.test((e as Error).message));
  });

  test('a server error is not an answer', async () => {
    stubFetch(() => new Response('boom', { status: 500 }));
    await assert.rejects(callReach(FILES, QUERY, ENV('http://stub')), ReachUnavailable);
  });

  test('a timeout or a dead connection is not an answer', async () => {
    stubFetch(() => {
      throw new Error('connect ECONNREFUSED');
    });
    await assert.rejects(callReach(FILES, QUERY, ENV('http://stub')), (e: unknown) => e instanceof ReachUnavailable && /did not answer/.test((e as Error).message));
  });

  test('an engine this build does not expect is refused, not read', async () => {
    stubFetch(() => json({ engine: 'reach-9.9.9', results: [{ id: 'fp-1', status: 'not_reachable', path: [], approximate: false, note: '' }] }));
    await assert.rejects(callReach(FILES, QUERY, ENV('http://stub')), (e: unknown) => e instanceof ReachUnavailable && /expects/.test((e as Error).message));
  });

  test('a reply of the wrong shape is refused', async () => {
    stubFetch(() => json({ engine: REACH_ENGINE_VERSION, results: [{ id: 'fp-1', status: 'safe' }] }));
    await assert.rejects(callReach(FILES, QUERY, ENV('http://stub')), ReachUnavailable);
  });

  test('a query the reply does not name is unknown, never not_reachable', async () => {
    stubFetch(() => json({ engine: REACH_ENGINE_VERSION, results: [] }));
    const [answer] = await callReach(FILES, QUERY, ENV('http://stub'));
    assert.equal(answer.status, 'unknown');
    assert.equal(answer.id, 'fp-1');
  });

  test('the token is sent as a bearer token', async () => {
    let seen = '';
    stubFetch((_url, init) => {
      seen = String((init.headers as Record<string, string>).authorization);
      return json({ engine: REACH_ENGINE_VERSION, results: [{ id: 'fp-1', status: 'not_reachable', path: [], approximate: false, note: '' }] });
    });
    await callReach(FILES, QUERY, ENV('http://stub', 'secret-1'));
    assert.equal(seen, 'Bearer secret-1');
  });
});

describe('the real sidecar answers over HTTP', () => {
  test('a reachable call comes back with its path', async () => {
    const [answer] = await callReach(FILES, QUERY, { AI_PYTHON_ENABLED: 'true', AI_PYTHON_URL: sidecar!.url, AI_PYTHON_TOKEN: sidecar!.token });
    assert.equal(answer.id, 'fp-1');
    assert.equal(answer.status, 'reachable');
    assert.deepEqual(answer.path, ['app.views.import_config', 'yaml.load']);
    assert.equal(answer.approximate, false);
  });

  test('a call with the wrong token is refused, so the answer is unknown and the reason says so', async () => {
    await assert.rejects(callReach(FILES, QUERY, { AI_PYTHON_ENABLED: 'true', AI_PYTHON_URL: sidecar!.url, AI_PYTHON_TOKEN: 'wrong' }), (e: unknown) => e instanceof ReachUnavailable && /401/.test((e as Error).message));
  });

  test('a sidecar that is not listening is unknown, not a crash', async () => {
    const port = await freePort();
    await assert.rejects(callReach(FILES, QUERY, { AI_PYTHON_ENABLED: 'true', AI_PYTHON_URL: `http://127.0.0.1:${port}`, AI_PYTHON_TOKEN: 'x' }), ReachUnavailable);
  });
});

/**
 * Reachability end-to-end with the live Python sidecar (Slice C closeout).
 *
 * Covers: ALG_REACH_ENABLED on, real /v1/reach answers for a reachable yaml.load path and an
 * unused pillow symbol staying not_reachable / unknown when no import exists, and cache-key
 * stability when file order differs.
 */
import assert from 'node:assert/strict';
import { after, afterEach, before, describe, test } from 'node:test';
import { callReach } from '../src/services/reach/client';
import { pythonFilesOf, reachEnabled } from '../src/services/reach/assess';
import { startSidecar, type Sidecar } from './helpers/sidecar';

const REACHABLE_APP = [
  'import yaml',
  'from flask import Flask, request',
  'app = Flask(__name__)',
  '',
  '@app.route("/import", methods=["POST"])',
  'def import_config():',
  '    return yaml.load(request.data)',
  '',
].join('\n');

const UNUSED_HELPER = ['# no yaml, no pillow', 'def ping():', '    return 1', ''].join('\n');

const realFetch = globalThis.fetch;
let sidecar: Sidecar | null = null;

before(async () => {
  sidecar = await startSidecar();
});

afterEach(() => {
  globalThis.fetch = realFetch;
});

after(async () => {
  globalThis.fetch = realFetch;
  await sidecar?.stop();
});

describe('reach-e2e: live sidecar', () => {
  test('flag must be the exact text true before scans wire reach into risk', () => {
    assert.equal(reachEnabled({ ALG_REACH_ENABLED: 'true' }), true);
    assert.equal(reachEnabled({ ALG_REACH_ENABLED: '1' }), false);
  });

  test('pythonFilesOf keeps only reachable .py paths under size limits', () => {
    const { files, reason } = pythonFilesOf({
      'app/views.py': REACHABLE_APP,
      'readme.md': 'nope',
      '../evil.py': 'x',
    });
    assert.equal(reason, null);
    assert.deepEqual(
      files.map((f) => f.path),
      ['app/views.py']
    );
  });

  test('yaml.load from a Flask route is reachable; ImageMath.eval with no import is not_reachable', async () => {
    assert.ok(sidecar, 'sidecar must start');
    const env = {
      AI_PYTHON_ENABLED: 'true',
      AI_PYTHON_URL: sidecar!.url,
      AI_PYTHON_TOKEN: sidecar!.token,
    };
    const files = [
      { path: 'app/views.py', content: REACHABLE_APP },
      { path: 'app/helper.py', content: UNUSED_HELPER },
    ];
    const answers = await callReach(
      files,
      [
        { id: 'q-yaml', symbols: ['yaml.load'] },
        { id: 'q-pillow', symbols: ['PIL.ImageMath.eval'] },
      ],
      env,
    );
    assert.equal(answers.length, 2);
    const yaml = answers.find((a) => a.id === 'q-yaml');
    const pillow = answers.find((a) => a.id === 'q-pillow');
    assert.ok(yaml);
    assert.ok(pillow);
    assert.equal(yaml!.status, 'reachable', JSON.stringify(yaml));
    assert.ok(
      pillow!.status === 'not_reachable' || pillow!.status === 'unknown',
      `expected not_reachable or unknown for unused pillow, got ${pillow!.status}`
    );
  });

  test('the same files in different order produce the same reach answers', async () => {
    assert.ok(sidecar);
    const env = {
      AI_PYTHON_ENABLED: 'true',
      AI_PYTHON_URL: sidecar!.url,
      AI_PYTHON_TOKEN: sidecar!.token,
    };
    const a = [
      { path: 'app/views.py', content: REACHABLE_APP },
      { path: 'app/helper.py', content: UNUSED_HELPER },
    ];
    const b = [
      { path: 'app/helper.py', content: UNUSED_HELPER },
      { path: 'app/views.py', content: REACHABLE_APP },
    ];
    const q = [{ id: 'q1', symbols: ['yaml.load'] }];
    const left = await callReach(a, q, env);
    const right = await callReach(b, q, env);
    assert.equal(left[0]?.status, right[0]?.status);
    assert.equal(left[0]?.approximate, right[0]?.approximate);
  });
});

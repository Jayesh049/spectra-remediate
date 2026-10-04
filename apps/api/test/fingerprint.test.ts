/**
 * T-P1-FP: a finding keeps its identity through ordinary editing, and loses it when the bug changes.
 *
 * The cases come from the source document: move the code, rename the variables, reformat the call,
 * change the sink, write the same bug twice. Python and JavaScript are both covered, because the
 * identity has to hold in each language we scan.
 */
import assert from 'node:assert/strict';
import { before, describe, test } from 'node:test';
import type { ScanLanguage } from '../src/services/scan/tokenize';

type Mods = { fp: typeof import('../src/services/scan/fingerprint') };
let m: Mods;

const RULE = 'aise.python.sqli.tainted-sql-string';
const PATH = 'app/views.py';

before(async () => {
  m = { fp: await import('../src/services/scan/fingerprint') };
});

/** Where a piece of text sits, the way a scanner would report it. */
function locate(source: string, needle: string, path = PATH) {
  const lines = source.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const col = lines[i].indexOf(needle);
    if (col >= 0) {
      return { path, startLine: i + 1, startCol: col + 1, endLine: i + 1, endCol: col + needle.length + 1 };
    }
  }
  throw new Error(`not found: ${needle}`);
}

function fingerprint(source: string, needle = 'cur.execute(', language: ScanLanguage = 'python', path = PATH): string {
  const location = locate(source, needle, path);
  return m.fp.assignFingerprints([{ ruleId: RULE, language, location }], { [path]: source })[0];
}

const BASE = `
from flask import request

def get_user(cur):
    uid = request.args.get("id")
    cur.execute("SELECT * FROM users WHERE id = '" + uid + "'")
    return "ok"
`;

describe('T-P1-FP fingerprints', () => {
  test('T-P1-FP-00 the parts of a fingerprint are readable', () => {
    const parts = m.fp.fingerprintParts(BASE, 'python', locate(BASE, 'cur.execute('));
    assert.equal(parts.qualifiedName, 'get_user');
    assert.equal(parts.normalised, "V.execute(L+V+L)");
  });

  test('T-P1-FP-01 moving the function down the file keeps the fingerprint', () => {
    const moved = `${'# padding\n'.repeat(40)}${BASE}`;
    assert.equal(fingerprint(moved), fingerprint(BASE));
  });

  test('T-P1-FP-02 renaming local variables keeps the fingerprint', () => {
    const renamed = BASE.replace(/uid/g, 'user_id').replace(/cur/g, 'cursor');
    assert.equal(fingerprint(renamed, 'cursor.execute('), fingerprint(BASE));
  });

  test('T-P1-FP-03 reformatting the call keeps the fingerprint', () => {
    const reformatted = BASE.replace(
      `cur.execute("SELECT * FROM users WHERE id = '" + uid + "'")`,
      `cur.execute(\n        "SELECT * FROM users WHERE id = '"\n        + uid\n        + "'"\n    )`
    );
    assert.equal(fingerprint(reformatted), fingerprint(BASE));
  });

  test('T-P1-FP-04 changing the sink call changes the fingerprint', () => {
    const changed = BASE.replace('cur.execute(', 'cur.executemany(');
    assert.notEqual(fingerprint(changed, 'cur.executemany('), fingerprint(BASE));
  });

  test('T-P1-FP-05 renaming the enclosing function changes the fingerprint', () => {
    const renamed = BASE.replace('def get_user(', 'def fetch_user(');
    assert.notEqual(fingerprint(renamed), fingerprint(BASE), 'the name is part of the identity');
    const parts = m.fp.fingerprintParts(renamed, 'python', locate(renamed, 'cur.execute('));
    assert.equal(parts.qualifiedName, 'fetch_user');
  });

  test('T-P1-FP-06 moving the file changes the fingerprint', () => {
    const elsewhere = fingerprint(BASE, 'cur.execute(', 'python', 'app/other.py');
    assert.notEqual(elsewhere, fingerprint(BASE));
  });

  test('T-P1-FP-07 the same bug twice in one function stays two findings', () => {
    const twice = `
from flask import request

def get_user(cur):
    uid = request.args.get("id")
    cur.execute("SELECT * FROM users WHERE id = '" + uid + "'")
    cur.execute("SELECT * FROM users WHERE id = '" + uid + "'")
    return "ok"
`;
    const lines = twice.split('\n');
    const first = lines.findIndex((l) => l.includes('cur.execute(')) + 1;
    const second = lines.findIndex((l, i) => i > first - 1 && l.includes('cur.execute(')) + 1;
    const findings = [
      { ruleId: RULE, language: 'python' as ScanLanguage, location: { path: PATH, startLine: first, startCol: 5 } },
      { ruleId: RULE, language: 'python' as ScanLanguage, location: { path: PATH, startLine: second, startCol: 5 } },
    ];

    const [a, b] = m.fp.assignFingerprints(findings, { [PATH]: twice });
    assert.notEqual(a, b, 'two copies of a bug are two findings');

    // And they keep those identities when the pair is reported in the other order.
    const [b2, a2] = m.fp.assignFingerprints([findings[1], findings[0]], { [PATH]: twice });
    assert.equal(a2, a);
    assert.equal(b2, b);
  });

  test('T-P1-FP-08 the same code in another function is another finding', () => {
    const two = `
from flask import request

def get_user(cur):
    uid = request.args.get("id")
    cur.execute("SELECT * FROM users WHERE id = '" + uid + "'")

def get_admin(cur):
    uid = request.args.get("id")
    cur.execute("SELECT * FROM users WHERE id = '" + uid + "'")
`;
    const lines = two.split('\n');
    const first = lines.findIndex((l) => l.includes('cur.execute(')) + 1;
    const second = lines.findIndex((l, i) => i > first - 1 && l.includes('cur.execute(')) + 1;
    const [a, b] = m.fp.assignFingerprints(
      [
        { ruleId: RULE, language: 'python', location: { path: PATH, startLine: first, startCol: 5 } },
        { ruleId: RULE, language: 'python', location: { path: PATH, startLine: second, startCol: 5 } },
      ],
      { [PATH]: two }
    );
    assert.notEqual(a, b);
    assert.equal(m.fp.fingerprintParts(two, 'python', { path: PATH, startLine: second, startCol: 5 }).qualifiedName, 'get_admin');
  });

  test('T-P1-FP-09 an Express callback is named by its route, not by a variable', () => {
    const source = `
const express = require('express');
const app = express();

app.get('/users', (req, res) => {
  db.query('SELECT * FROM users WHERE id = ' + req.query.id, (err, rows) => res.json(rows));
});
`;
    const path = 'src/server.js';
    const location = locate(source, 'db.query(', path);
    const parts = m.fp.fingerprintParts(source, 'js', location);
    assert.equal(parts.qualifiedName, "<callback V.get('/users')>");

    // Renaming the variable the framework is stored in does not change the identity.
    const renamed = source.replace(/\bapp\b/g, 'server');
    const renamedParts = m.fp.fingerprintParts(renamed, 'js', locate(renamed, 'db.query(', path));
    assert.equal(renamedParts.qualifiedName, parts.qualifiedName);
    assert.equal(renamedParts.normalised, parts.normalised);
  });

  test('a method keeps the class it belongs to', () => {
    const source = `
class UserRepository {
  find(id) {
    return this.db.query('SELECT * FROM users WHERE id = ' + id);
  }
}
`;
    const parts = m.fp.fingerprintParts(source, 'ts', locate(source, 'this.db.query(', 'src/repo.ts'));
    assert.equal(parts.qualifiedName, 'UserRepository.find');
    assert.equal(parts.normalised, 'this.db.query(L+V)');
  });

  test('JavaScript normalisation keeps the API names and drops the rest', () => {
    const source = `
function render(el, html) {
  el.innerHTML = '<b>' + html + '</b>';
  document.querySelector('#out').innerHTML = html;
}
`;
    const parts = m.fp.fingerprintParts(source, 'js', locate(source, "document.querySelector(", 'src/render.js'));
    assert.equal(parts.qualifiedName, 'render');
    assert.equal(parts.normalised, 'V.querySelector(L)');
  });

  test('comments and whitespace are not part of the identity', () => {
    const commented = BASE.replace(
      `    cur.execute("SELECT * FROM users WHERE id = '" + uid + "'")`,
      `    # a note about the query\n    cur.execute(  "SELECT * FROM users WHERE id = '"  +  uid  +  "'"  )`
    );
    assert.equal(fingerprint(commented), fingerprint(BASE));
  });

  test('secrets, dependencies and hygiene have identities of their own', () => {
    const secret = m.fp.secretFingerprint('aws-access-key', 'a'.repeat(64));
    assert.equal(secret, m.fp.secretFingerprint('aws-access-key', 'a'.repeat(64)), 'the same key in another file is the same finding');
    assert.notEqual(secret, m.fp.secretFingerprint('github-token', 'a'.repeat(64)));

    const dep = m.fp.dependencyFingerprint('GHSA-1234', 'npm', 'lodash', 'package-lock.json');
    assert.equal(dep, m.fp.dependencyFingerprint('GHSA-1234', 'npm', 'lodash', 'package-lock.json'));
    assert.notEqual(dep, m.fp.dependencyFingerprint('GHSA-1234', 'npm', 'lodash', 'ui/package-lock.json'));

    assert.equal(
      m.fp.hygieneFingerprint('aise.hygiene.no-lockfile', 'package.json'),
      m.fp.hygieneFingerprint('aise.hygiene.no-lockfile', 'package.json')
    );
  });
});

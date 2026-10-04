import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, test } from 'node:test';
import { LineIndex } from '@aisecurity/fix-adapters';
import { detectVulnerabilities } from '../src/services/remediation/detector';
import { parseFeedback } from '../src/services/remediation/feedbackPreferences';
import { walkFiles } from '../src/services/stack';

const repo = path.resolve(__dirname, '../../..');

describe('detectVulnerabilities on the bundled samples', () => {
  const expected: Record<string, string[]> = {
    'vulnerable-mern': ['server.js:9-9', 'server.js:16-18', 'src/Comment.jsx:5-5', 'src/Comment.jsx:9-9'],
    'vulnerable-mean': ['server.js:6-6', 'src/unsafe.component.ts:12-12'],
    'vulnerable-dotnet': ['ClientApp/banner.component.ts:11-11', 'VulnerableQueries.cs:20-20'],
  };

  for (const [sampleName, want] of Object.entries(expected)) {
    test(`${sampleName}: exactly the expected files and lines`, () => {
      const files = walkFiles(path.join(repo, 'samples', sampleName));
      const found = detectVulnerabilities(files);
      assert.deepEqual(found.map((f) => `${f.file}:${f.scope.startLine}-${f.scope.endLine}`), want);

      for (const f of found) {
        const firstLine = new LineIndex(files[f.file]).lineText(f.scope.startLine).trim();
        assert.ok(!firstLine.startsWith('//'), `${f.file}:${f.scope.startLine} is a comment line`);
        assert.ok(f.name && f.attackType && f.explanation && f.cweId && f.severity, 'review fields present');
      }
    });
  }

  test("the safe '' + req.query coercion (mern server.js:15) is not flagged", () => {
    const found = detectVulnerabilities(walkFiles(path.join(repo, 'samples/vulnerable-mern')));
    assert.equal(found.some((f) => f.file === 'server.js' && f.scope.startLine <= 15 && f.scope.endLine >= 15), false);
  });

  test('Angular bypass findings carry the [innerHTML] sink line instead of a separate finding', () => {
    const mean = detectVulnerabilities(walkFiles(path.join(repo, 'samples/vulnerable-mean')));
    const bypass = mean.find((f) => f.vulnClass === 'angular-trust-bypass');
    assert.equal(bypass?.sinkLine, 6);
    assert.equal(mean.some((f) => f.file === bypass?.file && f.scope.startLine === 6), false);
  });
});

describe('detector precision', () => {
  const one = (file: string, content: string) => detectVulnerabilities({ [file]: content });

  test('every occurrence is reported, not only the first', () => {
    const src = "app.get('/a', async (req) => db.find(req.query));\napp.get('/b', async (req) => db.find(req.query));\n";
    assert.equal(one('a.js', src).length, 2);
  });

  test('patterns inside strings and comments are ignored', () => {
    assert.equal(one('a.js', 'const s = "find(req.query)";\n// db.find(req.query)\n').length, 0);
  });

  test('string concatenation is only flagged when it builds SQL', () => {
    assert.equal(one('a.js', "const users = await Users.find({ name: '' + req.query.name });\n").length, 0);
    assert.equal(one('a.js', "db.query('SELECT * FROM u WHERE id = ' + req.params.id);\n").length, 1);
  });

  test('constant innerHTML assignments are not flagged', () => {
    assert.equal(one('a.js', "el.innerHTML = '<b>ok</b>';\n").length, 0);
    assert.equal(one('a.js', 'el.innerHTML = msg;\n').length, 1);
  });

  test('parameterised FromSqlRaw is not flagged', () => {
    assert.equal(one('Q.cs', 'var u = db.Users.FromSqlRaw("SELECT * FROM Users WHERE Id = {0}", id).ToList();\n').length, 0);
  });
});

describe('parseFeedback', () => {
  test('understands the common requests', () => {
    assert.deepEqual(parseFeedback("please don't add a helper function").preference, { avoidHelpers: true });
    assert.deepEqual(parseFeedback('do not reject requests').preference, { avoidRejectingInput: true });
    assert.deepEqual(parseFeedback('keep the bold formatting').preference, { keepHtml: true });
    assert.deepEqual(parseFeedback('make it stricter, reject bad input').preference, { stricter: true });
    assert.deepEqual(parseFeedback('   ').preference, {});
  });
});

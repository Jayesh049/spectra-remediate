/**
 * T-P2-ADV (no database): curated symbol files are checked strictly, import names are right, and the
 * advisory store reads OSV records exactly the way the snapshot refresh always has.
 *
 * ADV-03 and ADV-05 are the document's tests. The parity tests pin the TypeScript port in
 * services/feeds to scripts/osv-refresh.mjs: same ZIP reading, same CVSS, and the same advisories for
 * the scanner from every fixture record, except that withdrawn records are now left out.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { before, describe, test } from 'node:test';
import { CuratedSymbolError, loadCuratedSymbols, parseCuratedFile } from '../src/services/feeds/curated';
import { importBelongsTo, importNameRows, importNamesFor, loadImportNameMap } from '../src/services/feeds/importNames';
import { OSV_ECOSYSTEMS, parseOsvRecord, snapshotAdvisoriesOf } from '../src/services/feeds/osvRecord';
import { changedOldLines, fixRefsOf, isVulnerableCandidate, moduleOf, mineFixCommit } from '../src/services/feeds/patchlens';
import { cvss3BaseScore, zipEntries } from '../src/services/feeds/osvZip';
import {
  collectWheelImportNames,
  pickWheel,
  readWheelImportNames,
  topLevelOfRecordPath,
  type RangeReader,
} from '../src/services/feeds/wheelMetadata';
import type { Ecosystem } from '../src/services/scan/dependencies';
import { writeZip } from './fixtures/makeZip';

type Refresh = {
  zipEntries: (buffer: Buffer) => Iterable<{ name: string; data: Buffer }>;
  cvss3BaseScore: (vector: string) => number | null;
  advisoriesOf: (record: unknown, ecosystem: string) => Array<Record<string, unknown>>;
};
let refresh: Refresh;

const FIXTURES = path.join(__dirname, 'fixtures/feeds/osv');

/** Every fixture record, with the ecosystem folder it came from. */
function fixtureRecords(): Array<{ ecosystem: Ecosystem; name: string; bytes: Buffer; record: Record<string, unknown> }> {
  const out: Array<{ ecosystem: Ecosystem; name: string; bytes: Buffer; record: Record<string, unknown> }> = [];
  for (const ecosystem of fs.readdirSync(FIXTURES).sort()) {
    for (const name of fs.readdirSync(path.join(FIXTURES, ecosystem)).sort()) {
      const bytes = fs.readFileSync(path.join(FIXTURES, ecosystem, name));
      out.push({ ecosystem: ecosystem as Ecosystem, name, bytes, record: JSON.parse(bytes.toString('utf8')) });
    }
  }
  return out;
}

function tempTree(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aisec-curated-'));
  for (const [rel, text] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, text);
  }
  return dir;
}

const GOOD_PYYAML = `- cve: CVE-2020-14343
  package: pyyaml
  import_names: [yaml]
  affected: "< 5.4"
  symbols: [yaml.full_load, yaml.load]
  confidence: high
  evidence: https://nvd.nist.gov/vuln/detail/CVE-2020-14343
`;

before(async () => {
  // @ts-expect-error: a plain ES module without type declarations
  refresh = (await import('../../../scripts/osv-refresh.mjs')) as Refresh;
});

describe('T-P2-ADV-03 curated symbol files are checked before anything is used', () => {
  test('the curated files in the repository load', () => {
    const entries = loadCuratedSymbols();
    const pyyaml = entries.find((e) => e.package === 'pyyaml');
    assert.ok(pyyaml, 'data/advisories/symbols/PyPI/pyyaml.yaml loads');
    assert.equal(pyyaml.cve, 'CVE-2020-14343');
    assert.ok(pyyaml.symbols.includes('yaml.full_load'));
    assert.ok(entries.some((e) => e.ecosystem === 'npm' && e.package === 'lodash'));
    // Drafted from advisory text and fix commits, public functions only (see each file's header).
    const named = (pkg: string) => entries.filter((e) => e.package === pkg).map((e) => e.cve).sort();
    assert.deepEqual(named('cryptography'), ['CVE-2023-49083', 'CVE-2024-26130']);
    assert.deepEqual(named('lxml'), ['CVE-2021-43818']);
    assert.deepEqual(named('pillow'), ['CVE-2022-22817']);
    assert.ok(entries.find((e) => e.package === 'pillow')!.symbols.includes('PIL.ImageMath.eval'));
    assert.deepEqual(named('jinja2'), ['CVE-2024-22195']);
    assert.deepEqual(named('werkzeug'), ['CVE-2023-25577']);
    assert.deepEqual(named('requests'), ['CVE-2023-32681']);
  });

  test('a PyPI record that names its import paths yields them as symbols, like a Go record', () => {
    const record = {
      id: 'GHSA-test-pypi-imp',
      modified: '2026-01-01T00:00:00Z',
      aliases: ['CVE-2099-0001'],
      summary: 'example',
      affected: [
        {
          package: { ecosystem: 'PyPI', name: 'examplepkg' },
          ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.2.0' }] }],
          ecosystem_specific: { imports: [{ path: 'examplepkg.parser', symbols: ['parse_all'] }, { path: 'examplepkg.util' }] },
        },
      ],
    };
    const parsed = parseOsvRecord(record, 'PyPI');
    const symbols = parsed.symbols.map((s) => s.symbol).sort();
    assert.deepEqual(symbols, ['examplepkg.parser.parse_all', 'examplepkg.util'].sort());
    assert.ok(parsed.symbols.every((s) => s.source === 'metadata' && s.package === 'examplepkg'));
    assert.equal(parseOsvRecord(record, 'npm').symbols.length, 0, 'other ecosystems get nothing from it');
  });

  test('an unknown field is refused, with the file, the entry and the line', () => {
    const { entries, problems } = parseCuratedFile('symbols/PyPI/pyyaml.yaml', GOOD_PYYAML + '  severity: high\n', 'PyPI');
    assert.deepEqual(entries, []);
    assert.equal(problems.length, 1);
    assert.match(problems[0], /^symbols\/PyPI\/pyyaml\.yaml:\d+: entry 1 \(CVE-2020-14343\): \(entry\): unknown field severity$/);
  });

  test('a symbol that is not a dotted name is refused, naming the symbol and its line', () => {
    const text = GOOD_PYYAML.replace('[yaml.full_load, yaml.load]', '[yaml.full_load, "yaml.load(data)"]');
    const { problems } = parseCuratedFile('symbols/PyPI/pyyaml.yaml', text, 'PyPI');
    assert.equal(problems.length, 1);
    assert.match(problems[0], /:5: entry 1 \(CVE-2020-14343\): symbols\[1\]: must be a dotted name/);
  });

  test('a confidence outside high, medium and low is refused', () => {
    const { problems } = parseCuratedFile('symbols/PyPI/pyyaml.yaml', GOOD_PYYAML.replace('confidence: high', 'confidence: certain'), 'PyPI');
    assert.equal(problems.length, 1);
    assert.match(problems[0], /:6: entry 1 \(CVE-2020-14343\): confidence: /);
  });

  test('a GHSA or PYSEC id is accepted in place of a CVE, and anything else is refused', () => {
    for (const id of ['GHSA-6cm4-gm85-972c', 'PYSEC-2022-37']) {
      const { entries, problems } = parseCuratedFile('symbols/PyPI/pyyaml.yaml', GOOD_PYYAML.replace('CVE-2020-14343', id), 'PyPI');
      assert.deepEqual(problems, [], id);
      assert.equal(entries[0].cve, id);
    }
    for (const bad of ['GHSA-6cm4-gm85', 'GHSA-6cm4-gm85-972i', 'PYSEC-22-37', 'OSV-2022-37']) {
      const { entries, problems } = parseCuratedFile('symbols/PyPI/pyyaml.yaml', GOOD_PYYAML.replace('CVE-2020-14343', bad), 'PyPI');
      assert.deepEqual(entries, [], bad);
      assert.match(problems[0], /cve: must look like CVE-2020-14343, GHSA-/, bad);
    }
  });

  test('a duplicate key is refused with its line number', () => {
    const { problems } = parseCuratedFile('symbols/PyPI/pyyaml.yaml', GOOD_PYYAML + '  confidence: low\n', 'PyPI');
    assert.equal(problems.length, 1);
    assert.match(problems[0], /^symbols\/PyPI\/pyyaml\.yaml:8: Map keys must be unique/);
  });

  test('an entry in the wrong file is refused', () => {
    const { problems } = parseCuratedFile('symbols/PyPI/yaml.yaml', GOOD_PYYAML, 'PyPI');
    assert.match(problems[0], /package pyyaml belongs in pyyaml\.yaml/);
  });

  test('one bad file stops the whole set, so a partly valid set is never written', () => {
    const dir = tempTree({
      'symbols/PyPI/pyyaml.yaml': GOOD_PYYAML,
      'symbols/npm/lodash.yaml': '- cve: not-a-cve\n  package: lodash\n',
      'symbols/Haskell/aeson.yaml': GOOD_PYYAML,
    });
    try {
      assert.throws(
        () => loadCuratedSymbols(dir),
        (error: unknown) => {
          assert.ok(error instanceof CuratedSymbolError);
          assert.ok(error.problems.some((p) => p.includes('Haskell') && p.includes('not an ecosystem SPECTRA scans')));
          assert.ok(error.problems.some((p) => p.includes('lodash.yaml') && p.includes('cve: must look like CVE-2020-14343')));
          return true;
        }
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('T-P2-ADV-05 import names', () => {
  const map = loadImportNameMap(undefined, loadCuratedSymbols());

  test('pyyaml is imported as yaml, beautifulsoup4 as bs4', () => {
    assert.deepEqual(importNamesFor('PyPI', 'pyyaml', map), ['yaml']);
    assert.deepEqual(importNamesFor('PyPI', 'PyYAML', map), ['yaml'], 'registry case does not matter');
    assert.deepEqual(importNamesFor('PyPI', 'beautifulsoup4', map), ['bs4']);
    assert.deepEqual(importNamesFor('PyPI', 'some-package', map), ['some_package'], 'the default rule when nothing is listed');
  });

  test('npm sub-path imports belong to their package', () => {
    assert.ok(importBelongsTo('npm', 'lodash', 'lodash/template', map));
    assert.ok(importBelongsTo('npm', 'lodash', 'lodash', map));
    assert.ok(!importBelongsTo('npm', 'lodash', 'lodash-es', map));
    assert.ok(importBelongsTo('npm', '@babel/core', '@babel/core/lib/config', map));
    assert.ok(importBelongsTo('PyPI', 'pyyaml', 'yaml.loader', map));
    assert.ok(!importBelongsTo('PyPI', 'pyyaml', 'yamllint', map));
    assert.ok(importBelongsTo('crates.io', 'smallvec', 'smallvec::SmallVec', map));
  });

  test('ecosystems with no reliable rule give no guess', () => {
    assert.deepEqual(importNamesFor('Maven', 'org.yaml:snakeyaml', map), []);
    assert.deepEqual(importNamesFor('Packagist', 'symfony/http-kernel', map), []);
  });

  test('only reviewed names become rows', () => {
    const rows = importNameRows(map);
    assert.ok(rows.some((r) => r.ecosystem === 'PyPI' && r.package === 'pyyaml' && r.importName === 'yaml'));
    assert.ok(rows.some((r) => r.ecosystem === 'npm' && r.package === 'lodash' && r.importName === 'lodash/template'));
    assert.ok(!rows.some((r) => r.ecosystem === 'npm' && r.package === 'express'), 'identity names are worked out, not stored');
  });
});

/** A wheel-like archive, written by the zip helper and read back. */
function archive(members: Array<{ name: string; body: string | Buffer; method?: number }>, zip64 = false): Buffer {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aisec-wheel-'));
  try {
    const file = writeZip(path.join(dir, 'x.whl'), members, { zip64 });
    return fs.readFileSync(file);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** A reader over in-memory files that counts the bytes it hands out, so a test can see how much was read. */
function memoryReader(files: Record<string, Buffer>) {
  const counter = { bytes: 0 };
  const reader: RangeReader = {
    async size(url) {
      if (!files[url]) throw new Error(`no ${url}`);
      return files[url].length;
    },
    async read(url, start, length) {
      const slice = files[url].subarray(start, start + length);
      if (slice.length !== length) throw new Error(`short read of ${url} at ${start}`);
      counter.bytes += length;
      return Buffer.from(slice);
    },
  };
  return { reader, counter };
}

const WHEEL_URL = 'https://files.example.test/pkg.whl';
const BIG = crypto.randomBytes(2_000_000); // incompressible, so the archive is about 2 MB

describe('T-P2-ADV-05 import names from a wheel, read without downloading it', () => {
  const pyproject = (name: string) => `Metadata-Version: 2.1\nName: ${name}\n`;

  test('top_level.txt names the import', async () => {
    const wheel = archive([
      { name: 'bs4/__init__.py', body: 'x = 1\n' },
      { name: 'beautifulsoup4-4.12.0.dist-info/METADATA', body: pyproject('beautifulsoup4') },
      { name: 'beautifulsoup4-4.12.0.dist-info/top_level.txt', body: 'bs4\n' },
      { name: 'beautifulsoup4-4.12.0.dist-info/RECORD', body: 'bs4/__init__.py,sha256=x,1\n' },
    ]);
    const { reader } = memoryReader({ [WHEEL_URL]: wheel });
    assert.deepEqual(await readWheelImportNames(WHEEL_URL, reader), { names: ['bs4'], source: 'top_level.txt' });
  });

  test('a wheel without top_level.txt is read from RECORD: packages, modules and extension files, never metadata, caches or tests', async () => {
    const wheel = archive([
      { name: 'pkg/__init__.py', body: 'x = 1\n' },
      { name: 'pkg/core.py', body: 'y = 2\n' },
      { name: 'helper.py', body: 'z = 3\n' },
      { name: '_speed.cpython-311-x86_64-linux-gnu.so', body: 'binary' },
      { name: 'tests/test_core.py', body: 'assert True\n' },
      { name: 'pkg/__pycache__/core.cpython-311.pyc', body: 'cache' },
      { name: 'pkg-1.0.dist-info/RECORD', body: [
        'pkg/__init__.py,sha256=a,1', 'pkg/core.py,sha256=b,1', 'helper.py,sha256=c,1', '_speed.cpython-311-x86_64-linux-gnu.so,sha256=d,1',
        'tests/test_core.py,sha256=e,1', 'pkg/__pycache__/core.cpython-311.pyc,,', 'pkg-1.0.dist-info/RECORD,,', '../../bin/tool,sha256=f,1', 'pkg-nspth.pth,sha256=g,1', '',
      ].join('\n') },
    ]);
    const { reader } = memoryReader({ [WHEEL_URL]: wheel });
    assert.deepEqual(await readWheelImportNames(WHEEL_URL, reader), { names: ['_speed', 'helper', 'pkg'], source: 'RECORD' });
  });

  test('ZIP64 wheels read the same way', async () => {
    const wheel = archive([{ name: 'bs4/__init__.py', body: 'x\n' }, { name: 'x-1.dist-info/top_level.txt', body: 'bs4\n' }], true);
    const { reader } = memoryReader({ [WHEEL_URL]: wheel });
    assert.deepEqual((await readWheelImportNames(WHEEL_URL, reader)).names, ['bs4']);
  });

  test('a large wheel is read with a small fraction of its bytes', async () => {
    const wheel = archive([
      { name: 'big/data.bin', body: BIG },
      { name: 'big/__init__.py', body: 'x\n' },
      { name: 'big-1.dist-info/RECORD', body: 'big/data.bin,,\nbig/__init__.py,,\n' },
    ]);
    assert.ok(wheel.length > 1_000_000, 'the archive is big');
    const { reader, counter } = memoryReader({ [WHEEL_URL]: wheel });
    assert.deepEqual((await readWheelImportNames(WHEEL_URL, reader)).names, ['big']);
    assert.ok(counter.bytes < wheel.length / 10, `read ${counter.bytes} of ${wheel.length} bytes`);
  });

  test('the newest universal wheel is chosen, and a project with no wheel is reported', async () => {
    const json = {
      urls: [
        { packagetype: 'sdist', filename: 'x-1.0.tar.gz', url: 'https://f/x.tar.gz' },
        { packagetype: 'bdist_wheel', filename: 'x-1.0-cp311-cp311-win_amd64.whl', url: 'https://f/win.whl' },
        { packagetype: 'bdist_wheel', filename: 'x-1.0-py3-none-any.whl', url: 'https://f/any.whl' },
      ],
    };
    assert.equal(pickWheel(json)?.url, 'https://f/any.whl');
    assert.equal(pickWheel({ urls: [{ packagetype: 'sdist', filename: 'x.tar.gz', url: 'https://f/x' }] }), null);

    const fetchJson = async (url: string) => {
      if (url === 'https://pypi.org/pypi/beautifulsoup4/json') return json;
      if (url === 'https://pypi.org/pypi/nowheel/json') return { urls: [] };
      throw new Error(`unexpected ${url}`);
    };
    const wheel = archive([{ name: 'bs4/__init__.py', body: 'x\n' }, { name: 'x-1.dist-info/top_level.txt', body: 'bs4\n' }]);
    const { reader } = memoryReader({ 'https://f/any.whl': wheel });
    const result = await collectWheelImportNames(['beautifulsoup4', 'nowheel'], { fetchJson, reader });
    assert.deepEqual(result.rows, [{ ecosystem: 'PyPI', package: 'beautifulsoup4', importName: 'bs4' }]);
    assert.deepEqual(result.failures, [{ package: 'nowheel', reason: 'no wheel for the latest release' }]);
  });

  test('a RECORD path that climbs out of the package, or names nothing importable, gives no name', () => {
    assert.equal(topLevelOfRecordPath('../../bin/tool'), null);
    assert.equal(topLevelOfRecordPath('/etc/passwd'), null);
    assert.equal(topLevelOfRecordPath('x-1.dist-info/METADATA'), null);
    assert.equal(topLevelOfRecordPath('LICENSE'), null);
    assert.equal(topLevelOfRecordPath('9lives.py'), null, 'not a valid identifier');
    assert.equal(topLevelOfRecordPath('pkg/mod.py'), 'pkg');
  });
});

describe('T-P2-ADV-04 PATCHLENS: the functions a fix commit changed', () => {
  const FIX = 'https://github.com/yaml/pyyaml/commit/abcdef1234567';
  const ref = { owner: 'yaml', repo: 'pyyaml', sha: 'abcdef1234567', url: FIX };

  // Original file as it was before the fix; the mapper below reads its def/class lines by indentation.
  const BEFORE = [
    'import os',
    'class Loader:',
    '    def load(self, data):',
    '        return data',
    '',
    'def helper(x):',
    '    """Doc line that changed."""',
    '    return x',
  ].join('\n');

  /** A stand-in for the tree-sitter mapper: the nearest def or class above each line, by indentation. */
  const fakeMapLines = async (source: string, lines: number[]) => {
    const all = source.split('\n');
    return lines.map((line) => {
      let indent = (all[line - 1] ?? '').search(/\S|$/);
      let qualname: string | null = null;
      for (let i = line - 1; i >= 0; i--) {
        const text = all[i];
        const ind = text.search(/\S|$/);
        if (ind < indent && /^\s*(def|class)\s/.test(text)) {
          const name = /(?:def|class)\s+(\w+)/.exec(text)![1];
          qualname = qualname ? `${name}.${qualname}` : name;
          indent = ind;
          if (ind === 0) break;
        }
      }
      return { line, qualname };
    });
  };

  const commit = (files: unknown[]) => ({ parents: [{ sha: 'parent000' }], files });

  test('fix references are read only when they point at a GitHub commit', () => {
    const refs = fixRefsOf({
      references: [
        { type: 'FIX', url: FIX },
        { type: 'FIX', url: 'https://github.com/yaml/pyyaml/pull/12' },
        { type: 'WEB', url: FIX },
        { type: 'FIX', url: 'https://example.test/commit/abcdef1' },
      ],
    });
    assert.deepEqual(refs, [ref]);
  });

  test('fix references accept .patch suffix and uppercase commit hex; moduleOf strips nested source prefixes', () => {
    const refs = fixRefsOf({
      references: [
        { type: 'FIX', url: 'https://github.com/yaml/pyyaml/commit/ABCDEF1234567.patch' },
      ],
    });
    assert.equal(refs.length, 1);
    assert.equal(refs[0].sha, 'abcdef1234567');
    assert.equal(moduleOf('src/python/yaml/loader.py'), 'yaml.loader');
    assert.equal(moduleOf('python/src/pkg/__init__.py'), 'pkg');
  });

  test('collectWheelImportNames deduplicates package names that normalise identically', async () => {
    let calls = 0;
    const wheel = archive([{ name: 'yaml/__init__.py', body: 'x\n' }, { name: 'x-1.dist-info/top_level.txt', body: 'yaml\n' }]);
    const { reader } = memoryReader({ 'https://f/any.whl': wheel });
    const result = await collectWheelImportNames(['PyYAML', 'pyyaml', 'PYYAML'], {
      fetchJson: async () => {
        calls += 1;
        return { urls: [{ packagetype: 'bdist_wheel', filename: 'x-1.0-py3-none-any.whl', url: 'https://f/any.whl' }] };
      },
      reader,
    });
    assert.equal(calls, 1);
    assert.deepEqual(result.rows, [{ ecosystem: 'PyPI', package: 'pyyaml', importName: 'yaml' }]);
  });

  test('tests, documentation, setup scripts and examples are not mined', () => {
    for (const p of ['tests/test_load.py', 'lib/test_x.py', 'pkg/test_core.py', 'pkg/core_test.py', 'docs/conf.py', 'examples/demo.py', 'setup.py', 'conftest.py', 'README.md']) {
      assert.equal(isVulnerableCandidate(p).ok, false, p);
    }
    assert.equal(isVulnerableCandidate('src/yaml/loader.py').ok, true);
  });

  test('a removed line gives its old-file line; a pure insertion gives the line before it; comments and imports give nothing', () => {
    const patch = ['@@ -2,4 +2,5 @@', '     def load(self, data):', '-        return data', '+        check(data)', '+        return data', '  ', '-# old comment', '-import os'].join('\n');
    // Old file: line 2 is the def, line 3 the removed return, the insertions go in after line 3.
    assert.deepEqual(changedOldLines(patch), [
      { line: 3, text: 'return data' },
      { line: 3, text: 'check(data)' },
      { line: 3, text: 'return data' },
    ]);
  });

  test('the function a fix changed is named with its module and class, and the same symbol is reported once', async () => {
    // Line 3 of BEFORE is the def, line 4 the return the fix changes.
    const patch = '@@ -3,2 +3,2 @@\n     def load(self, data):\n-        return data\n+        return safe(data)\n';
    const getText = async () => BEFORE;
    const report = await mineFixCommit(ref, {
      getJson: async () => commit([{ filename: 'src/yaml/loader.py', status: 'modified', patch }]),
      getText,
      mapLines: fakeMapLines,
    });
    assert.deepEqual(report.symbols, ['yaml.loader.Loader.load']);
    assert.deepEqual(report.files, [{ path: 'src/yaml/loader.py', symbols: ['yaml.loader.Loader.load'] }]);
    assert.deepEqual(report.skipped, []);
  });

  test('test files, added files, comment-only changes and module-level changes are skipped with a reason', async () => {
    const patch = '@@ -1,2 +1,2 @@\n-import os\n+import sys\n';
    const report = await mineFixCommit(ref, {
      getJson: async () =>
        commit([
          { filename: 'tests/test_loader.py', status: 'modified', patch: '@@ -2,1 +2,1 @@\n-        return data\n+        return 1\n' },
          { filename: 'src/yaml/new.py', status: 'added', patch: '@@ -0,0 +1,1 @@\n+x = 1\n' },
          { filename: 'src/yaml/loader.py', status: 'modified', patch },
          { filename: 'src/yaml/loader.js', status: 'modified', patch: '@@ -2,1 +2,1 @@\n-x\n+y\n' },
        ]),
      getText: async () => BEFORE,
      mapLines: fakeMapLines,
    });
    assert.deepEqual(report.symbols, []);
    assert.deepEqual(report.skipped.map((s) => s.path), ['tests/test_loader.py', 'src/yaml/new.py', 'src/yaml/loader.py', 'src/yaml/loader.js']);
    assert.match(report.skipped[2].reason, /comments, blank lines or imports/);
  });

  test('a commit with no parent, or a file missing before the fix, is reported', async () => {
    const none = await mineFixCommit(ref, { getJson: async () => ({ parents: [], files: [] }), getText: async () => null, mapLines: fakeMapLines });
    assert.equal(none.skipped[0].reason, 'the commit has no parent to read the code before the fix');
    const missing = await mineFixCommit(ref, {
      getJson: async () => commit([{ filename: 'src/yaml/loader.py', status: 'modified', patch: '@@ -2,1 +2,1 @@\n-        return data\n' }]),
      getText: async () => null,
      mapLines: fakeMapLines,
    });
    assert.equal(missing.skipped[0].reason, 'file not found before the fix');
  });
});

describe('T-P2-ADV parity with the snapshot refresh', () => {
  test('the ZIP reader returns the same entries, ZIP64 included', () => {
    const records = fixtureRecords();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aisec-osvzip-'));
    try {
      for (const zip64 of [false, true]) {
        const file = writeZip(path.join(dir, `all-${zip64}.zip`), records.map((r, i) => ({ name: r.name, body: r.bytes, method: i % 2 ? 0 : 8 })), { zip64 });
        const buffer = fs.readFileSync(file);
        const ours = [...zipEntries(buffer)].map((e) => [e.name, e.data.toString('base64')]);
        const theirs = [...refresh.zipEntries(buffer)].map((e) => [e.name, e.data.toString('base64')]);
        assert.deepEqual(ours, theirs);
        assert.equal(ours.length, records.length);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('CVSS vectors score the same', () => {
    for (const vector of [
      'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
      'CVSS:3.0/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N',
      'CVSS:3.1/AV:X',
    ]) {
      assert.equal(cvss3BaseScore(vector), refresh.cvss3BaseScore(vector), vector);
    }
  });

  test('every fixture record gives the scanner the same advisories, except withdrawn ones', () => {
    let compared = 0;
    for (const { ecosystem, name, bytes, record } of fixtureRecords()) {
      for (const eco of OSV_ECOSYSTEMS) {
        const parsed = parseOsvRecord(record, eco, bytes);
        const expected = record.withdrawn ? [] : refresh.advisoriesOf(record, eco);
        assert.deepEqual(snapshotAdvisoriesOf(parsed), expected, `${ecosystem}/${name} as ${eco}`);
        compared += expected.length;
      }
    }
    assert.ok(compared >= 10, `compared ${compared} advisories`);
  });

  test('what the refresh dropped is now kept', () => {
    const records = new Map(fixtureRecords().map((r) => [r.name, r]));
    const mal = parseOsvRecord(records.get('MAL-2025-731.json')!.record, 'npm');
    assert.equal(mal.advisory.isMalicious, true, 'T-P2-ADV-02: MAL- ids are flagged');

    const withdrawn = parseOsvRecord(records.get('GHSA-22mf-97vh-x8rw.json')!.record, 'PyPI');
    assert.equal(withdrawn.advisory.withdrawn, '2019-07-03T16:48:55Z');
    assert.deepEqual(snapshotAdvisoriesOf(withdrawn), [], 'a withdrawn advisory gives the scanner nothing');

    const go = parseOsvRecord(records.get('GO-2020-0001.json')!.record, 'Go');
    assert.deepEqual(
      go.symbols.map((s) => s.symbol),
      ['Default', 'Logger', 'LoggerWithConfig', 'LoggerWithFormatter', 'LoggerWithWriter'].map((s) => `github.com/gin-gonic/gin.${s}`)
    );
    assert.ok(go.symbols.every((s) => s.source === 'metadata' && s.confidence === 'high'));

    const rust = parseOsvRecord(records.get('RUSTSEC-2021-0003.json')!.record, 'crates.io');
    assert.deepEqual(rust.symbols.map((s) => s.symbol), ['smallvec::SmallVec::insert_many']);

    const nova = parseOsvRecord(records.get('GHSA-22jm-4hxw-35jf.json')!.record, 'PyPI');
    assert.deepEqual(nova.affected.map((a) => [a.package, a.entryIndex]), [['nova', 0], ['nova', 1], ['nova', 2]], 'a package named three times keeps three entries');

    const pyyaml = parseOsvRecord(records.get('GHSA-8q59-q68h-6hv4.json')!.record, 'PyPI', records.get('GHSA-8q59-q68h-6hv4.json')!.bytes);
    assert.match(pyyaml.advisory.rawSha256, /^[0-9a-f]{64}$/);
    assert.equal(pyyaml.advisory.modified, (records.get('GHSA-8q59-q68h-6hv4.json')!.record as { modified: string }).modified);
    assert.ok(pyyaml.advisory.aliases.includes('CVE-2020-14343'));
  });

  test('a record without an id or a modified time is refused', () => {
    assert.throws(() => parseOsvRecord({ modified: '2024-01-01T00:00:00Z' }, 'npm'), /no id/);
    assert.throws(() => parseOsvRecord({ id: 'GHSA-x' }, 'npm'), /no modified time/);
  });
});

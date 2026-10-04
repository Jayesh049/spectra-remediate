/**
 * T-P2-ADV (no database): curated symbol files are checked strictly, import names are right, and the
 * advisory store reads OSV records exactly the way the snapshot refresh always has.
 *
 * ADV-03 and ADV-05 are the document's tests. The parity tests pin the TypeScript port in
 * services/feeds to scripts/osv-refresh.mjs: same ZIP reading, same CVSS, and the same advisories for
 * the scanner from every fixture record, except that withdrawn records are now left out.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { before, describe, test } from 'node:test';
import { CuratedSymbolError, loadCuratedSymbols, parseCuratedFile } from '../src/services/feeds/curated';
import { importBelongsTo, importNameRows, importNamesFor, loadImportNameMap } from '../src/services/feeds/importNames';
import { OSV_ECOSYSTEMS, parseOsvRecord, snapshotAdvisoriesOf } from '../src/services/feeds/osvRecord';
import { cvss3BaseScore, zipEntries } from '../src/services/feeds/osvZip';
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

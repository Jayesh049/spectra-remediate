/**
 * T-P1B-OSV: the advisory refresh reads OSV's exports correctly, without touching the network.
 *
 * The refresh script downloads one ZIP per ecosystem. These tests build a small ZIP in memory, in
 * the same shape, and check the reader, the CVSS arithmetic and the conversion to the snapshot the
 * scanner matches against.
 */
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import { before, describe, test } from 'node:test';

type Refresh = {
  zipEntries: (buffer: Buffer) => Iterable<{ name: string; data: Buffer }>;
  cvss3BaseScore: (vector: string) => number | null;
  advisoriesOf: (record: unknown, ecosystem: string) => Array<Record<string, unknown>>;
};
let refresh: Refresh;
let osv: typeof import('../src/services/scan/osv');

/** A ZIP with one entry per file: stored or deflated, as OSV's exports mix both. */
function zip(files: Array<{ name: string; text: string; deflate: boolean }>): Buffer {
  const parts: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const file of files) {
    const raw = Buffer.from(file.text);
    const data = file.deflate ? zlib.deflateRawSync(raw) : raw;
    const name = Buffer.from(file.name);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(file.deflate ? 8 : 0, 8);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(name.length, 26);
    parts.push(local, name, data);

    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE(20, 4);
    entry.writeUInt16LE(20, 6);
    entry.writeUInt16LE(file.deflate ? 8 : 0, 10);
    entry.writeUInt32LE(data.length, 20);
    entry.writeUInt32LE(raw.length, 24);
    entry.writeUInt16LE(name.length, 28);
    entry.writeUInt32LE(offset, 42);
    central.push(entry, name);
    offset += local.length + name.length + data.length;
  }
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, directory, end]);
}

const GHSA = {
  id: 'GHSA-mjmj-j48q-9wg2',
  aliases: ['CVE-2022-1471'],
  summary: 'SnakeYaml Constructor Deserialization Remote Code Execution',
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
  affected: [
    {
      package: { ecosystem: 'Maven', name: 'org.yaml:snakeyaml' },
      ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0' }] }],
      versions: Array.from({ length: 40 }, (_, i) => `1.${i}`),
    },
  ],
  published: '2022-12-12T21:19:47Z',
};

const MAL = {
  id: 'MAL-2024-1234',
  summary: 'Malicious code in example-typo (npm)',
  affected: [{ package: { ecosystem: 'npm', name: 'example-typo' }, versions: ['1.0.0', '1.0.1'] }],
};

const TWO_WINDOWS = {
  id: 'GHSA-aaaa-bbbb-cccc',
  summary: 'Two separate vulnerable windows',
  database_specific: { severity: 'MODERATE' },
  affected: [
    {
      package: { ecosystem: 'PyPI', name: 'jinja2' },
      ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.0' }, { fixed: '2.10.1' }, { introduced: '3.0.0' }, { last_affected: '3.1.2' }] }],
    },
  ],
};

before(async () => {
  // @ts-expect-error: a plain ES module without type declarations
  refresh = (await import('../../../scripts/osv-refresh.mjs')) as Refresh;
  osv = await import('../src/services/scan/osv');
});

describe('T-P1B-OSV refreshing the advisory snapshot', () => {
  test('the ZIP reader returns every entry, stored or deflated', () => {
    const buffer = zip([
      { name: 'GHSA-mjmj-j48q-9wg2.json', text: JSON.stringify(GHSA), deflate: true },
      { name: 'MAL-2024-1234.json', text: JSON.stringify(MAL), deflate: false },
    ]);
    const entries = [...refresh.zipEntries(buffer)];
    assert.deepEqual(entries.map((e) => e.name), ['GHSA-mjmj-j48q-9wg2.json', 'MAL-2024-1234.json']);
    assert.equal(JSON.parse(entries[0].data.toString('utf8')).id, GHSA.id);
    assert.equal(JSON.parse(entries[1].data.toString('utf8')).id, MAL.id);
    assert.throws(() => [...refresh.zipEntries(Buffer.from('not a zip at all'))], /not a zip/);
  });

  test('CVSS 3 base scores match the specification examples', () => {
    const cases: Array<[string, number]> = [
      ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8],
      ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10],
      ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N', 6.5],
      ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1],
      ['CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 7.8],
      ['CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0],
    ];
    for (const [vector, score] of cases) assert.equal(refresh.cvss3BaseScore(vector), score, vector);
    assert.equal(refresh.cvss3BaseScore('CVSS:3.1/AV:X'), null, 'an incomplete vector gives no score');
  });

  test('an OSV record becomes snapshot advisories the scanner matches against', () => {
    const [snake] = refresh.advisoriesOf(GHSA, 'Maven');
    assert.deepEqual(snake.ranges, [{ introduced: '0', fixed: '2.0' }]);
    assert.equal(snake.cvss, 9.8);
    assert.equal(snake.fixedVersion, '2.0');
    assert.equal(snake.versions, undefined, 'a long version list that repeats the range is dropped');
    assert.deepEqual(refresh.advisoriesOf(GHSA, 'npm'), [], 'only the ecosystem asked for');

    const [mal] = refresh.advisoriesOf(MAL, 'npm');
    assert.deepEqual(mal.versions, ['1.0.0', '1.0.1'], 'a malicious package keeps its exact versions');
    assert.deepEqual(refresh.advisoriesOf({ ...GHSA, withdrawn: '2023-01-01T00:00:00Z' }, 'Maven'), [], 'a withdrawn advisory is left out');

    const [jinja] = refresh.advisoriesOf(TWO_WINDOWS, 'PyPI');
    assert.deepEqual(jinja.ranges, [
      { introduced: '2.0', fixed: '2.10.1' },
      { introduced: '3.0.0', lastAffected: '3.1.2' },
    ]);
    assert.equal(jinja.cvss, 5.5, 'the GitHub label stands in when there is no vector');

    const snapshot = { generatedAt: '2026-09-27T00:00:00.000Z', source: 'test', advisories: [snake, mal, jinja] };
    const dep = (ecosystem: string, name: string, version: string) =>
      ({ ecosystem, name, version, direct: true, manifest: 'lock', purl: `pkg:x/${name}@${version}` }) as never;
    const { findings } = osv.matchAdvisories(
      [dep('Maven', 'org.yaml:snakeyaml', '1.33'), dep('npm', 'example-typo', '1.0.1'), dep('PyPI', 'jinja2', '3.1.2'), dep('PyPI', 'jinja2', '2.11.0')],
      snapshot as never
    );
    assert.deepEqual(
      findings.map((f) => `${f.package}@${f.version}:${f.ruleId}`),
      [
        'example-typo@1.0.1:aise.dependency.malicious-package',
        'jinja2@3.1.2:aise.dependency.known-vulnerability',
        'org.yaml:snakeyaml@1.33:aise.dependency.known-vulnerability',
      ],
      'jinja2 2.11.0 sits between the two windows and is not affected'
    );
  });
});

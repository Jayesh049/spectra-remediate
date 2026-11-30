/**
 * T-P2-ADV (database): the advisory store and the exploit feeds are written correctly, and only by
 * the owning role.
 *
 * The store tables are shared by every tenant and by every test file running at the same time, so
 * each test uses ids no other test uses (GHSA-test-..., CVE-2099-...), and anything that touches
 * rows it did not create (KEV entries leaving the catalogue, the curated symbol set) runs inside a
 * transaction that is rolled back.
 */
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { PoolClient } from 'pg';
import type { Ecosystem } from '../src/services/scan/dependencies';
import { closeDatabase, prepareDatabase } from './helpers/db';

type Mods = {
  pg: typeof import('../src/db/pg');
  store: typeof import('../src/services/feeds/store');
  record: typeof import('../src/services/feeds/osvRecord');
};
let m: Mods;

const run = randomUUID().slice(0, 8);
let counter = 0;
const ghsa = () => `GHSA-test-${run}-${++counter}`;
const cve = () => `CVE-2099-${parseInt(run, 16) % 1000000}${++counter}`;

function osvRecord(id: string, opts: { modified?: string; aliases?: string[]; ecosystems?: Ecosystem[]; fixed?: string; withdrawn?: string; pkg?: string } = {}) {
  return {
    id,
    modified: opts.modified ?? '2026-01-01T00:00:00.123456789Z',
    published: '2025-12-31T10:00:00Z',
    ...(opts.withdrawn ? { withdrawn: opts.withdrawn } : {}),
    aliases: opts.aliases ?? [],
    summary: `Test advisory ${id}`,
    severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
    database_specific: { cwe_ids: ['CWE-94'] },
    affected: (opts.ecosystems ?? ['npm']).map((ecosystem) => ({
      package: { ecosystem, name: opts.pkg ?? `test-pkg-${run}` },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: opts.fixed ?? '2.0.0' }] }],
    })),
  };
}

const admin = <T>(fn: (client: PoolClient) => Promise<T>): Promise<T> => m.pg.withAdmin(fn);

async function inTransaction<T>(fn: (client: PoolClient) => Promise<T>, commit = true): Promise<T> {
  return admin(async (client) => {
    await client.query('BEGIN');
    try {
      const value = await fn(client);
      await client.query(commit ? 'COMMIT' : 'ROLLBACK');
      return value;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    }
  });
}

async function importRecords(ecosystem: Ecosystem, records: unknown[], policy: 'vulns' | 'all' | 'none' = 'vulns') {
  return inTransaction(async (client) => {
    await m.store.lockFeeds(client);
    return m.store.upsertRecords(client, ecosystem, records.map((r) => m.record.parseOsvRecord(r, ecosystem)), policy);
  });
}

async function affectedRows(id: string): Promise<Array<{ ecosystem: string; entry_index: number; ranges: unknown }>> {
  return admin(async (client) => (await client.query('SELECT ecosystem, entry_index, ranges FROM spectra.advisory_affected WHERE advisory_id = $1 ORDER BY ecosystem COLLATE "C", entry_index', [id])).rows);
}

before(async () => {
  if (!['127.0.0.1', 'localhost', undefined].includes(process.env.AISE_PG_HOST)) throw new Error('advisory-store tests write shared tables and run against a local database only');
  await prepareDatabase();
  m = {
    pg: await import('../src/db/pg'),
    store: await import('../src/services/feeds/store'),
    record: await import('../src/services/feeds/osvRecord'),
  };
});

after(async () => {
  await admin((client) => client.query(`DELETE FROM spectra.advisory WHERE id LIKE $1`, [`GHSA-test-${run}-%`]));
  await admin((client) => client.query(`DELETE FROM spectra.epss_score WHERE cve LIKE 'CVE-2099-%' AND model_version LIKE $1`, [`test-${run}%`]));
  await closeDatabase();
});

describe('T-P2-ADV the advisory store', () => {
  test('T-P2-ADV-01 importing the same records twice changes nothing', async () => {
    const id = ghsa();
    const first = await importRecords('npm', [osvRecord(id)]);
    assert.deepEqual(first, { inserted: 1, updated: 0, unchanged: 0 });
    const before = await admin(async (c) => (await c.query('SELECT updated_at, xmin::text FROM spectra.advisory WHERE id = $1', [id])).rows[0]);

    const second = await importRecords('npm', [osvRecord(id)]);
    assert.deepEqual(second, { inserted: 0, updated: 0, unchanged: 1 });
    const afterwards = await admin(async (c) => (await c.query('SELECT updated_at, xmin::text FROM spectra.advisory WHERE id = $1', [id])).rows[0]);
    assert.deepEqual(afterwards, before, 'the row was not even rewritten');
    assert.equal((await affectedRows(id)).length, 1);
  });

  test('a newer modified time replaces the record and its ranges', async () => {
    const id = ghsa();
    await importRecords('npm', [osvRecord(id, { fixed: '2.0.0' })]);
    const result = await importRecords('npm', [osvRecord(id, { modified: '2026-02-01T00:00:00Z', fixed: '2.1.0' })]);
    assert.deepEqual(result, { inserted: 0, updated: 1, unchanged: 0 });
    assert.deepEqual((await affectedRows(id)).map((r) => r.ranges), [[{ introduced: '0', fixed: '2.1.0' }]]);

    const older = await importRecords('npm', [osvRecord(id, { modified: '2025-06-01T00:00:00Z', fixed: '1.0.0' })]);
    assert.deepEqual(older, { inserted: 0, updated: 0, unchanged: 1 }, 'an older copy never overwrites a newer one');
  });

  test('T-P2-ADV-02 malicious packages are flagged, and their raw record is left out by default', async () => {
    const mal = `MAL-test-${run}`;
    const vuln = ghsa();
    try {
      await importRecords('npm', [osvRecord(mal), osvRecord(vuln)]);
      const rows = await admin(async (c) => (await c.query('SELECT id, is_malicious, raw IS NOT NULL AS has_raw, raw_sha256 FROM spectra.advisory WHERE id = ANY($1) ORDER BY id', [[mal, vuln]])).rows);
      const byId = new Map(rows.map((r) => [r.id, r]));
      assert.equal(byId.get(mal).is_malicious, true);
      assert.equal(byId.get(mal).has_raw, false);
      assert.equal(byId.get(vuln).is_malicious, false);
      assert.equal(byId.get(vuln).has_raw, true);
      assert.match(byId.get(mal).raw_sha256, /^[0-9a-f]{64}$/);
    } finally {
      await admin((c) => c.query('DELETE FROM spectra.advisory WHERE id = $1', [mal]));
    }
  });

  test('a record shared by two ecosystems keeps rows for both, and a change refreshes both', async () => {
    const id = ghsa();
    await importRecords('npm', [osvRecord(id, { ecosystems: ['npm', 'PyPI'] })]);
    await importRecords('PyPI', [osvRecord(id, { ecosystems: ['npm', 'PyPI'] })]);
    assert.deepEqual((await affectedRows(id)).map((r) => [r.ecosystem, r.entry_index]), [['PyPI', 1], ['npm', 0]]);

    // The change arrives through npm first: PyPI's old ranges must not survive the PyPI import.
    await importRecords('npm', [osvRecord(id, { ecosystems: ['npm', 'PyPI'], modified: '2026-03-01T00:00:00Z', fixed: '3.0.0' })]);
    assert.deepEqual((await affectedRows(id)).map((r) => r.ecosystem), ['npm']);
    await importRecords('PyPI', [osvRecord(id, { ecosystems: ['npm', 'PyPI'], modified: '2026-03-01T00:00:00Z', fixed: '3.0.0' })]);
    assert.deepEqual(
      (await affectedRows(id)).map((r) => [r.ecosystem, r.ranges]),
      [['PyPI', [{ introduced: '0', fixed: '3.0.0' }]], ['npm', [{ introduced: '0', fixed: '3.0.0' }]]]
    );
  });

  test('withdrawn records are stored but never reach the scanner', async () => {
    const live = ghsa();
    const gone = ghsa();
    await importRecords('npm', [osvRecord(live), osvRecord(gone, { withdrawn: '2026-01-02T00:00:00Z' })]);
    const snapshot = await admin((c) => m.store.exportSnapshot(c, { ecosystems: ['npm'], source: 'test' }));
    const ids = new Set(snapshot.advisories.map((a) => a.id));
    assert.ok(ids.has(live));
    assert.ok(!ids.has(gone));
    const stored = await admin(async (c) => (await c.query('SELECT withdrawn IS NOT NULL AS withdrawn FROM spectra.advisory WHERE id = $1', [gone])).rows[0]);
    assert.equal(stored.withdrawn, true);
  });

  test('records that left the export lose their rows for that ecosystem', async () => {
    const keep = ghsa();
    const drop = ghsa();
    await importRecords('npm', [osvRecord(keep), osvRecord(drop)]);
    await inTransaction(async (client) => {
      // Everything else in npm stays: the prune is told about every id this test does not own.
      const { rows } = await client.query<{ advisory_id: string }>(`SELECT DISTINCT advisory_id FROM spectra.advisory_affected WHERE ecosystem = 'npm' AND advisory_id <> $1`, [drop]);
      await m.store.pruneEcosystem(client, 'npm', rows.map((r) => r.advisory_id));
    });
    assert.equal((await affectedRows(keep)).length, 1);
    assert.equal((await affectedRows(drop)).length, 0);
  });

  test('the exported snapshot is exactly what the scanner got before, for the real fixture records', async () => {
    const dir = path.join(__dirname, 'fixtures/feeds/osv');
    for (const ecosystem of fs.readdirSync(dir).sort() as Ecosystem[]) {
      const records = fs.readdirSync(path.join(dir, ecosystem)).sort().map((name) => JSON.parse(fs.readFileSync(path.join(dir, ecosystem, name), 'utf8')));
      await importRecords(ecosystem, records);
      const expected = records.flatMap((r) => m.record.snapshotAdvisoriesOf(m.record.parseOsvRecord(r, ecosystem)));
      const ids = new Set(records.map((r) => r.id as string));
      const snapshot = await admin((c) => m.store.exportSnapshot(c, { ecosystems: [ecosystem], source: 'test' }));
      assert.deepEqual(snapshot.advisories.filter((a) => ids.has(a.id)), expected, ecosystem);
    }
  });

  test('the application role can read the store but never write it', async () => {
    const rows = await m.pg.withoutTenant(null, () => m.pg.q('SELECT count(*)::int AS n FROM advisory WHERE id LIKE $1', [`GHSA-test-${run}-%`]));
    assert.ok(rows[0].n > 0, 'readable without a tenant');
    await assert.rejects(
      m.pg.withoutTenant(null, () => m.pg.exec(`INSERT INTO advisory (id, modified, raw_sha256) VALUES ($1, now(), 'x')`, [ghsa()])),
      /permission denied/
    );
    await assert.rejects(m.pg.withoutTenant(null, () => m.pg.exec(`DELETE FROM kev_entry WHERE cve = 'CVE-2099-0000'`)), /permission denied/);
  });
});

describe('T-P2-ADV-04 and T-P2-ADV-05 the mined rows in the store', () => {
  test('a wheel refresh replaces the metadata names of the packages it read, and nothing else', async () => {
    const pkg = `wheel-${run}-${++counter}`;
    const unread = `wheel-${run}-${++counter}`;
    await inTransaction(async (client) => {
      await client.query(
        `INSERT INTO spectra.package_import_name (ecosystem, package, import_name, source) VALUES
           ('PyPI', $1, 'old_name', 'metadata'), ('PyPI', $1, 'reviewed_name', 'curated'), ('PyPI', $2, 'kept_name', 'metadata')`,
        [pkg, unread]
      );
      const written = await m.store.replaceMetadataImportNames(client, [pkg], [{ ecosystem: 'PyPI', package: pkg, importName: 'new_name' }]);
      assert.equal(written, 1);
      const { rows } = await client.query<{ package: string; import_name: string; source: string }>(
        `SELECT package, import_name, source FROM spectra.package_import_name WHERE package = ANY($1)`,
        [[pkg, unread]]
      );
      const got = rows.map((r) => `${r.package === pkg ? 'read' : 'unread'} ${r.import_name} ${r.source}`).sort();
      assert.deepEqual(
        got,
        ['read new_name metadata', 'read reviewed_name curated', 'unread kept_name metadata'],
        'the reviewed name survives, a package not read keeps its rows'
      );
    }, false);
  });

  test('a fix-diff symbol is stored at medium confidence, and never replaces a reviewed symbol for the same name', async () => {
    const id = ghsa();
    const pkg = `Fix_Pkg.${run}.${++counter}`;
    await importRecords('PyPI', [osvRecord(id, { ecosystems: ['PyPI'], pkg })]);
    await inTransaction(async (client) => {
      const row = (symbol: string) => ({ advisoryId: id, ecosystem: 'PyPI' as const, package: pkg, symbol, evidenceUrl: 'https://github.com/o/r/commit/abcdef1' });
      assert.equal(await m.store.upsertFixDiffSymbols(client, [row('pkg.mod.load'), row('pkg.mod.dump')]), 2);
      assert.equal(await m.store.upsertFixDiffSymbols(client, [row('pkg.mod.load')]), 0, 'the same symbol is not stored twice');
      const { rows } = await client.query<{ symbol: string; source: string; confidence: string }>(
        `SELECT symbol, source, confidence FROM spectra.vulnerable_symbol WHERE advisory_id = $1 ORDER BY symbol`,
        [id]
      );
      assert.deepEqual(rows, [
        { symbol: 'pkg.mod.dump', source: 'fix_diff', confidence: 'medium' },
        { symbol: 'pkg.mod.load', source: 'fix_diff', confidence: 'medium' },
      ]);
      await client.query(`INSERT INTO spectra.vulnerable_symbol (advisory_id, ecosystem, package, symbol, source, confidence) VALUES ($1, 'PyPI', $2, 'pkg.mod.keep', 'curated', 'high')`, [id, pkg]);
      assert.equal(await m.store.upsertFixDiffSymbols(client, [row('pkg.mod.keep')]), 0, 'a reviewed row is kept as it was');
      const kept = await client.query<{ source: string }>(`SELECT source FROM spectra.vulnerable_symbol WHERE advisory_id = $1 AND symbol = 'pkg.mod.keep'`, [id]);
      assert.equal(kept.rows[0].source, 'curated');
    }, false);
  });
});

describe('T-P2-ADV-04 which advisories PATCHLENS mines', () => {
  test('only PyPI advisories with a GitHub fix commit, one package, not withdrawn', async () => {
    const fix = [{ type: 'FIX', url: 'https://github.com/o/r/commit/abcdef1' }];
    const good = ghsa();
    const twoPackages = ghsa();
    const noFix = ghsa();
    const withdrawn = ghsa();
    const pkg = `cand-${run}-${++counter}`;
    await importRecords('PyPI', [{ ...osvRecord(good, { ecosystems: ['PyPI'], pkg }), references: fix }]);
    await importRecords('PyPI', [{ ...osvRecord(twoPackages, { ecosystems: ['PyPI'], pkg }), references: fix }]);
    await admin((c) => c.query(`INSERT INTO spectra.advisory_affected (advisory_id, ecosystem, package, entry_index, ranges) VALUES ($1, 'PyPI', $2, 1, '[]'::jsonb)`, [twoPackages, `${pkg}-other`]));
    await importRecords('PyPI', [{ ...osvRecord(noFix, { ecosystems: ['PyPI'], pkg }), references: [{ type: 'WEB', url: 'https://github.com/o/r/pull/3' }] }]);
    await importRecords('PyPI', [{ ...osvRecord(withdrawn, { ecosystems: ['PyPI'], pkg, withdrawn: '2026-02-01T00:00:00Z' }), references: fix }]);

    const found = await inTransaction(async (client) => m.store.pyPiFixCandidates(client, 100000), false);
    const ours = found.filter((c) => [good, twoPackages, noFix, withdrawn].includes(c.id));
    assert.deepEqual(ours.map((c) => c.id), [good], 'only the single-package, un-withdrawn advisory with a commit is a candidate');
    assert.equal(ours[0].package, pkg);

    await inTransaction(async (client) => {
      await m.store.upsertFixDiffSymbols(client, [
        { advisoryId: good, ecosystem: 'PyPI', package: pkg, symbol: `${pkg}.load`, evidenceUrl: fix[0].url },
      ]);
      const after = await m.store.pyPiFixCandidates(client, 100000);
      assert.equal(after.some((c) => c.id === good), false, 'advisories that already have fix_diff symbols are not mined again');
    }, false);
  });
});

describe('T-P2-FED the exploit feeds in the store', () => {
  test('EPSS keeps a row only when a score is new or has moved', async () => {
    const id = cve();
    const model = `test-${run}`;
    const day = (date: string, percentile: number, modelVersion = model) => ({ modelVersion, scoreDate: date, rows: [{ cve: id, epss: 0.1, percentile }], skipped: 0 });
    const insert = (file: ReturnType<typeof day>) => inTransaction((c) => m.store.insertEpss(c, file, { history: 'changes', scope: null }));

    assert.equal((await insert(day('2026-09-01', 0.5))).inserted, 1, 'first score');
    assert.equal((await insert(day('2026-09-02', 0.505))).inserted, 0, 'moved less than 0.01');
    assert.equal((await insert(day('2026-09-03', 0.6))).inserted, 1, 'moved');
    assert.equal((await insert(day('2026-09-04', 0.6, `${model}-b`))).inserted, 1, 'new model');
    const latest = await admin(async (c) => (await c.query('SELECT score_date::text AS d, percentile, model_version FROM spectra.epss_latest WHERE cve = $1', [id])).rows[0]);
    assert.deepEqual(latest, { d: '2026-09-04', percentile: 0.6, model_version: `${model}-b` });
  });

  test('EPSS rows outside the scope are not stored', async () => {
    const wanted = cve();
    const other = cve();
    const result = await inTransaction(
      (c) => m.store.insertEpss(c, { modelVersion: `test-${run}`, scoreDate: '2026-09-01', rows: [{ cve: wanted, epss: 0.1, percentile: 0.2 }, { cve: other, epss: 0.1, percentile: 0.2 }], skipped: 0 }, { history: 'all', scope: new Set([wanted]) }),
      false
    );
    assert.deepEqual(result, { inserted: 1, unchanged: 0, outOfScope: 1 });
  });

  test('KEV entries that leave the catalogue stop counting, and count again if they return', async () => {
    const a = cve();
    const b = cve();
    const entry = (id: string) => ({ cve: id, dateAdded: '2026-09-01', dueDate: null, ransomware: false, vendorProject: null, product: null, vulnerabilityName: null });
    await inTransaction(async (client) => {
      await m.store.upsertKev(client, { catalogVersion: 'x', dateReleased: null, rows: [entry(a), entry(b)], skipped: 0 }, { markMissing: false });
      await m.store.upsertKev(client, { catalogVersion: 'y', dateReleased: null, rows: [entry(a)], skipped: 0 }, { markMissing: true });
      const removed = async (id: string) => (await client.query('SELECT removed_at IS NOT NULL AS r FROM spectra.kev_entry WHERE cve = $1', [id])).rows[0].r;
      assert.equal(await removed(a), false);
      assert.equal(await removed(b), true);
      await m.store.upsertKev(client, { catalogVersion: 'z', dateReleased: null, rows: [entry(a), entry(b)], skipped: 0 }, { markMissing: true });
      assert.equal(await removed(b), false);
    }, false);
  });

  test('curated symbols attach to every advisory known by the CVE for that package, and say which matched nothing', async () => {
    const id = cve();
    const advisory = ghsa();
    await importRecords('PyPI', [osvRecord(advisory, { ecosystems: ['PyPI'], aliases: [id], pkg: `Test_Pkg.${run}` })]);
    await inTransaction(async (client) => {
      const entry = (cveId: string) => ({
        file: 'symbols/PyPI/x.yaml', ecosystem: 'PyPI' as const, cve: cveId, package: `test-pkg-${run}`, importNames: ['test_pkg'], affected: '< 2.0.0',
        symbols: ['test_pkg.load'], note: null, confidence: 'high' as const, evidence: 'https://example.test/advisory', reviewedBy: null,
      });
      const result = await m.store.replaceCuratedSymbols(client, [entry(id), entry('CVE-2099-0000001')]);
      assert.equal(result.written, 1, 'matched despite the registry spelling the name differently');
      assert.deepEqual(result.unmatched, ['symbols/PyPI/x.yaml: CVE-2099-0000001 test-pkg-' + run]);
      const { rows } = await client.query('SELECT advisory_id, package, symbol, source FROM spectra.vulnerable_symbol WHERE advisory_id = $1', [advisory]);
      assert.deepEqual(rows, [{ advisory_id: advisory, package: `Test_Pkg.${run}`, symbol: 'test_pkg.load', source: 'curated' }]);
    }, false);
  });

  test('PATCHLENS fixes import records feed = fixes and preserves curated symbols', async () => {
    const advisory = ghsa();
    await importRecords('PyPI', [osvRecord(advisory, { ecosystems: ['PyPI'], pkg: `FixPkg.${run}` })]);
    await inTransaction(async (client) => {
      await client.query(
        `INSERT INTO spectra.vulnerable_symbol (advisory_id, ecosystem, package, symbol, source, confidence)
         VALUES ($1, 'PyPI', $2, 'fixpkg.curated_fn', 'curated', 'high')`,
        [advisory, `FixPkg.${run}`]
      );
      const written = await m.store.upsertFixDiffSymbols(client, [
        { advisoryId: advisory, ecosystem: 'PyPI', package: `FixPkg.${run}`, symbol: 'fixpkg.curated_fn', evidenceUrl: 'https://github.com/org/repo/commit/abcdef1' },
        { advisoryId: advisory, ecosystem: 'PyPI', package: `FixPkg.${run}`, symbol: 'fixpkg.mined_fn', evidenceUrl: 'https://github.com/org/repo/commit/abcdef1' },
      ]);
      assert.equal(written, 1, 'curated symbol was not overwritten while new fix_diff symbol inserted');
      await m.store.recordImport(client, {
        id: `imp-${run}`,
        feed: 'fixes',
        source: 'GitHub fix commits named by OSV advisories (PATCHLENS)',
        sha256: null,
        startedAt: new Date().toISOString(),
        records: 1,
        inserted: written,
        updated: 0,
        unchanged: 0,
        detail: { examined: 1 },
      });
      const { rows } = await client.query<{ feed: string }>(
        `SELECT feed FROM spectra.feed_import WHERE id = $1`,
        [`imp-${run}`]
      );
      assert.equal(rows[0]?.feed, 'fixes');
    }, false);
  });
});

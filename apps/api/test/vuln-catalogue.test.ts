/**
 * The vulnerability catalogue (Remediate search, 4 Oct 2026): reading MITRE's CWE file, the curated
 * aliases, text a single-byte database cannot hold, the import, and searching it as the application.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { parseCweXml } from '../src/services/catalogue/cweXml';
import { loadAliases, textFor, withAliases } from '../src/services/catalogue/store';

const FIXTURE = path.join(__dirname, 'fixtures', 'catalogue', 'cwe-sample.xml');
const sample = () => parseCweXml(fs.readFileSync(FIXTURE, 'utf8'));
const entry = (id: number) => sample().entries.find((e) => e.cweId === id)!;

describe('reading the CWE file', () => {
  test('the catalogue version and every weakness and category are read, views are not', () => {
    const catalogue = sample();
    assert.equal(catalogue.version, '4.20-test');
    assert.equal(catalogue.date, '2026-04-30');
    assert.deepEqual(catalogue.entries.map((e) => `${e.kind}:${e.cweId}`), [
      'weakness:22', 'weakness:71', 'weakness:74', 'weakness:79', 'weakness:89', 'weakness:943', 'weakness:1007', 'category:1347',
    ]);
  });

  test("a weakness keeps its name, description, MITRE's alternate terms, languages and usage", () => {
    const xss = entry(79);
    assert.equal(xss.id, 'CWE-79');
    assert.equal(xss.abstraction, 'Base');
    assert.equal(xss.status, 'Stable');
    assert.match(xss.description, /^The product does not neutralize user-controllable input/);
    assert.deepEqual(xss.alternateTerms, ['XSS', 'HTML Injection']);
    assert.deepEqual(xss.languages, ['Not Language-Specific', 'JavaScript']);
    assert.equal(xss.usage, 'Allowed');
    assert.deepEqual(xss.observedCves, ['CVE-2021-25926'], 'only CVE references, not other ids');
    assert.deepEqual(xss.taxonomy, [{ taxonomy: 'OWASP Top Ten 2021', entryId: 'A03', entryName: 'Injection' }]);
    assert.deepEqual(xss.consequences, [{ scopes: ['Confidentiality', 'Integrity'], impacts: ['Execute Unauthorized Code or Commands'] }]);
  });

  test('XHTML in a description becomes paragraphs and list items', () => {
    assert.equal(entry(79).extendedDescription, 'There are three main kinds of XSS:\n\n- Reflected XSS\n\n- Stored XSS');
  });

  test('mitigations keep every phase, the strategy, the description and the effectiveness', () => {
    const [first, second] = entry(79).mitigations;
    assert.deepEqual(first, {
      phases: ['Architecture and Design'],
      strategy: 'Libraries or Frameworks',
      description: "Use a vetted library or framework that does not allow this weakness to occur.\n\nExamples include Microsoft's Anti-XSS library and the OWASP ESAPI Encoding module.",
      effectiveness: 'High',
    });
    assert.deepEqual(second.phases, ['Implementation', 'Architecture and Design']);
    assert.equal(second.effectiveness, null);
  });

  test('the parent comes from the research view; another view counts only when that one names none', () => {
    assert.deepEqual(entry(89).parents, [943], 'research view parent, not the view-1003 one');
    assert.deepEqual(entry(79).parents, [74]);
    assert.deepEqual(entry(71).parents, []);
  });

  test("a category's members and a deprecated entry are recorded as such", () => {
    const injection = entry(1347);
    assert.equal(injection.kind, 'category');
    assert.deepEqual(injection.members, [79, 89]);
    assert.match(injection.description, /A03 category "Injection"/);
    assert.equal(entry(71).status, 'Deprecated');
    assert.equal(entry(71).usage, 'Prohibited');
  });

  test('a file that is not a CWE catalogue is refused', () => {
    assert.throws(() => parseCweXml('<?xml version="1.0"?><Something/>'), /not a CWE catalogue/);
    assert.throws(() => parseCweXml('<Weakness_Catalog Version="1"><Weaknesses>'), /.+/, 'broken XML is an error, not a partial import');
  });
});

describe('aliases', () => {
  test('MITRE terms and curated words are merged, lower-cased and without repeats', () => {
    const merged = withAliases(sample().entries, new Map([[79, ['xss', 'cross site scripting']]]), { strict: true });
    assert.deepEqual(merged.find((e) => e.cweId === 79)!.aliases, ['xss', 'html injection', 'cross site scripting']);
  });

  test('against the complete catalogue an alias for an unknown id stops the import; a partial file does not', () => {
    const aliases = new Map([[99999, ['made up']]]);
    assert.throws(() => withAliases(sample().entries, aliases, { strict: true }), /CWE-99999/);
    assert.doesNotThrow(() => withAliases(sample().entries, aliases, { strict: false }));
  });

  test('the shipped aliases file is valid and every key is a CWE id', () => {
    const aliases = loadAliases();
    assert.ok(aliases.size >= 50, `${aliases.size} entries`);
    for (const words of aliases.values()) for (const word of words) assert.equal(word, word.toLowerCase());
    assert.ok(aliases.get(79)!.includes('xss'));
    assert.ok(aliases.get(489)!.includes('web.config debug'));
  });

  test('a malformed aliases file is refused with the reason', () => {
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'aliases-')), 'aliases.yaml');
    fs.writeFileSync(file, 'XSS-79: [xss]\n');
    assert.throws(() => loadAliases(file), /"XSS-79" is not a CWE id/);
    fs.writeFileSync(file, 'CWE-79: xss\n');
    assert.throws(() => loadAliases(file), /CWE-79 needs a list of words/);
  });
});

describe('text a database can hold', () => {
  test('UTF8 keeps everything', () => {
    assert.equal(textFor('UTF8').fit('Cyrillic а and √'), 'Cyrillic а and √');
  });

  test('WIN1252 keeps its own characters and marks the others, counting them', () => {
    const text = textFor('WIN1252');
    assert.equal(text.fit('café “quoted” — €5'), 'café “quoted” — €5');
    assert.equal(text.fit('letter а, root √'), 'letter [U+0430], root [U+221A]');
    assert.equal(text.replaced(), 2);
  });
});

describe('the approved CWE file on this machine', () => {
  const approved = path.join(process.env.LOCALAPPDATA ?? path.join(os.homedir(), '.local', 'share'), 'spectra', 'cwe', 'cwec_latest.xml.zip');

  test('matches the lock, and every curated alias names an entry it has', { skip: !fs.existsSync(approved) && 'the approved CWE file is not downloaded here' }, async () => {
    const { readCatalogueFile } = await import('../src/services/catalogue/cli');
    const { xml } = readCatalogueFile({ file: null, dryRun: true });
    const catalogue = parseCweXml(xml);
    assert.equal(catalogue.version, '4.20');
    assert.equal(catalogue.entries.length, 1391);
    assert.equal(catalogue.entries.reduce((n, e) => n + e.mitigations.length, 0), 1710);
    assert.doesNotThrow(() => withAliases(catalogue.entries, loadAliases(), { strict: true }));
  });
});

describe('importing and searching', () => {
  let tenant: TestTenant;
  let m: {
    pg: typeof import('../src/db/pg');
    cli: typeof import('../src/services/catalogue/cli');
    store: typeof import('../src/services/catalogue/store');
  };
  const asApp = <T>(fn: () => Promise<T>) => m.pg.withTenant(tenant.tenantId, tenant.userId, fn);

  before(async () => {
    await prepareDatabase();
    m = {
      pg: await import('../src/db/pg'),
      cli: await import('../src/services/catalogue/cli'),
      store: await import('../src/services/catalogue/store'),
    };
    tenant = await createTenant('catalogue');
  });

  after(async () => {
    if (tenant) await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('an import writes every entry, and a second import of the same file only updates', async () => {
    const first = await m.cli.runCatalogueImport({ file: FIXTURE, dryRun: false });
    assert.equal(first.entries, 8);
    assert.equal(first.inserted + first.updated, 8);
    const second = await m.cli.runCatalogueImport({ file: FIXTURE, dryRun: false });
    assert.deepEqual([second.inserted, second.updated, second.removed], [0, 8, 0]);
  });

  test('a character the database cannot hold is kept as a visible marker, not dropped', async () => {
    const [homoglyph] = await asApp(() => m.store.getEntries([1007]));
    const encoding = await m.pg.withAdmin(async (c) => (await c.query<{ server_encoding: string }>('SHOW server_encoding')).rows[0].server_encoding);
    assert.match(homoglyph.description, encoding === 'UTF8' ? /Cyrillic letter а/ : /Cyrillic letter \[U\+0430\]/);
  });

  test('the words people type find the right entry first', async () => {
    const top = async (q: string) => (await asApp(() => m.store.searchCatalogue(q)))[0]?.entry.id;
    assert.equal(await top('sqli'), 'CWE-89');
    assert.equal(await top('SQL injection'), 'CWE-89');
    assert.equal(await top('xss'), 'CWE-79');
    assert.equal(await top('cross site scripting'), 'CWE-79');
    assert.equal(await top('directory traversal'), 'CWE-22');
    assert.equal(await top('path traversal'), 'CWE-22');
    assert.deepEqual(await asApp(() => m.store.searchCatalogue('nothing like this exists')), []);
  });

  test('a deprecated entry ranks below a current one', async () => {
    const results = await asApp(() => m.store.searchCatalogue('deprecated entry'));
    const deprecated = results.find((r) => r.entry.cweId === 71);
    if (deprecated) assert.ok(results.every((r) => r.entry.status === 'Deprecated' || r.rank >= deprecated.rank));
  });

  test('a parent finds its descendants in the research tree', async () => {
    const tree = await asApp(() => m.store.withDescendants([74]));
    assert.deepEqual(tree, [74, 79, 89, 943]);
  });

  test('the application can read the catalogue but never write it', async () => {
    await assert.rejects(
      () => asApp(() => m.pg.exec(`UPDATE catalogue_entry SET name = 'changed' WHERE cwe_id = 79`)),
      /permission denied/
    );
    await assert.rejects(() => asApp(() => m.pg.exec(`DELETE FROM catalogue_import`)), /permission denied/);
    const version = await asApp(() => m.store.catalogueVersion());
    assert.equal(version?.version, '4.20-test');
  });
});

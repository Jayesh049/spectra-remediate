/**
 * T-P2-RSK-IN: each kind of finding gets the risk inputs SPECTRA actually has evidence for, and the
 * reasons never claim more than that evidence.
 *
 * Decisions pinned here (1 Oct 2026): exposure comes from code clues until Phase 3 brings traffic; a
 * live high-confidence credential is easy to exploit; malicious packages skip the engine; hygiene is
 * always Track; the readily-exploitable list is read from the settings file.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { loadRiskConfig } from '../src/services/risk/config';
import {
  assessFinding,
  cveIdsOf,
  projectExposureOf,
  type FindingFacts,
  type ProjectExposure,
  type ThreatIntel,
} from '../src/services/risk/inputs';

const settings = loadRiskConfig();
const NO_INTEL: ThreatIntel = { advisories: new Map(), epss: new Map(), kev: new Map() };
const WEB_PROJECT: ProjectExposure = projectExposureOf(['src/routes/users.js', 'src/routes/orders.js', 'lib/util.js'], 0);
const LIBRARY: ProjectExposure = projectExposureOf(['lib/util.js', 'lib/parse.js'], 0);

function facts(over: Partial<FindingFacts>): FindingFacts {
  return {
    id: 'f1',
    projectId: 'p1',
    kind: 'sast',
    ruleId: 'aise.js.sqli',
    severity: 'high',
    confidence: 'high',
    cwe: [89],
    path: 'src/routes/users.js',
    extra: {},
    inHistoryOnly: null,
    declaredRoute: false,
    evidenceCves: [],
    probed: false,
    criticality: 2,
    ...over,
  };
}

function dependency(over: Partial<FindingFacts> = {}, extra: Record<string, unknown> = {}): FindingFacts {
  return facts({
    kind: 'dependency',
    ruleId: 'aise.dependency.known-vulnerability',
    severity: 'critical',
    cwe: [1395],
    path: 'package-lock.json',
    extra: { advisoryId: 'GHSA-jfh8-c2jp-5v3q', aliases: ['CVE-2021-44228'], cvss: 10, malicious: false, ...extra },
    ...over,
  });
}

describe('T-P2-RSK-IN first-party code', () => {
  test('SQL injection in a request handler, high confidence: Attend, because the class is easy to exploit', () => {
    const r = assessFinding(facts({}), NO_INTEL, WEB_PROJECT, settings);
    assert.equal(r.bucket, 'attend');
    assert.equal(r.score, 64);
    assert.equal(r.inputs.readilyExploitable, true);
    assert.equal(r.inputs.exposure, 'internet');
    assert.equal(r.inputs.sources.exposureFrom, 'path');
    assert.deepEqual(r.reasons, ['easily exploited weakness class, high confidence', 'handler is internet-facing']);
  });

  test('the same finding at medium confidence is not readily exploitable', () => {
    const r = assessFinding(facts({ confidence: 'medium' }), NO_INTEL, WEB_PROJECT, settings);
    assert.equal(r.inputs.readilyExploitable, false);
    assert.equal(r.bucket, 'track_star', 'high impact and internet-facing');
  });

  test('a weakness class outside the list ranks by severity alone', () => {
    const xss = assessFinding(facts({ cwe: [79], ruleId: 'aise.js.xss' }), NO_INTEL, WEB_PROJECT, settings);
    assert.equal(xss.inputs.readilyExploitable, false, 'cross-site scripting is left out on purpose');
    const nosql = assessFinding(facts({ cwe: [943], ruleId: 'aise.js.nosqli' }), NO_INTEL, WEB_PROJECT, settings);
    assert.equal(nosql.inputs.readilyExploitable, true, 'NoSQL injection was added to the list');
  });

  test('a test or sample path is not deployed, and wins over everything else', () => {
    const r = assessFinding(facts({ path: 'test/fixtures/routes/users.js', declaredRoute: true }), NO_INTEL, WEB_PROJECT, settings);
    assert.equal(r.inputs.exposure, 'not_deployed');
    assert.equal(r.bucket, 'track_star', 'still likely to be exploited, but not where anyone can reach it');
    assert.ok(r.notes.some((n) => n.startsWith('Not deployed')));
  });

  test('a .NET declared route makes code internet-facing and says so', () => {
    const r = assessFinding(facts({ path: 'Data/OrderRepository.cs', declaredRoute: true }), NO_INTEL, WEB_PROJECT, settings);
    assert.equal(r.inputs.exposure, 'internet');
    assert.equal(r.inputs.sources.exposureFrom, 'route');
    assert.ok(r.reasons.includes('a declared route reaches this code'));
  });

  test('code that is neither a handler nor reached by a route is unknown', () => {
    const r = assessFinding(facts({ path: 'lib/db.js' }), NO_INTEL, WEB_PROJECT, settings);
    assert.equal(r.inputs.exposure, 'unknown');
    assert.equal(r.bucket, 'track_star');
  });

  test('a SPECTRA safe probe is named as such, never as probing in production', () => {
    const r = assessFinding(facts({ probed: true }), NO_INTEL, WEB_PROJECT, settings);
    assert.equal(r.bucket, 'act');
    assert.equal(r.score, 80);
    assert.ok(r.reasons.includes('confirmed exploitable by a SPECTRA safe probe'));
    assert.ok(!r.reasons.includes('being probed in production'));
  });

  test('T-A5-PULSE-07b runtimeProbed keeps production wording', () => {
    const r = assessFinding(facts({ probed: true, runtimeProbed: true }), NO_INTEL, WEB_PROJECT, settings);
    assert.ok(r.reasons.includes('being probed in production'));
    assert.ok(!r.reasons.includes('confirmed exploitable by a SPECTRA safe probe'));
  });

  test('a runtime finding is internet-facing because it was seen in traffic', () => {
    const r = assessFinding(facts({ kind: 'runtime', path: null }), NO_INTEL, LIBRARY, settings);
    assert.equal(r.inputs.exposure, 'internet');
    assert.ok(r.reasons.includes('found in traffic to the running application'));
  });

  test('criticality moves the score, never the bucket', () => {
    const normal = assessFinding(facts({}), NO_INTEL, WEB_PROJECT, settings);
    const jewel = assessFinding(facts({ criticality: 3 }), NO_INTEL, WEB_PROJECT, settings);
    const low = assessFinding(facts({ criticality: 1 }), NO_INTEL, WEB_PROJECT, settings);
    assert.equal(jewel.bucket, normal.bucket);
    assert.equal(low.bucket, normal.bucket);
    assert.equal(jewel.score, 80);
    assert.equal(low.score, 51.2);
    assert.ok(jewel.notes.includes('Criticality: crown jewel (project setting).'));
  });
});

describe('T-P2-RSK-IN leaked credentials', () => {
  const secret = (over: Partial<FindingFacts>) =>
    facts({ kind: 'secret', ruleId: 'aise.secret.aws-access-key', severity: 'high', cwe: [798], path: 'src/config.js', inHistoryOnly: false, ...over });

  test('a live, high-confidence credential in the code is Attend', () => {
    const r = assessFinding(secret({}), NO_INTEL, WEB_PROJECT, settings);
    assert.equal(r.bucket, 'attend');
    assert.equal(r.score, 64);
    assert.ok(r.reasons.includes('a live credential in the current files'));
    assert.ok(!r.reasons.includes('handler is internet-facing'));
  });

  test('a critical one scores higher in the same bucket, and is never Act without more evidence', () => {
    const r = assessFinding(secret({ severity: 'critical' }), NO_INTEL, WEB_PROJECT, settings);
    assert.equal(r.bucket, 'attend');
    assert.equal(r.score, 76);
  });

  test('one only in the history is Track*', () => {
    const r = assessFinding(secret({ inHistoryOnly: true }), NO_INTEL, WEB_PROJECT, settings);
    assert.equal(r.bucket, 'track_star');
    assert.ok(r.notes.some((n) => n.startsWith('Only in the history')));
  });

  test('one in documentation is Track* at high confidence and Track at low', () => {
    assert.equal(assessFinding(secret({ path: 'docs/setup.md' }), NO_INTEL, WEB_PROJECT, settings).bucket, 'track_star');
    assert.equal(assessFinding(secret({ path: 'docs/setup.md', confidence: 'low' }), NO_INTEL, WEB_PROJECT, settings).bucket, 'track');
  });
});

describe('T-P2-RSK-IN known-vulnerable packages', () => {
  const intel = (over: Partial<ThreatIntel> = {}): ThreatIntel => ({
    advisories: new Map([['GHSA-jfh8-c2jp-5v3q', { cvssScore: 10, aliases: ['CVE-2021-44228'], isMalicious: false, hasSymbols: false }]]),
    epss: new Map(),
    kev: new Map(),
    ...over,
  });

  test('on the KEV list, in a project that serves requests: Act, naming what showed it serves requests', () => {
    const r = assessFinding(
      dependency(),
      intel({ kev: new Map([['CVE-2021-44228', { dateAdded: '2021-12-10', dueDate: '2021-12-24', ransomware: true }]]) }),
      WEB_PROJECT,
      settings
    );
    assert.equal(r.bucket, 'act');
    assert.equal(r.inputs.reach, 'unknown');
    assert.equal(r.score, 60, '100 x 1.0 impact x 1.0 threat x 0.6 reach unknown');
    assert.ok(r.reasons.includes('known exploited (KEV)'));
    assert.ok(r.reasons.includes('this project serves requests (src/routes/orders.js and 1 more file)'));
    assert.ok(r.notes.some((n) => n.includes('CISA Known Exploited Vulnerabilities list since 2021-12-10') && n.includes('ransomware')));
    assert.ok(r.notes.includes('Reach unknown: no symbol data for this advisory yet.'));
  });

  test('the same package in a library with no request handlers is Attend, not Act', () => {
    const r = assessFinding(
      dependency(),
      intel({ kev: new Map([['CVE-2021-44228', { dateAdded: '2021-12-10', dueDate: null, ransomware: false }]]) }),
      LIBRARY,
      settings
    );
    assert.equal(r.inputs.exposure, 'unknown');
    assert.equal(r.bucket, 'attend');
  });

  test('EPSS is the highest percentile across every CVE the advisory is known by', () => {
    const r = assessFinding(
      dependency({}, { aliases: ['CVE-2021-44228', 'CVE-2021-45046'] }),
      intel({
        epss: new Map([
          ['CVE-2021-44228', { epss: 0.5, percentile: 0.95, scoreDate: '2026-09-19', modelVersion: 'v2026.06.15' }],
          ['CVE-2021-45046', { epss: 0.1, percentile: 0.5, scoreDate: '2026-09-19', modelVersion: 'v2026.06.15' }],
        ]),
      }),
      WEB_PROJECT,
      settings
    );
    assert.equal(r.inputs.epssPercentile, 0.95);
    assert.equal(r.inputs.sources.epss?.cve, 'CVE-2021-44228');
    assert.equal(r.bucket, 'attend', 'likely to be exploited and internet-facing');
    assert.ok(r.notes.includes('EPSS 0.5 (percentile 0.95) for CVE-2021-44228, model v2026.06.15, scored 2026-09-19.'));
  });

  test('the advisory store CVSS wins over the one copied into the finding', () => {
    const r = assessFinding(dependency({}, { cvss: 5 }), intel(), WEB_PROJECT, settings);
    assert.equal(r.inputs.cvss, 10);
    assert.equal(r.inputs.sources.cvssFrom, 'advisory');
    const fallback = assessFinding(dependency({}, { cvss: 5 }), NO_INTEL, WEB_PROJECT, settings);
    assert.equal(fallback.inputs.cvss, 5);
    assert.equal(fallback.inputs.sources.cvssFrom, 'finding');
  });

  test('an analyzer-only row takes its CVEs from the dependency evidence', () => {
    const row = dependency({ extra: {}, evidenceCves: ['CVE-2021-44228'], ruleId: 'aise.dotnet.dep.vulnerable-package' });
    assert.deepEqual(cveIdsOf([row], new Map()), ['CVE-2021-44228']);
    const r = assessFinding(row, intel({ kev: new Map([['CVE-2021-44228', { dateAdded: '2021-12-10', dueDate: null, ransomware: false }]]) }), WEB_PROJECT, settings);
    assert.equal(r.inputs.kev, true);
    assert.equal(r.bucket, 'act');
  });

  test('a manifest in a sample folder is not deployed', () => {
    const r = assessFinding(dependency({ path: 'samples/demo/package-lock.json' }), intel(), WEB_PROJECT, settings);
    assert.equal(r.inputs.exposure, 'not_deployed');
  });

  test('an advisory with symbol data says reachability is the missing piece', () => {
    const r = assessFinding(
      dependency(),
      intel({ advisories: new Map([['GHSA-jfh8-c2jp-5v3q', { cvssScore: 10, aliases: ['CVE-2021-44228'], isMalicious: false, hasSymbols: true }]]) }),
      WEB_PROJECT,
      settings
    );
    assert.ok(r.notes.includes('Reach unknown: the vulnerable functions are known, but reachability analysis is not built yet.'));
  });

  test('an advisory with no CVE id says EPSS and KEV do not apply', () => {
    const r = assessFinding(dependency({}, { advisoryId: 'GHSA-zzzz-0000-test', aliases: [] }), NO_INTEL, WEB_PROJECT, settings);
    assert.ok(r.notes.includes('No CVE id is known for this advisory, so EPSS and KEV do not apply.'));
  });

  test('a malicious package skips the engine: Act, 100, first', () => {
    const r = assessFinding(dependency({ ruleId: 'aise.dependency.malicious-package' }, { advisoryId: 'MAL-2025-731', malicious: true, aliases: [] }), NO_INTEL, LIBRARY, settings);
    assert.deepEqual([r.bucket, r.score, r.override, r.reasons], ['act', 100, 'malicious', ['Malicious package: act now']]);
  });
});

describe('T-P2-RSK-IN hygiene and odd input', () => {
  test('a hygiene finding is always Track', () => {
    const r = assessFinding(facts({ kind: 'hygiene', ruleId: 'aise.hygiene.no-lockfile', severity: 'medium', cwe: [1395], path: 'package.json' }), NO_INTEL, WEB_PROJECT, settings);
    assert.deepEqual([r.bucket, r.override, r.reasons], ['track', 'hygiene', ['a hygiene issue rather than a way in']]);
  });

  test('a severity the engine does not know is scored as medium and says so', () => {
    const r = assessFinding(facts({ severity: 'urgent' }), NO_INTEL, WEB_PROJECT, settings);
    assert.equal(r.inputs.severity, 'medium');
    assert.ok(r.notes.some((n) => n.includes('"urgent"')));
  });

  test('project exposure needs a production handler file or a declared route', () => {
    assert.equal(projectExposureOf(['test/routes/a.js', 'docs/api/index.md'], 0).exposure, 'unknown');
    assert.equal(projectExposureOf(['lib/a.js'], 3).exposure, 'internet');
    assert.deepEqual(projectExposureOf(['b/routes/x.js', 'a/controllers/y.js'], 0), { exposure: 'internet', handlerFiles: 2, example: 'a/controllers/y.js', declaredRoutes: 0 });
  });
});

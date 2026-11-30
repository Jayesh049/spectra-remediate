/**
 * T-A2-VRD-01, 02, 03, 05, 06 (the pure parts): the structural signature, the near match, the weight
 * and the adjuster, with no database (04 VERDICT-MEMORY, P2, 22 October 2026).
 *
 * The fixture project under test/fixtures/algorithms/verdict holds five SQL flows of one shape (A to
 * D, with other variable names, a named handler, another file and four-space indentation), one near
 * it (E, one more call in the middle), one of the same rule and another shape (G) and an HTML flow
 * (F). The scanner is the frozen engine; the signature is read from what it reports.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';

const FIXTURE = path.join(process.cwd(), 'test', 'fixtures', 'algorithms', 'verdict');

function fixtureFiles(): Record<string, string> {
  const files: Record<string, string> = {};
  const walk = (dir: string, prefix: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(path.join(dir, entry.name), rel);
      else files[rel] = fs.readFileSync(path.join(dir, entry.name), 'utf8');
    }
  };
  walk(FIXTURE, '');
  return files;
}

describe('T-A2-VRD the signature, the match and the weight', async () => {
  const { scanFiles } = await import('../src/services/scan/sast');
  const { signatureOf, foldLine, shinglesOf } = await import('../src/services/algorithms/verdicts/signature');
  const { minhash, jaccard, exactJaccard } = await import('../src/services/algorithms/verdicts/minhash');
  const { weightOf, bestMatch } = await import('../src/services/algorithms/verdicts/propagate');
  const { adjustRisk } = await import('../src/services/risk/verdictAdjust');
  const { loadVerdictMemorySettings } = await import('../src/services/algorithms/settings');

  const settings = loadVerdictMemorySettings();
  const files = fixtureFiles();
  const { findings } = scanFiles(files);
  const sig = (file: string, line: number) => {
    const f = findings.find((x) => x.location.path === file && x.location.startLine === line);
    assert.ok(f, `the scanner found ${file}:${line}: ${findings.map((x) => `${x.location.path}:${x.location.startLine}`).join(', ')}`);
    const s = signatureOf({ ruleId: f.ruleId, kind: f.kind, language: f.language, location: f.location, snippet: f.snippet, trace: f.trace }, files, settings.minhashSize);
    assert.ok(s, `a signature for ${file}:${line}`);
    return s;
  };
  const A = sig('server.js', 12);
  const B = sig('server.js', 19);
  const E = sig('server.js', 26);
  const G = sig('server.js', 31);
  const F = sig('server.js', 36);
  const C = sig('routes/more.js', 11);
  const D = sig('routes/more.js', 18);

  test('folding: literals, variables and defined names go, calls, members and operators stay', () => {
    assert.equal(foldLine("  const name = req.query.name;"), 'const V = V . query . name ;');
    assert.equal(foldLine("db.query(\"SELECT * FROM users WHERE name = '\" + safe + \"'\", cb);"), 'V . query ( STR + V + STR , V ) ;');
    assert.equal(foldLine('function findTeam(req, res) {'), 'function F ( V , V ) {');
    assert.equal(foldLine('def lookup(name):'), 'def F ( V ) :');
    assert.equal(foldLine('public String getUser(String name) {'), 'public V F ( V V ) {');
    assert.equal(foldLine('$row = $db->real_escape_string($name);'), 'V = V - > real_escape_string ( V ) ;', 'a PHP member call keeps its name');
    assert.equal(foldLine('x = 42 + y'), 'V = NUM + V');
    assert.equal(foldLine('\t\t  res.send(`<p>${a}</p>`)   '), 'V . send ( STR )', 'indentation and trailing space do not matter');
  });

  test('T-A2-VRD-01 the signature survives other variable names, a named handler, another file and re-indentation', () => {
    assert.equal(B.sigHash, A.sigHash, 'other variable names and a named handler');
    assert.equal(C.sigHash, A.sigHash, 'another file, four-space indentation');
    assert.equal(D.sigHash, A.sigHash, 'another file');
    assert.deepEqual(C.parts.lines, A.parts.lines);
    assert.equal(A.parts.ruleId, 'aise.javascript.sqli.tainted-sql-string');
    assert.equal(A.parts.sinkClass, 'sqli');
  });

  test('T-A2-VRD-02 near: one more step in the middle is within the threshold; another shape and another rule are not', () => {
    const near = jaccard(A.minhash, E.minhash);
    const otherShape = jaccard(A.minhash, G.minhash);
    const otherRule = jaccard(A.minhash, F.minhash);
    assert.notEqual(E.sigHash, A.sigHash, 'not an exact match');
    assert.ok(near >= settings.nearJaccard, `near ${near.toFixed(3)} at or over ${settings.nearJaccard}`);
    assert.ok(otherShape < settings.nearJaccard, `another shape of the same rule ${otherShape.toFixed(3)} under the threshold`);
    assert.ok(otherRule < settings.nearJaccard, `another rule ${otherRule.toFixed(3)} under the threshold`);
    // The 0.85 of the settings sits between the near case and the other shape, with room on both sides.
    assert.equal(settings.nearJaccard, 0.85);
    assert.ok(near - settings.nearJaccard >= 0.04 && settings.nearJaccard - otherShape >= 0.15, `room: ${near.toFixed(3)} and ${otherShape.toFixed(3)} around 0.85`);
    // The three mutation cases of VRD-01 are exact, so they sit at 1.0, above any threshold.
    for (const other of [B, C, D]) assert.equal(jaccard(A.minhash, other.minhash), 1);
  });

  test('the MinHash estimate tracks the exact Jaccard of the shingle sets', () => {
    const a = shinglesOf(A.parts.lines);
    const e = shinglesOf(E.parts.lines);
    const g = shinglesOf(G.parts.lines);
    assert.ok(Math.abs(jaccard(minhash(a, 64), minhash(e, 64)) - exactJaccard(a, e)) <= 0.1, 'within 0.1 at 64 hashes');
    assert.ok(Math.abs(jaccard(minhash(a, 256), minhash(g, 256)) - exactJaccard(a, g)) <= 0.06, 'within 0.06 at 256 hashes');
    assert.deepEqual(minhash(a, 64), minhash([...a].reverse(), 64), 'order of the set does not matter');
    assert.ok(minhash(a, 64).every((v) => Number.isInteger(v) && v >= 0 && v <= 0x7fffffff), 'values fit the integer column');
  });

  test('T-A2-VRD-03 the weight: the base by reason class, a 90-day half-life, the count up to 3, near × 0.6', () => {
    const now = new Date('2026-10-22T12:00:00Z');
    const at = (daysAgo: number) => new Date(now.getTime() - daysAgo * 86_400_000).toISOString();
    const v = (over: Partial<{ status: 'confirmed' | 'false_positive' | 'accepted_risk'; reason_class: string | null; decided_at: string; count: number }>) => ({ status: 'false_positive' as const, reason_class: null, decided_at: at(0), count: 3, ...over });
    assert.equal(weightOf(v({}), 'exact', settings, now), 1);
    assert.equal(weightOf(v({ count: 1 }), 'exact', settings, now).toFixed(4), (1 / 3).toFixed(4));
    assert.equal(weightOf(v({ count: 2 }), 'exact', settings, now).toFixed(4), (2 / 3).toFixed(4));
    assert.equal(weightOf(v({ count: 7 }), 'exact', settings, now), 1, 'the count saturates at 3');
    assert.equal(weightOf(v({ decided_at: at(90) }), 'exact', settings, now).toFixed(4), '0.5000', 'half after 90 days');
    assert.equal(weightOf(v({ decided_at: at(180) }), 'exact', settings, now).toFixed(4), '0.2500');
    assert.equal(weightOf(v({}), 'near', settings, now).toFixed(4), '0.6000');
    assert.equal(weightOf(v({ reason_class: 'mitigated_elsewhere' }), 'exact', settings, now).toFixed(4), '0.9000');
    assert.equal(weightOf(v({ reason_class: 'test_code' }), 'exact', settings, now).toFixed(4), '0.9000');
    assert.equal(weightOf(v({ status: 'accepted_risk' }), 'exact', settings, now).toFixed(4), '0.8000');
    assert.equal(weightOf(v({ status: 'confirmed' }), 'exact', settings, now).toFixed(4), '0.6000');
    assert.equal(weightOf(v({ decided_at: at(-5) }), 'exact', settings, now), 1, 'a clock ahead of ours is not a bonus');
  });

  test('T-A2-VRD-02, 06 the best match: exact over near, countered signatures never, the finding its own verdict came from never', () => {
    const now = new Date('2026-10-22T12:00:00Z');
    const verdict = (id: string, s: typeof A, over: Record<string, unknown> = {}) => ({
      id,
      sig_hash: s.sigHash,
      minhash: s.minhash,
      parts: s.parts,
      status: 'false_positive' as const,
      reason_class: null,
      accepted_until: null,
      decided_at: now.toISOString(),
      count: 3,
      counter: false,
      source_finding_id: 'origin',
      ...over,
    });
    const exact = bestMatch(D, 'd', [verdict('va', A)], settings, now);
    assert.deepEqual(exact, { verdictId: 'va', kind: 'exact', weight: 1, adjusts: true });
    const near = bestMatch(E, 'e', [verdict('va', A)], settings, now);
    assert.equal(near?.kind, 'near');
    assert.equal(near?.weight.toFixed(4), '0.6000');
    assert.equal(near?.adjusts, false, 'under the 0.7 threshold');
    assert.equal(bestMatch(G, 'g', [verdict('va', A)], settings, now), null, 'another shape');
    assert.equal(bestMatch(F, 'f', [verdict('va', A)], settings, now), null, 'another rule');
    assert.equal(bestMatch(D, 'origin', [verdict('va', A)], settings, now), null, 'the finding the verdict came from');
    assert.equal(bestMatch(D, 'd', [verdict('va', A), verdict('vc', A, { counter: true, count: 1 })], settings, now), null, 'T-A2-VRD-06 a counter-signature stops it');
    assert.equal(bestMatch(D, 'd', [verdict('va', A, { status: 'accepted_risk', accepted_until: '2026-01-01T00:00:00Z' })], settings, now), null, 'an acceptance that ran out');
    const stronger = bestMatch(D, 'd', [verdict('va', A, { count: 1 }), verdict('vb', A, { status: 'confirmed' })], settings, now);
    assert.equal(stronger?.verdictId, 'vb', 'the strongest verdict wins: confirmed at 0.6 over a single false positive at 0.33');
    assert.equal(stronger?.adjusts, false, 'a confirmed verdict never moves the score');
  });

  test('T-A2-VRD-05 the adjuster: one bucket down or capped at Track, never over KEV or a confirmed probe', () => {
    const now = new Date('2026-10-22T12:00:00Z');
    const base = {
      bucket: 'attend' as const,
      bucketRank: 2,
      score: 55,
      override: null,
      inputs: { severity: 'high', cvss: null, confidence: 'high', reach: 'n/a', epssPercentile: null, kev: false, activelyProbed: false, readilyExploitable: true, exposure: 'internet', criticality: 3, sources: { cves: [], epss: null, kev: null, cvssFrom: null, exposureFrom: 'route' } },
      reasons: ['easily exploited weakness class, high confidence'],
      notes: [],
    } as any;
    const fp = { verdictId: 'v1', status: 'false_positive' as const, reasonClass: 'test_code', kind: 'exact' as const, weight: 0.9, acceptedUntil: null };

    const lowered = adjustRisk(base, fp, now);
    assert.equal(lowered.bucket, 'track_star');
    assert.equal(lowered.bucketRank, 1);
    assert.ok(lowered.reasons.includes('remembered decision: test code'));
    assert.deepEqual((lowered.inputs.sources as any).verdict, { id: 'v1', kind: 'exact', weight: 0.9, status: 'test_code', originalBucket: 'attend', effect: 'lowered' });
    assert.equal(base.bucket, 'attend', 'the input is not changed');

    const floor = adjustRisk({ ...base, bucket: 'track', bucketRank: 0 }, fp, now);
    assert.equal(floor.bucket, 'track');
    assert.equal((floor.inputs.sources as any).verdict.effect, 'kept');

    const accepted = { ...fp, status: 'accepted_risk' as const, reasonClass: 'accepted_risk', acceptedUntil: '2027-01-01T00:00:00Z' };
    const capped = adjustRisk({ ...base, bucket: 'act', bucketRank: 3 }, accepted, now);
    assert.equal(capped.bucket, 'track');
    assert.equal((capped.inputs.sources as any).verdict.effect, 'capped');
    const expired = adjustRisk({ ...base, bucket: 'act', bucketRank: 3 }, { ...accepted, acceptedUntil: '2026-01-01T00:00:00Z' }, now);
    assert.equal(expired.bucket, 'act', 'an acceptance that ran out caps nothing');

    const kev = adjustRisk({ ...base, inputs: { ...base.inputs, kev: true } }, fp, now);
    assert.equal(kev.bucket, 'attend');
    assert.match(kev.notes.at(-1)!, /known to be exploited/);
    const probed = adjustRisk({ ...base, inputs: { ...base.inputs, activelyProbed: true } }, fp, now);
    assert.equal(probed.bucket, 'attend');
    assert.match(probed.notes.at(-1)!, /a probe confirmed it/);

    // A malicious package or a hygiene issue keeps its bucket whatever a person decided before.
    const malicious = adjustRisk({ ...base, override: 'malicious' as const, bucket: 'act', bucketRank: 3 }, fp, now);
    assert.equal(malicious.bucket, 'act', 'the malicious override is not moved');
    assert.match(malicious.notes.at(-1)!, /malicious package, which a decision never moves/);
    const hygiene = adjustRisk({ ...base, override: 'hygiene' as const }, fp, now);
    assert.equal(hygiene.bucket, 'attend');
    assert.match(hygiene.notes.at(-1)!, /hygiene issue/);
  });
});

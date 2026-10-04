/**
 * T-P2-RSK: the risk engine v2 ranks the way the Phase 2 document says, and exactly like the tested
 * starter-kit engine it is ported from.
 *
 * RSK-01 to RSK-06 are the document's properties, checked on 500 generated inputs each. The worked
 * examples are the document's table. T-P2-RSK-PAR replays 1,000 seeded cases the original engine
 * answered (fixtures/risk/golden.json, made by make-golden.py) and requires the same bucket, score and
 * reasons for every one.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import fc from 'fast-check';
import { assess, assertInputs, Bucket, compareRisk, fixed2, round1, type RiskInputs } from '../src/services/risk/engine';

const RUNS = { numRuns: 500 };

const inputs: fc.Arbitrary<RiskInputs> = fc.record({
  severity: fc.constantFrom('critical', 'high', 'medium', 'low', 'info'),
  cvss: fc.option(fc.double({ min: 0, max: 10, noNaN: true }).map((x) => x + 0), { nil: null }),
  confidence: fc.constantFrom('high', 'medium', 'low'),
  reach: fc.constantFrom('reachable', 'unknown', 'not_reachable', 'n/a'),
  epssPercentile: fc.option(fc.double({ min: 0, max: 1, noNaN: true }).map((x) => x + 0), { nil: null }),
  kev: fc.boolean(),
  activelyProbed: fc.boolean(),
  readilyExploitable: fc.boolean(),
  exposure: fc.constantFrom('internet', 'internal', 'not_deployed', 'unknown'),
  criticality: fc.constantFrom(1, 2, 3),
});

const key = (i: RiskInputs) => assess(i);
const atLeast = (a: RiskInputs, b: RiskInputs) => compareRisk(key(a), key(b)) >= 0;

const BASE: RiskInputs = {
  severity: 'high',
  cvss: null,
  confidence: 'high',
  reach: 'n/a',
  epssPercentile: null,
  kev: false,
  activelyProbed: false,
  readilyExploitable: false,
  exposure: 'unknown',
  criticality: 2,
};

describe('T-P2-RSK risk engine v2 properties', () => {
  test('T-P2-RSK-01 the score always stays between 0 and 100', () => {
    fc.assert(
      fc.property(inputs, (i) => {
        const { score } = assess(i);
        return score >= 0 && score <= 100;
      }),
      RUNS
    );
  });

  test('T-P2-RSK-02 being on the KEV list never lowers a finding', () => {
    fc.assert(fc.property(inputs, (i) => atLeast({ ...i, kev: true }, { ...i, kev: false })), RUNS);
  });

  test('T-P2-RSK-03 reachable ranks at least as high as unknown, and unknown as not reachable', () => {
    fc.assert(
      fc.property(inputs, (i) => atLeast({ ...i, reach: 'reachable' }, { ...i, reach: 'unknown' }) && atLeast({ ...i, reach: 'unknown' }, { ...i, reach: 'not_reachable' })),
      RUNS
    );
  });

  test('T-P2-RSK-04 a higher EPSS percentile never lowers a finding', () => {
    fc.assert(
      fc.property(inputs, fc.double({ min: 0, max: 1, noNaN: true }), fc.double({ min: 0, max: 1, noNaN: true }), (i, a, b) => {
        const [lo, hi] = a <= b ? [a + 0, b + 0] : [b + 0, a + 0];
        return atLeast({ ...i, epssPercentile: hi }, { ...i, epssPercentile: lo });
      }),
      RUNS
    );
  });

  test('T-P2-RSK-05 exploited, reachable and internet-facing outranks anything not reachable, and is Act', () => {
    fc.assert(
      fc.property(inputs, inputs, (a, b) => {
        const urgent = assess({ ...a, kev: true, reach: 'reachable', exposure: 'internet' });
        const quiet = assess({ ...b, reach: 'not_reachable' });
        return compareRisk(urgent, quiet) > 0 && urgent.bucket === Bucket.ACT;
      }),
      RUNS
    );
  });

  test('T-P2-RSK-06 first-party injection on the internet is Attend, and Act once it is being probed', () => {
    const sqli: RiskInputs = { ...BASE, severity: 'high', confidence: 'high', reach: 'n/a', exposure: 'internet', readilyExploitable: true };
    assert.equal(assess(sqli).bucket, Bucket.ATTEND);
    assert.equal(assess({ ...sqli, activelyProbed: true }).bucket, Bucket.ACT);
  });

  test('the reasons explain the bucket', () => {
    const r = assess({ ...BASE, severity: 'high', reach: 'reachable', kev: true, exposure: 'internet' });
    assert.equal(r.bucket, Bucket.ACT);
    assert.ok(r.reasons.includes('known exploited (KEV)'));
    assert.ok(r.reasons.includes('handler is internet-facing'));
  });
});

describe('T-P2-RSK worked examples from the Phase 2 document', () => {
  test('A: CVSS 8.1, EPSS 0.97, not reachable is Track at 7.9 (the document computes it internet-facing)', () => {
    const r = assess({ ...BASE, cvss: 8.1, reach: 'not_reachable', epssPercentile: 0.97, exposure: 'internet' });
    assert.equal(r.bucket, Bucket.TRACK);
    assert.equal(r.score, 7.9);
    assert.ok(r.reasons.includes('vulnerable code is not reachable from any entry point'));
  });

  test('B: CVSS 7.5, in KEV, reachable, internet-facing is Act at 75.0', () => {
    const r = assess({ ...BASE, cvss: 7.5, reach: 'reachable', kev: true, exposure: 'internet' });
    assert.equal(r.bucket, Bucket.ACT);
    assert.equal(r.score, 75.0);
  });

  test('C: SQL injection in our own handler is Attend at 64.0, and Act at 80.0 when probed', () => {
    const c: RiskInputs = { ...BASE, severity: 'high', exposure: 'internet', readilyExploitable: true };
    assert.deepEqual([assess(c).bucket, assess(c).score], [Bucket.ATTEND, 64.0]);
    const probed = assess({ ...c, activelyProbed: true });
    assert.deepEqual([probed.bucket, probed.score], [Bucket.ACT, 80.0]);
  });

  test('D: CVSS 9.8, reach unknown, EPSS 0.35, internal is Track at 19.2', () => {
    const r = assess({ ...BASE, cvss: 9.8, reach: 'unknown', epssPercentile: 0.35, exposure: 'internal' });
    assert.equal(r.bucket, Bucket.TRACK);
    assert.equal(r.score, 19.2);
    assert.deepEqual(r.reasons, ['EPSS percentile 0.35']);
  });

  test('E: a weak hash in a test helper is Track at 5.5', () => {
    const r = assess({ ...BASE, severity: 'medium', exposure: 'not_deployed' });
    assert.equal(r.bucket, Bucket.TRACK);
    assert.equal(r.score, 5.5);
  });

  test('the score is capped at 100 before it is rounded', () => {
    const r = assess({ ...BASE, severity: 'critical', cvss: 10, kev: true, reach: 'reachable', exposure: 'internet', criticality: 3 });
    assert.equal(r.score, 100);
  });
});

describe('T-P2-RSK rounding and input checks', () => {
  test('round1 rounds exact ties to even, as Python does', () => {
    assert.equal(round1(12.25), 12.2);
    assert.equal(round1(12.75), 12.8);
    assert.equal(round1(0.25), 0.2);
    assert.equal(round1(0.75), 0.8);
    assert.equal(round1(19.2276), 19.2);
    assert.equal(round1(7.93), 7.9);
  });

  test('fixed2 writes exact ties as Python f-strings do', () => {
    assert.equal(fixed2(0.125), '0.12');
    assert.equal(fixed2(0.375), '0.38');
    assert.equal(fixed2(0.625), '0.62');
    assert.equal(fixed2(0.35), '0.35');
    assert.equal(fixed2(0.97), '0.97');
  });

  test('a value the engine does not know is an error, not a guess', () => {
    assert.throws(() => assertInputs({ ...BASE, severity: 'urgent' as never }), /unknown severity/);
    assert.throws(() => assertInputs({ ...BASE, criticality: 4 as never }), /criticality must be 1, 2 or 3/);
    assert.throws(() => assertInputs({ ...BASE, cvss: 11 }), /cvss must be between 0 and 10/);
    assert.throws(() => assertInputs({ ...BASE, cvss: Number.NaN }), /cvss/);
    assert.throws(() => assertInputs({ ...BASE, epssPercentile: 1.5 }), /EPSS percentile/);
  });
});

describe('T-P2-RSK-PAR the port answers exactly like the original engine', () => {
  test('1,000 seeded cases give the same bucket, score and reasons', () => {
    const golden = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/risk/golden.json'), 'utf8')) as { cases: unknown[][] };
    assert.equal(golden.cases.length, 1000);
    for (const [index, c] of golden.cases.entries()) {
      const [severity, cvss, confidence, reach, epss, kev, probed, readily, exposure, criticality, bucket, score, reasons] = c as [
        RiskInputs['severity'],
        number | null,
        RiskInputs['confidence'],
        RiskInputs['reach'],
        number | null,
        boolean,
        boolean,
        boolean,
        RiskInputs['exposure'],
        RiskInputs['criticality'],
        number,
        number,
        string[],
      ];
      const r = assess({ severity, cvss, confidence, reach, epssPercentile: epss, kev, activelyProbed: probed, readilyExploitable: readily, exposure, criticality });
      assert.deepEqual([r.bucket, r.score, r.reasons], [bucket, score, reasons], `case ${index}: ${JSON.stringify(c)}`);
    }
  });
});

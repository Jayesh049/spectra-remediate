/**
 * The catalogue of checks (coverage wave 1, 28 Sep 2026) stays honest: every weakness a rule reports
 * belongs to an OWASP Top 10:2025 category, every target claimed as covered has a check behind it,
 * and every target we cannot cover says why and where it is handled instead.
 */
import assert from 'node:assert/strict';
import { before, describe, test } from 'node:test';

type Mods = {
  catalogue: typeof import('../src/services/scan/catalogue');
  targets: typeof import('../src/services/scan/rules/targets');
  catalog: typeof import('../src/services/scan/rules/catalog');
};

let m: Mods;

before(async () => {
  m = {
    catalogue: await import('../src/services/scan/catalogue'),
    targets: await import('../src/services/scan/rules/targets'),
    catalog: await import('../src/services/scan/rules/catalog'),
  };
});

describe('the catalogue of checks', () => {
  test('every CWE a rule reports belongs to an OWASP Top 10:2025 category', () => {
    const known = new Set(m.targets.OWASP_TOP_10_2025.flatMap((t) => t.cwes));
    const unknown = m.catalogue
      .buildCatalogue()
      .rules.flatMap((rule) => rule.cwe.filter((cwe) => !known.has(cwe)).map((cwe) => `${rule.id}: CWE-${cwe}`));
    assert.deepEqual(unknown, []);
  });

  test('the counts are read from the rules, not typed in', () => {
    const { totals, rules } = m.catalogue.buildCatalogue();
    assert.equal(totals.codeRules, rules.length);
    assert.ok(rules.length >= m.catalog.ALL_RULES.length + 3, 'code rules plus the template and SQL rules');
    assert.equal(totals.secretDetectors, 24);
    assert.ok(totals.dependencyFiles >= 20);
    assert.equal(totals.ecosystems, 8);
  });

  test('a target claimed as covered has a check behind it, and one we cannot cover says why', () => {
    for (const target of m.catalogue.buildCatalogue().targets) {
      const where = `${target.code} ${target.name}`;
      if (target.state === 'covered' || target.state === 'partial') {
        assert.ok(target.rules.length + target.scanners.length > 0, `${where} is ${target.state} with nothing behind it`);
        assert.ok(target.coveredCwes.length > 0, where);
      }
      if (target.state === 'not_applicable') assert.ok(target.notApplicable, where);
      if (target.state === 'elsewhere') assert.ok(target.elsewhere?.how, where);
      if (target.state === 'partial') assert.ok(target.planned.length > 0 || target.elsewhere, `${where} is partial without saying what is missing`);
    }
  });

  test('both lists are complete: ten OWASP categories and twenty-five CWEs', () => {
    const { targets } = m.catalogue.buildCatalogue();
    assert.equal(targets.filter((t) => t.list === 'OWASP Top 10:2025').length, 10);
    const cwe2025 = targets.filter((t) => t.list === 'CWE Top 25 (2025)');
    assert.equal(cwe2025.length, 25);
    assert.deepEqual(
      cwe2025.map((t) => t.code),
      [
        'CWE-79', 'CWE-89', 'CWE-352', 'CWE-862', 'CWE-787',
        'CWE-22', 'CWE-416', 'CWE-125', 'CWE-78', 'CWE-94',
        'CWE-120', 'CWE-434', 'CWE-476', 'CWE-121', 'CWE-502',
        'CWE-122', 'CWE-863', 'CWE-20', 'CWE-284', 'CWE-200',
        'CWE-306', 'CWE-918', 'CWE-77', 'CWE-639', 'CWE-770',
      ]
    );
  });

  test('waves 1 and 2: JavaScript/TypeScript, C#, Java/Kotlin and Python have every group of new checks', () => {
    const { rules } = m.catalogue.buildCatalogue();
    const groups = {
      crypto: [321, 327, 329, 338, 326],
      config: [319, 347, 942, 1004, 209],
      injection: [1333, 117, 915, 434, 22],
    };
    for (const technology of ['JavaScript / TypeScript', 'C# / .NET', 'Java / Kotlin', 'Python']) {
      const cwes = new Set(rules.filter((r) => r.technologies.includes(technology)).flatMap((r) => r.cwe));
      for (const [group, expected] of Object.entries(groups)) {
        const missing = expected.filter((cwe) => !cwes.has(cwe));
        assert.deepEqual(missing, [], `${technology} is missing ${group} checks`);
      }
    }
    assert.ok(rules.some((r) => r.technologies.includes('SQL') && r.cwe.includes(89)), 'SQL scripts are checked for dynamic SQL');
  });

  test('rules about values and settings leave test code alone', async () => {
    const { scanFile, isTestPath } = await import('../src/services/scan/sast');
    const source = "export function save(t: string) {\n  localStorage.setItem('token', t);\n}\n";
    assert.equal(scanFile('src/app/auth.ts', source).length, 1, 'shipped code is reported');
    for (const path of ['src/app/auth.spec.ts', 'test/api/auth.test.ts', 'e2e/login.ts', 'Api.Tests/AuthTests.cs']) {
      assert.ok(isTestPath(path), path);
    }
    assert.equal(scanFile('src/app/auth.spec.ts', source).length, 0, 'a spec storing a fake token is not');
    assert.equal(isTestPath('src/contest/app.ts'), false);
  });

  test('a technology whose wave has not come yet shows as planned for it', () => {
    const crypto = m.catalogue.buildCatalogue().targets.find((t) => t.code === 'A04:2025')!;
    // Wave 3 shared crypto packs: A04 no longer lists PHP, Go or Ruby as planned.
    assert.equal(crypto.planned.find((p) => p.technology === 'PHP'), undefined);
    assert.equal(crypto.planned.find((p) => p.technology === 'Ruby'), undefined);
    assert.equal(crypto.planned.find((p) => p.technology === 'Go'), undefined);
    // Wave 2 is done: Java/Kotlin and Python have every crypto check the other stacks have.
    assert.equal(crypto.planned.find((p) => p.technology === 'Java / Kotlin'), undefined);
    assert.equal(crypto.planned.find((p) => p.technology === 'Python'), undefined);
  });

  test('wave 4–5: infra pack + language parity (CURRENT_WAVE = 5)', () => {
    const { technologies, rules, currentWave, targets } = m.catalogue.buildCatalogue();
    assert.equal(currentWave, 5);
    const infra = technologies.find((t) => t.name === 'Configuration and infrastructure');
    assert.ok(infra, 'infra technology listed');
    assert.equal(infra!.wave, 4);
    assert.ok(infra!.rules >= 15, `expected ≥15 infra rules, got ${infra!.rules}`);
    assert.ok(rules.some((r) => r.id.startsWith('aise.infra.')));
    const plannedRows = targets.reduce((n, t) => n + (t.planned?.length ?? 0), 0);
    assert.equal(plannedRows, 0, `wave-5 parity: expected 0 planned technology gaps, got ${plannedRows}`);
  });
});

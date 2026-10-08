/**
 * T-P1B-INV: every file in an upload is accounted for.
 *
 * The scan used to read only the code it could analyse and a few manifests, and said nothing about
 * the rest. These tests pin the new behaviour: every text file is read, what is left out is recorded
 * with a reason, and a project in a language we do not analyse is reported as such, never as clean.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';

type Mods = {
  inv: typeof import('../src/services/scan/inventory');
  limits: typeof import('../src/services/scan/limits');
  pipeline: typeof import('../src/services/scan/pipeline');
};

let m: Mods;
let tmp = '';

/** A fixture AWS key: shaped like the real thing, belonging to nobody. */
const AWS_KEY = 'AKIAIOSFODNN7Q7TMVB4';

function write(root: string, rel: string, content: string | Buffer) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content);
}

before(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aise-inventory-'));
  m = {
    inv: await import('../src/services/scan/inventory'),
    limits: await import('../src/services/scan/limits'),
    pipeline: await import('../src/services/scan/pipeline'),
  };
});

after(() => {
  fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 3 });
});

describe('T-P1B-INV file inventory and coverage', () => {
  test('every kind of file is recognised from its path', () => {
    const { classifyPath } = m.inv;
    const expect = (p: string, kind: string, language: string | null, analysed: boolean) =>
      assert.deepEqual(classifyPath(p), { kind, language, analysed }, p);

    expect('src/app.js', 'code', 'JavaScript', true);
    expect('src/app.tsx', 'code', 'TypeScript', true);
    expect('app/views.py', 'code', 'Python', true);
    expect('src/main/java/App.java', 'code', 'Java', true);
    expect('app/Main.kt', 'code', 'Kotlin', true);
    expect('Sources/App.swift', 'code', 'Swift', false);
    expect('package-lock.json', 'lockfile', null, false);
    expect('api/Gemfile.lock', 'lockfile', null, false);
    expect('pom.xml', 'manifest', null, false);
    expect('src/Api/Api.csproj', 'manifest', null, false);
    expect('src/main/resources/application.properties', 'config', null, false);
    expect('config/database.yml', 'config', null, false);
    expect('Dockerfile', 'config', null, false);
    expect('.env.production', 'config', null, false);
    expect('deploy/run.sh', 'config', null, false);
    expect('README.md', 'text', null, false);
  });

  test('vendored code and build output are recognised, and project scripts are not', () => {
    const { isVendored } = m.inv;
    for (const p of ['node_modules/lodash/index.js', 'vendor/autoload.php', 'dist/app.js', 'target/classes/App.class',
      'public/js/jquery.min.js', 'src/Api/bin/Release/net8.0/appsettings.json', 'app/__pycache__/x.pyc',
      // A JavaScript workspace's build output stays vendored; only NuGet's <Id>.<version>/build is kept.
      'packages/ui/build/index.js', 'packages/build/x.js', 'web/packages/Foo.1.0.0/build/sub/build/x.js']) {
      assert.equal(isVendored(p), true, p);
    }
    for (const p of ['src/app.js', 'bin/rails', 'bin/setup', 'lib/build.js', 'src/vendors.ts',
      'Api/packages/Microsoft.CodeDom.Providers.DotNetCompilerPlatform.2.0.0/build/net46/Microsoft.CodeDom.Providers.DotNetCompilerPlatform.props',
      'packages/Microsoft.Net.Compilers.2.10.0-beta2/build/Microsoft.Net.Compilers.props']) {
      assert.equal(isVendored(p), false, p);
    }
  });

  test('a repository on disk is read in full, and what is left out is recorded with a reason', () => {
    const root = path.join(tmp, 'repo');
    write(root, 'src/app.js', "const a = 1;\n");
    write(root, 'src/main/java/App.java', 'class App {}\n');
    write(root, 'src/main/resources/application.properties', `aws.accessKeyId=${AWS_KEY}\n`);
    write(root, 'node_modules/left-pad/index.js', 'module.exports = 1;\n');
    write(root, 'assets/logo.png', Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 0, 0]));
    write(root, 'data/blob.txt', Buffer.from('text then a null \u0000 byte'));

    const { files, inventory } = m.inv.readRepository(root);

    assert.deepEqual(Object.keys(files).sort(), [
      'src/app.js',
      'src/main/java/App.java',
      'src/main/resources/application.properties',
    ]);
    const skipped = Object.fromEntries(inventory.filter((e) => e.kind === 'skipped').map((e) => [e.path, e.skipReason]));
    assert.equal(skipped['node_modules/'], 'vendored', 'the whole folder is one record');
    assert.equal(skipped['assets/logo.png'], 'binary', 'known binary extension');
    assert.equal(skipped['data/blob.txt'], 'binary', 'text extension, binary content');
  });

  test('a lockfile over the code size limit is still read, because lockfiles are routinely megabytes', () => {
    const root = path.join(tmp, 'big-lock');
    const limits = { ...m.limits.DEFAULT_LIMITS, maxAnalysisFileBytes: 1024, maxTextFileBytes: 2048, maxLockfileBytes: 64 * 1024 };
    const packages: Record<string, { version: string }> = { '': { version: '1.0.0' } };
    for (let i = 0; i < 400; i++) packages[`node_modules/pkg-${i}`] = { version: '1.0.0' };
    packages['node_modules/lodash'] = { version: '4.17.20' };
    const lock = JSON.stringify({ lockfileVersion: 3, packages }, null, 2);
    assert.ok(lock.length > limits.maxTextFileBytes, 'bigger than the text limit');
    write(root, 'package-lock.json', lock);
    write(root, 'notes.txt', 'x'.repeat(4096));

    const { files, inventory } = m.inv.readRepository(root, limits);
    assert.ok(files['package-lock.json'], 'the lockfile was read');
    assert.equal(inventory.find((e) => e.path === 'notes.txt')?.skipReason, 'too_large', 'an ordinary big text file is not');
  });

  test('the read budget stops the scan from pulling a huge repository into memory', () => {
    const root = path.join(tmp, 'budget');
    for (let i = 0; i < 6; i++) write(root, `src/f${i}.js`, 'x'.repeat(1000));
    const limits = { ...m.limits.DEFAULT_LIMITS, maxRepositoryReadBytes: 3500 };
    const { files, inventory } = m.inv.readRepository(root, limits);

    assert.equal(Object.keys(files).length, 3);
    assert.equal(inventory.filter((e) => e.skipReason === 'over_budget').length, 3);
    const coverage = m.inv.coverageOf(inventory, limits);
    assert.equal(coverage.complete, false, 'a partial read is never reported as complete');
  });

  test('the coverage report says what was analysed and what was not', () => {
    const entries = m.inv.inventoryOf({
      'src/app.js': 'const a = 1;',
      'src/util.ts': 'export const b = 2;',
      'app/views.py': 'x = 1',
      'src/main/java/A.java': 'class A {}',
      'src/main/java/B.java': 'class B {}',
      'ios/App.swift': 'let a = 1',
      'ios/Util.swift': 'let b = 2',
      'config/application.yml': 'key: value',
      'package-lock.json': '{}',
      'node_modules/x/index.js': 'bad()',
    });
    const coverage = m.inv.coverageOf(entries);

    assert.deepEqual(coverage.analysedCode, { JavaScript: 1, TypeScript: 1, Python: 1, Java: 2 });
    assert.deepEqual(coverage.notAnalysedCode, { Swift: 2 });
    assert.equal(coverage.skipped.vendored, 1);
    assert.equal(coverage.secretsSearched, 9, 'every file read is searched for secrets, Swift and YAML included');
    assert.deepEqual(coverage.lockfiles, ['package-lock.json']);
    assert.equal(coverage.complete, false);
    assert.ok((coverage.examples.notAnalysed ?? []).length <= 5);

    const sentence = m.inv.describeCoverage(coverage);
    assert.match(sentence, /Not analysed yet: 2 Swift/);
    assert.match(sentence, /Searched 9 files for secrets/);
  });

  test('a project in only supported languages, fully read, is reported complete', () => {
    const coverage = m.inv.coverageOf(m.inv.inventoryOf({ 'src/app.js': 'const a = 1;', 'README.md': '# hi' }));
    assert.equal(coverage.complete, true);
    assert.deepEqual(coverage.notAnalysedCode, {});
  });

  test('the scan finds a secret in a properties file, and keeps vendored code out of the findings', () => {
    const { findings, coverage, stats } = m.pipeline.analyseFiles({
      tenantId: 't',
      projectId: 'p',
      commitSha: 'a'.repeat(40),
      trigger: 'manual',
      files: {
        'src/main/resources/application.properties': `aws.accessKeyId=${AWS_KEY}\n`,
        'ios/App.swift': 'let app = App()\n',
        'node_modules/bad/index.js':
          "const express = require('express');\nconst app = express();\napp.get('/u', (req, res) => { db.query('SELECT * FROM u WHERE id = ' + req.query.id); });\n",
      },
    });

    const secret = findings.find((f) => f.kind === 'secret');
    assert.ok(secret, 'the key in the properties file is found');
    assert.equal(secret!.occurrence.path, 'src/main/resources/application.properties');
    assert.ok(!findings.some((f) => f.occurrence.path.startsWith('node_modules/')), 'vendored code produces no findings');

    assert.deepEqual(coverage.notAnalysedCode, { Swift: 1 });
    assert.equal(coverage.skipped.vendored, 1);
    assert.equal((stats.coverage as { complete: boolean }).complete, false);
    assert.match(String(stats.coverageSummary), /Not analysed yet: 1 Swift/);
  });
});

/**
 * T-P1-SCA: what the application is made of, and which parts are known to be dangerous.
 *
 * Lockfiles are read per ecosystem, versions are matched against a local advisory snapshot, a
 * malicious package outranks everything, and a manifest with no lockfile is its own finding.
 */
import assert from 'node:assert/strict';
import path from 'node:path';
import { before, describe, test } from 'node:test';

type Mods = {
  deps: typeof import('../src/services/scan/dependencies');
  osv: typeof import('../src/services/scan/osv');
};

let m: Mods;
const SNAPSHOT = path.resolve(__dirname, '../../../data/osv/snapshot.json');

const PACKAGE_LOCK_V3 = JSON.stringify({
  name: 'demo',
  lockfileVersion: 3,
  packages: {
    '': { name: 'demo', version: '1.0.0' },
    'node_modules/lodash': { version: '4.17.20', license: 'MIT' },
    'node_modules/axios': { version: '0.21.1' },
    'node_modules/qs': { version: '6.11.0' },
    'node_modules/express': { version: '4.18.2' },
    'node_modules/express/node_modules/qs': { version: '6.9.7' },
  },
});

const PACKAGE_LOCK_V1 = JSON.stringify({
  name: 'legacy',
  lockfileVersion: 1,
  dependencies: {
    lodash: { version: '4.17.21' },
    express: { version: '4.17.1', dependencies: { qs: { version: '6.7.0' } } },
  },
});

const YARN_LOCK = `# yarn lockfile v1


lodash@^4.17.15:
  version "4.17.20"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz"

"@scope/thing@^1.2.0":
  version "1.2.3"
  resolved "https://registry.yarnpkg.com/@scope/thing/-/thing-1.2.3.tgz"
`;

const REQUIREMENTS = `# app dependencies
Flask==2.2.2
requests==2.28.1
PyYAML==5.3
django>=4.0          # a range, not a version: cannot be matched
-e ./local-package
`;

const POETRY_LOCK = `[[package]]
name = "flask"
version = "2.2.2"
category = "main"

[[package]]
name = "pytest"
version = "7.2.0"
category = "dev"
`;

before(async () => {
  m = {
    deps: await import('../src/services/scan/dependencies'),
    osv: await import('../src/services/scan/osv'),
  };
});

describe('T-P1-SCA dependencies', () => {
  test('T-P1-SCA-01 each lockfile format is read, with exact versions', () => {
    const npm = m.deps.parsePackageLock('package-lock.json', PACKAGE_LOCK_V3);
    assert.deepEqual(
      npm.map((d) => `${d.name}@${d.version}${d.direct ? '' : ' (indirect)'}`),
      ['axios@0.21.1', 'express@4.18.2', 'lodash@4.17.20', 'qs@6.11.0', 'qs@6.9.7 (indirect)']
    );
    assert.equal(npm.find((d) => d.name === 'lodash')?.licence, 'MIT');
    assert.equal(npm[0].purl, 'pkg:npm/axios@0.21.1');

    const legacy = m.deps.parsePackageLock('package-lock.json', PACKAGE_LOCK_V1);
    assert.deepEqual(legacy.map((d) => `${d.name}@${d.version}`), ['express@4.17.1', 'lodash@4.17.21', 'qs@6.7.0']);

    const yarn = m.deps.parseYarnLock('yarn.lock', YARN_LOCK);
    assert.deepEqual(yarn.map((d) => `${d.name}@${d.version}`), ['@scope/thing@1.2.3', 'lodash@4.17.20']);

    const pip = m.deps.parseRequirements('requirements.txt', REQUIREMENTS);
    assert.deepEqual(pip.map((d) => `${d.name}@${d.version}`), ['flask@2.2.2', 'pyyaml@5.3', 'requests@2.28.1']);

    const poetry = m.deps.parsePoetryLock('poetry.lock', POETRY_LOCK);
    assert.deepEqual(
      poetry.map((d) => `${d.name}@${d.version}${d.direct ? '' : ' (dev)'}`),
      ['flask@2.2.2', 'pytest@7.2.0 (dev)']
    );
  });

  test('T-P1-SCA-02 a known vulnerable version is matched, with the version that fixes it', () => {
    const snapshot = m.osv.loadSnapshot(SNAPSHOT);
    assert.ok(snapshot, 'the seed snapshot loads');

    const dependencies = m.deps.parsePackageLock('package-lock.json', PACKAGE_LOCK_V3);
    const { findings } = m.osv.matchAdvisories(dependencies, snapshot);

    const lodash = findings.find((f) => f.package === 'lodash');
    assert.ok(lodash, 'lodash 4.17.20 is reported');
    assert.equal(lodash!.advisoryId, 'GHSA-35jh-r3h4-6jhm');
    assert.equal(lodash!.fixedVersion, '4.17.21');
    assert.equal(lodash!.severity, 'high');
    assert.match(lodash!.remediation, /Upgrade lodash to 4\.17\.21/);
    assert.deepEqual(lodash!.aliases, ['CVE-2021-23337']);

    // Fixed versions are not reported.
    assert.equal(findings.some((f) => f.package === 'qs' && f.version === '6.11.0'), false);
    // The indirect copy still is.
    assert.equal(findings.some((f) => f.package === 'qs' && f.version === '6.9.7'), true);
  });

  test('T-P1-SCA-03 a malicious package is critical whatever its score says', () => {
    const snapshot = m.osv.loadSnapshot(SNAPSHOT)!;
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: { '': {}, 'node_modules/event-stream-utils': { version: '3.3.6' } },
    });

    const { findings } = m.osv.matchAdvisories(m.deps.parsePackageLock('package-lock.json', lock), snapshot);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].malicious, true);
    assert.equal(findings[0].severity, 'critical');
    assert.equal(findings[0].ruleId, 'aise.dependency.malicious-package');
    assert.match(findings[0].remediation, /rotate any credential/i);
  });

  test('T-P1-SCA-04 a manifest with no lockfile is a hygiene finding', () => {
    const result = m.deps.scanDependencies({
      'package.json': '{"name":"demo","dependencies":{"lodash":"^4.17.0"}}',
      'api/package.json': '{"name":"api"}',
      'api/package-lock.json': PACKAGE_LOCK_V3,
      'src/app.js': 'const a = 1;',
    });

    assert.deepEqual(result.manifestsWithoutLockfile, ['package.json']);
    assert.deepEqual(result.lockfiles, ['api/package-lock.json']);

    const [hygiene] = m.deps.noLockfileFindings(result.manifestsWithoutLockfile);
    assert.equal(hygiene.ruleId, 'aise.hygiene.no-lockfile');
    assert.equal(hygiene.severity, 'low');
    assert.ok(hygiene.message.includes('version ranges'));
  });

  test('versions compare the way a package manager would', () => {
    const { compareVersions, isAffected } = m.osv;
    assert.equal(compareVersions('1.2.3', '1.2.4'), -1);
    assert.equal(compareVersions('1.10.0', '1.9.0'), 1);
    assert.equal(compareVersions('2.0.0', '2.0.0'), 0);
    assert.equal(compareVersions('1.0.0-rc1', '1.0.0'), -1);
    assert.equal(compareVersions('4.17.20', '4.17.21'), -1);

    const advisory = {
      id: 'GHSA-test',
      ecosystem: 'npm' as const,
      package: 'thing',
      summary: 'test',
      ranges: [
        { introduced: '0', fixed: '1.0.2' },
        { introduced: '2.0.0', fixed: '2.2.2' },
      ],
    };
    assert.equal(isAffected('1.0.1', advisory), true);
    assert.equal(isAffected('1.0.2', advisory), false);
    assert.equal(isAffected('2.1.0', advisory), true);
    assert.equal(isAffected('2.2.2', advisory), false);
    assert.equal(isAffected('3.0.0', advisory), false);
  });

  test('the bill of materials is CycloneDX and names every package', () => {
    const dependencies = m.deps.parsePackageLock('package-lock.json', PACKAGE_LOCK_V3);
    const sbom = m.deps.toCycloneDx(dependencies, {
      projectName: 'demo',
      projectVersion: '1.0.0',
      timestamp: '2026-09-01T00:00:00.000Z',
      serialNumber: 'urn:uuid:00000000-0000-4000-7000-000000000000',
    }) as {
      bomFormat: string;
      specVersion: string;
      components: Array<{ name: string; version: string; purl: string; scope: string }>;
    };

    assert.equal(sbom.bomFormat, 'CycloneDX');
    assert.equal(sbom.specVersion, '1.5');
    assert.equal(sbom.components.length, dependencies.length);
    assert.equal(sbom.components[0].purl, 'pkg:npm/axios@0.21.1');
    assert.ok(sbom.components.some((c) => c.scope === 'optional'), 'indirect packages are marked');
    assert.ok(JSON.parse(JSON.stringify(sbom)), 'it serialises');
  });

  test('CycloneDX 1.5 links vulnerabilities to unique bom-ref entries across multiple manifests', () => {
    const deps = [
      ...m.deps.parsePackageLock('api/package-lock.json', PACKAGE_LOCK_V3),
      ...m.deps.parsePackageLock('web/package-lock.json', PACKAGE_LOCK_V3),
    ];
    const snapshot = m.osv.loadSnapshot(SNAPSHOT)!;
    const { findings } = m.osv.matchAdvisories(deps, snapshot);
    const sbom = m.deps.toCycloneDx(deps, {
      projectName: 'monorepo',
      projectVersion: '1.0.0',
      vulnerabilities: findings.map((f) => ({
        id: f.advisoryId,
        aliases: f.aliases,
        severity: f.severity,
        cvss: f.cvss,
        cwes: [1395],
        description: f.message,
        recommendation: f.remediation,
        packageName: f.package,
        packageVersion: f.version,
        ecosystem: f.ecosystem,
        manifest: f.manifest,
      })),
    }) as {
      bomFormat: string;
      specVersion: string;
      components: Array<{ 'bom-ref': string; purl: string; name: string }>;
      vulnerabilities: Array<{ id: string; cwes?: number[]; affects?: Array<{ ref: string }> }>;
    };

    const bomRefs = sbom.components.map((c) => c['bom-ref']);
    assert.equal(new Set(bomRefs).size, bomRefs.length, 'every component bom-ref is unique across manifests');
    const bomRefSet = new Set(bomRefs);
    assert.ok(sbom.vulnerabilities.length > 0);
    for (const v of sbom.vulnerabilities) {
      for (const cwe of v.cwes ?? []) assert.ok(Number.isInteger(cwe) && cwe >= 1);
      for (const a of v.affects ?? []) assert.ok(bomRefSet.has(a.ref), `affects.ref ${a.ref} exists in components`);
    }
  });

  test('with no snapshot at all, nothing is guessed', () => {
    const { findings, snapshotAge } = m.osv.matchAdvisories(
      m.deps.parsePackageLock('package-lock.json', PACKAGE_LOCK_V3),
      m.osv.loadSnapshot(path.join(__dirname, 'no-such-snapshot.json'))
    );
    assert.deepEqual(findings, []);
    assert.equal(snapshotAge, null);
  });

  test('a repository scan reads every lockfile it can find', () => {
    const result = m.deps.scanDependencies({
      'package-lock.json': PACKAGE_LOCK_V3,
      'service/requirements.txt': REQUIREMENTS,
      'worker/poetry.lock': POETRY_LOCK,
      'ui/yarn.lock': YARN_LOCK,
      'README.md': '# demo',
    });

    assert.deepEqual(result.lockfiles, ['package-lock.json', 'service/requirements.txt', 'ui/yarn.lock', 'worker/poetry.lock']);
    assert.ok(result.dependencies.length >= 12);
    assert.ok(result.dependencies.every((d) => d.purl.startsWith('pkg:')));
  });
});

const POM = `<project>
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>2.7.0</version>
  </parent>
  <version>1.4.0</version>
  <properties>
    <snakeyaml.version>1.33</snakeyaml.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>\${snakeyaml.version}</version>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <!-- <dependency><groupId>x</groupId><artifactId>commented</artifactId><version>1.0</version></dependency> -->
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.12</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>ranged</artifactId>
      <version>[1.0,2.0)</version>
    </dependency>
  </dependencies>
</project>`;

const GRADLE_KTS = `dependencies {
    implementation("com.fasterxml.jackson.core:jackson-databind:2.13.2")
    implementation 'org.apache.logging.log4j:log4j-core:2.14.1'
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.0")
    implementation("com.example:dynamic:1.+")
    implementation("com.example:variable:$someVersion")
}`;

const GO_SUM = `github.com/gin-gonic/gin v1.7.0 h1:jGB9xAJQ12AIGNB4HguylppmDK1Am9ppF7XnGXXJuoU=
github.com/gin-gonic/gin v1.7.0/go.mod h1:jD2toBW3GZUr5UMcdrwQA10I7RuaFOl/SGeDjXkfUtY=
golang.org/x/net v0.0.0-20220127200216-cd36cc0744dd h1:O7DYs+zxREGLKzKoMQrtrEacpb0ZVXA5rIwylE2Xchk=
`;

const GO_MOD = `module example.com/app

go 1.21

require (
\tgithub.com/gin-gonic/gin v1.7.0
\tgolang.org/x/net v0.0.0-20220127200216-cd36cc0744dd // indirect
)
`;

const CSPROJ = `<Project Sdk="Microsoft.NET.Sdk.Web">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
    <PackageReference Include="Serilog">
      <Version>2.10.0</Version>
    </PackageReference>
    <PackageReference Include="Floating" Version="6.*" />
  </ItemGroup>
</Project>`;

const NUGET_LOCK = JSON.stringify({
  version: 1,
  dependencies: {
    'net8.0': {
      'Newtonsoft.Json': { type: 'Direct', requested: '[12.0.1, )', resolved: '12.0.1' },
      'System.Text.Encodings.Web': { type: 'Transitive', resolved: '4.5.0' },
      MyLibrary: { type: 'Project' },
    },
  },
});

const CARGO_LOCK = `version = 3

[[package]]
name = "app"
version = "0.1.0"

[[package]]
name = "regex"
version = "1.5.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
`;

const COMPOSER_LOCK = JSON.stringify({
  packages: [{ name: 'guzzlehttp/guzzle', version: '7.4.1' }, { name: 'laravel/framework', version: 'v8.0.0' }],
  'packages-dev': [{ name: 'phpunit/phpunit', version: '9.5.0' }],
});

const GEMFILE_LOCK = `GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.13.3-x86_64-linux)
      racc (~> 1.4)
    racc (1.6.0)
    rails (6.1.4)

PLATFORMS
  x86_64-linux

DEPENDENCIES
  nokogiri
  rails (~> 6.1)
`;

const PNPM_LOCK = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      lodash:
        specifier: ^4.17.20
        version: 4.17.20

packages:

  lodash@4.17.20:
    resolution: {integrity: sha512-abc}

  '@babel/core@7.22.0':
    resolution: {integrity: sha512-def}

  react-dom@18.2.0(react@18.2.0):
    resolution: {integrity: sha512-ghi}
`;

const UV_LOCK = `version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "jinja2"
version = "3.1.2"
source = { registry = "https://pypi.org/simple" }
`;

describe('T-P1B-DEP lockfiles for every stack', () => {
  const byName = (deps: ReadonlyArray<{ name: string; version: string; direct: boolean; ecosystem: string; purl: string }>) =>
    Object.fromEntries(deps.map((d) => [d.name, { version: d.version, direct: d.direct, ecosystem: d.ecosystem, purl: d.purl }]));

  test('Maven: pom.xml versions, including properties; parent-managed and ranged versions are not guessed', () => {
    const deps = byName(m.deps.parsePom('pom.xml', POM));
    assert.deepEqual(Object.keys(deps).sort(), ['junit:junit', 'org.yaml:snakeyaml']);
    assert.equal(deps['org.yaml:snakeyaml'].version, '1.33');
    assert.equal(deps['org.yaml:snakeyaml'].purl, 'pkg:maven/org.yaml/snakeyaml@1.33');
    assert.equal(deps['junit:junit'].direct, false, 'test scope');
  });

  test('Gradle: exact coordinates are read, dynamic and variable versions are not', () => {
    const deps = byName(m.deps.parseGradleBuild('build.gradle.kts', GRADLE_KTS));
    assert.deepEqual(Object.keys(deps).sort(), [
      'com.fasterxml.jackson.core:jackson-databind',
      'org.apache.logging.log4j:log4j-core',
      'org.junit.jupiter:junit-jupiter',
    ]);
    assert.equal(deps['org.junit.jupiter:junit-jupiter'].direct, false);
    const locked = byName(m.deps.parseGradleLock('gradle.lockfile', 'org.yaml:snakeyaml:1.30=compileClasspath,runtimeClasspath\nempty=\n'));
    assert.equal(locked['org.yaml:snakeyaml'].version, '1.30');
  });

  test('NuGet: project references and the lockfile, with the lockfile preferred in the same folder', () => {
    const project = byName(m.deps.parseNugetProject('Api/Api.csproj', CSPROJ));
    assert.deepEqual(project, {
      'Newtonsoft.Json': { version: '12.0.1', direct: true, ecosystem: 'NuGet', purl: 'pkg:nuget/Newtonsoft.Json@12.0.1' },
      Serilog: { version: '2.10.0', direct: true, ecosystem: 'NuGet', purl: 'pkg:nuget/Serilog@2.10.0' },
    });
    const scanned = m.deps.scanDependencies({ 'Api/Api.csproj': CSPROJ, 'Api/packages.lock.json': NUGET_LOCK });
    assert.deepEqual(
      scanned.dependencies.map((d) => `${d.name}@${d.version}:${d.direct}:${d.manifest}`).sort(),
      ['Newtonsoft.Json@12.0.1:true:Api/packages.lock.json', 'System.Text.Encodings.Web@4.5.0:false:Api/packages.lock.json']
    );
  });

  test('Go: go.sum versions without the v, with go.mod saying what is direct', () => {
    const scanned = m.deps.scanDependencies({ 'go.sum': GO_SUM, 'go.mod': GO_MOD });
    const deps = byName(scanned.dependencies);
    assert.equal(deps['github.com/gin-gonic/gin'].version, '1.7.0');
    assert.equal(deps['github.com/gin-gonic/gin'].direct, true);
    assert.equal(deps['golang.org/x/net'].version, '0.0.0-20220127200216-cd36cc0744dd');
    assert.equal(deps['golang.org/x/net'].direct, false);
    assert.ok(scanned.dependencies.every((d) => d.manifest === 'go.sum'), 'go.mod entries give way to go.sum');
    assert.deepEqual(scanned.manifestsWithoutLockfile, []);
  });

  test('Cargo, Composer, RubyGems, pnpm and uv lockfiles', () => {
    assert.deepEqual(byName(m.deps.parseCargoLock('Cargo.lock', CARGO_LOCK)), {
      regex: { version: '1.5.4', direct: false, ecosystem: 'crates.io', purl: 'pkg:cargo/regex@1.5.4' },
    });
    const composer = byName(m.deps.parseComposerLock('composer.lock', COMPOSER_LOCK));
    assert.equal(composer['laravel/framework'].version, '8.0.0', 'the leading v is dropped');
    assert.equal(composer['phpunit/phpunit'].direct, false);
    const gems = byName(m.deps.parseGemfileLock('Gemfile.lock', GEMFILE_LOCK));
    assert.deepEqual(Object.keys(gems).sort(), ['nokogiri', 'racc', 'rails'], 'a requirement line is not a gem');
    assert.equal(gems.nokogiri.version, '1.13.3', 'the platform is not part of the version');
    assert.equal(gems.racc.direct, false);
    assert.equal(gems.rails.direct, true);
    const pnpm = byName(m.deps.parsePnpmLock('pnpm-lock.yaml', PNPM_LOCK));
    assert.deepEqual(
      Object.entries(pnpm).map(([name, d]) => `${name}@${d.version}:${d.direct}`).sort(),
      ['@babel/core@7.22.0:false', 'lodash@4.17.20:true', 'react-dom@18.2.0:false']
    );
    const uv = m.deps.scanDependencies({ 'uv.lock': UV_LOCK }).dependencies;
    assert.deepEqual(uv.map((d) => `${d.ecosystem}:${d.name}@${d.version}`), ['PyPI:jinja2@3.1.2'], 'the project itself is not a dependency');
  });

  test('known vulnerable versions are matched in every ecosystem', () => {
    const snapshot = {
      generatedAt: '2026-09-27T00:00:00.000Z',
      source: 'test',
      advisories: [
        { id: 'GHSA-mjmj-j48q-9wg2', ecosystem: 'Maven', package: 'org.yaml:snakeyaml', summary: 'SnakeYAML constructor runs code', cvss: 9.8, ranges: [{ introduced: '0', fixed: '2.0' }] },
        { id: 'GHSA-5crp-9r3c-p9vr', ecosystem: 'NuGet', package: 'newtonsoft.json', summary: 'Newtonsoft.Json deep nesting', cvss: 7.5, ranges: [{ introduced: '0', fixed: '13.0.1' }] },
        { id: 'GO-2022-0288', ecosystem: 'Go', package: 'golang.org/x/net', summary: 'Unbounded memory in x/net', cvss: 7.5, ranges: [{ introduced: '0', fixed: '0.0.0-20220314234659-1baeb1ce4c0b' }] },
        { id: 'GHSA-m5pq-gvj9-9vr8', ecosystem: 'crates.io', package: 'regex', summary: 'regex denial of service', cvss: 7.5, ranges: [{ introduced: '0', fixed: '1.5.5' }] },
        { id: 'GHSA-w248-ffj2-4v5q', ecosystem: 'Packagist', package: 'guzzlehttp/guzzle', summary: 'Guzzle cookie leak', cvss: 6.5, ranges: [{ introduced: '7.0.0', fixed: '7.4.3' }] },
        { id: 'GHSA-v6gp-9mmm-c6p5', ecosystem: 'RubyGems', package: 'nokogiri', summary: 'Nokogiri libxml2 issues', cvss: 7.5, ranges: [{ introduced: '0', fixed: '1.13.4' }] },
      ],
    };
    const scanned = m.deps.scanDependencies({
      'pom.xml': POM,
      'Api/Api.csproj': CSPROJ,
      'go.sum': GO_SUM,
      'go.mod': GO_MOD,
      'Cargo.lock': CARGO_LOCK,
      'composer.lock': COMPOSER_LOCK,
      'Gemfile.lock': GEMFILE_LOCK,
    });
    const { findings } = m.osv.matchAdvisories(scanned.dependencies, snapshot as never);
    assert.deepEqual(
      findings.map((f) => `${f.ecosystem}:${f.package}@${f.version}`).sort(),
      [
        'Go:golang.org/x/net@0.0.0-20220127200216-cd36cc0744dd',
        'Maven:org.yaml:snakeyaml@1.33',
        'NuGet:Newtonsoft.Json@12.0.1',
        'Packagist:guzzlehttp/guzzle@7.4.1',
        'RubyGems:nokogiri@1.13.3',
        'crates.io:regex@1.5.4',
      ]
    );
  });

  test('one vulnerability published under two ids is one finding', () => {
    const snapshot = {
      generatedAt: '2026-09-27T00:00:00.000Z',
      source: 'test',
      advisories: [
        { id: 'GHSA-m5pq-gvj9-9vr8', aliases: ['CVE-2022-24713'], ecosystem: 'crates.io', package: 'regex', summary: 'regex denial of service', cvss: 7.5, ranges: [{ introduced: '0', fixed: '1.5.5' }] },
        { id: 'RUSTSEC-2022-0013', aliases: ['CVE-2022-24713', 'GHSA-m5pq-gvj9-9vr8'], ecosystem: 'crates.io', package: 'regex', summary: 'regex denial of service', ranges: [{ introduced: '0', fixed: '1.5.5' }] },
        { id: 'RUSTSEC-2099-0001', ecosystem: 'crates.io', package: 'regex', summary: 'a different problem', ranges: [{ introduced: '0', fixed: '1.6.0' }] },
      ],
    };
    const deps = m.deps.parseCargoLock('Cargo.lock', CARGO_LOCK);
    const { findings } = m.osv.matchAdvisories(deps, snapshot as never);
    assert.deepEqual(findings.map((f) => f.advisoryId), ['GHSA-m5pq-gvj9-9vr8', 'RUSTSEC-2099-0001']);
  });

  test('pre-releases and Go pseudo-versions order the way their ecosystems do', () => {
    const cmp = m.osv.compareVersions;
    assert.equal(cmp('0.0.0-20220127200216-cd36cc0744dd', '0.0.0-20220314234659-1baeb1ce4c0b'), -1);
    assert.equal(cmp('1.0.0-rc.2', '1.0.0-rc.10'), -1, 'numbers by value');
    assert.equal(cmp('1.0.0-alpha', '1.0.0-beta'), -1);
    assert.equal(cmp('1.0.0-rc1', '1.0.0'), -1);
    assert.equal(cmp('2.0.0+incompatible', '2.0.0'), 0, 'build metadata does not order');
    assert.equal(cmp('5.3.18.RELEASE', '5.3.18'), 0);
  });

  test('a Go, Rust, PHP or Ruby manifest without its lockfile is a hygiene finding, Maven and NuGet are not', () => {
    const scanned = m.deps.scanDependencies({
      'svc/go.mod': GO_MOD,
      'crate/Cargo.toml': '[package]\nname = "x"\n',
      'web/composer.json': '{}',
      'ruby/Gemfile': "source 'https://rubygems.org'\n",
      'java/pom.xml': POM,
      'dotnet/Api.csproj': CSPROJ,
    });
    assert.deepEqual(scanned.manifestsWithoutLockfile, ['crate/Cargo.toml', 'ruby/Gemfile', 'svc/go.mod', 'web/composer.json']);
  });
});

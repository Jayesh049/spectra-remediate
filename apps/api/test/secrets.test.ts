/**
 * T-P1-SEC: credentials are found, placeholders are not, and no secret is ever stored.
 *
 * The last one is the test that matters most: everything the scanner returns is searched for the
 * fixture secrets, and the run fails if any of them appears anywhere in the output.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { after, before, describe, test } from 'node:test';

type Mods = {
  secrets: typeof import('../src/services/scan/secrets');
  history: typeof import('../src/services/scan/gitHistory');
};

let m: Mods;
let tmp = '';

/** Fixture secrets. They are shaped like the real thing and belong to nobody. */
const FIXTURES = {
  awsKey: 'AKIAIOSFODNN7Q7TMVB4',
  githubToken: `ghp_${'a1B2c3D4e5F6g7H8i9J0kLmNoPqRsTuVwXyZ'.slice(0, 36)}`,
  slackToken: 'xoxb-2411237834-2411237834-Xy8Kd93kdlsRk39dkslWkdl2',
  stripeKey: 'sk_live_51H8xKjLmNoPqRsTuVwXyZa',
  googleKey: `AIza${'SyD9kLmNoPqRsTuVwXyZa1B2c3D4e5F6g7H'.slice(0, 35)}`,
  password: 'Tr0ub4dor&3xKcd-Correct-Horse',
};

before(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aise-secrets-'));
  m = {
    secrets: await import('../src/services/scan/secrets'),
    history: await import('../src/services/scan/gitHistory'),
  };
});

after(() => {
  fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 3 });
});

describe('T-P1-SEC secret scanning', () => {
  test('T-P1-SEC-01 the well-known key formats are found', () => {
    const findings = m.secrets.scanSecrets([
      { path: 'src/aws.js', content: `const key = '${FIXTURES.awsKey}';\n` },
      { path: 'src/github.js', content: `const token = '${FIXTURES.githubToken}';\n` },
      { path: 'src/slack.js', content: `const slack = '${FIXTURES.slackToken}';\n` },
      { path: 'src/stripe.js', content: `const stripe = '${FIXTURES.stripeKey}';\n` },
      { path: 'src/google.js', content: `const maps = '${FIXTURES.googleKey}';\n` },
      { path: 'deploy/id_rsa', content: '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n' },
      { path: 'src/db.py', content: `password = "${FIXTURES.password}"\n` },
    ]);

    const detectors = findings.map((f) => f.detector).sort();
    for (const expected of ['aws-access-key', 'github-token', 'slack-token', 'stripe-key', 'google-api-key', 'private-key', 'generic-credential']) {
      assert.ok(detectors.includes(expected), `${expected} was found (got ${detectors.join(', ')})`);
    }
  });

  test('T-P1-SEC-02 placeholders and examples are left alone', () => {
    const findings = m.secrets.scanSecrets([
      { path: 'README.md', content: 'export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n' },
      { path: 'src/config.js', content: "const password = 'changeme';\nconst apiKey = 'your-api-key-here';\n" },
      { path: 'src/template.js', content: "const token = '${GITHUB_TOKEN}';\n" },
      { path: 'src/filler.js', content: "const secret = 'aaaaaaaaaaaaaaaaaaaa';\n" },
      { path: 'src/number.js', content: "const token = '12345678901234567890';\n" },
    ]);

    assert.deepEqual(findings, [], findings.map((f) => `${f.detector} in ${f.occurrences[0].path}`).join(', '));
  });

  test('T-P1-SEC-04 the same key in five files is one finding with five occurrences', () => {
    const inputs = Array.from({ length: 5 }, (_, i) => ({
      path: `src/service-${i}.js`,
      content: `const key = '${FIXTURES.awsKey}';\n`,
    }));

    const findings = m.secrets.scanSecrets(inputs);
    assert.equal(findings.length, 1, 'one key is one finding');
    assert.equal(findings[0].occurrences.length, 5);
    assert.deepEqual(
      findings[0].occurrences.map((o) => o.path),
      inputs.map((i) => i.path)
    );
  });

  test('T-P1-SEC-05 no raw secret is ever stored', () => {
    const findings = m.secrets.scanSecrets([
      { path: 'src/aws.js', content: `const key = '${FIXTURES.awsKey}';\n` },
      { path: 'src/github.js', content: `const token = '${FIXTURES.githubToken}';\n` },
      { path: 'src/db.py', content: `password = "${FIXTURES.password}"\n` },
    ]);
    assert.ok(findings.length >= 3);

    const serialised = JSON.stringify(findings);
    for (const [name, secret] of Object.entries(FIXTURES)) {
      assert.ok(!serialised.includes(secret), `${name} appears in what the scanner returned`);
    }

    // What is kept instead: a hash, and a preview that shows the shape and hides the value.
    const aws = findings.find((f) => f.detector === 'aws-access-key')!;
    assert.match(aws.sha256, /^[0-9a-f]{64}$/);
    assert.equal(aws.sha256, m.secrets.sha256Hex(FIXTURES.awsKey));
    assert.match(aws.preview, /^AKIA\*+.{4}$/);
    assert.ok(!aws.preview.includes(FIXTURES.awsKey.slice(4, -4)));
    assert.ok(!aws.occurrences[0].evidence.includes(FIXTURES.awsKey));
  });

  test('the same key in two places stays one finding, and its fingerprint is stable', () => {
    const first = m.secrets.scanSecrets([{ path: 'a.js', content: `x = '${FIXTURES.awsKey}'` }]);
    const second = m.secrets.scanSecrets([{ path: 'b/c.js', content: `y = '${FIXTURES.awsKey}'` }]);
    assert.equal(first[0].fingerprint, second[0].fingerprint, 'the key is the identity, not where it was found');
  });

  test('a credential in documentation is reported with less weight', () => {
    const [finding] = m.secrets.scanSecrets([{ path: 'docs/setup.md', content: `key = '${FIXTURES.awsKey}'\n` }]);
    assert.ok(finding);
    assert.equal(finding.severity, 'medium');
    assert.equal(finding.confidence, 'low');
  });

  test('a committed environment file is a hygiene finding', () => {
    const findings = m.secrets.committedEnvFiles(['.env', 'apps/api/.env.production', '.env.example', 'src/app.js']);
    assert.deepEqual(
      findings.map((f) => f.target),
      ['.env', 'apps/api/.env.production']
    );
    assert.equal(findings[0].severity, 'low');
  });

  test('entropy and masking behave', () => {
    assert.ok(m.secrets.shannonEntropy('aaaaaaaa') < 1);
    assert.ok(m.secrets.shannonEntropy(FIXTURES.password) > 3.2);
    assert.equal(m.secrets.maskSecret('short'), '*****');
    assert.equal(m.secrets.maskSecret('AKIAIOSFODNN7EXAMPLE'), `AKIA${'*'.repeat(12)}MPLE`);
  });

  test('T-P1-SEC-03 a secret that only exists in history is found and marked', () => {
    const repo = path.join(tmp, 'repo');
    fs.mkdirSync(repo, { recursive: true });
    const run = (...args: string[]) =>
      execFileSync('git', args, { cwd: repo, encoding: 'utf8', env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } });

    run('init', '--quiet', '--initial-branch', 'main');
    run('config', 'user.email', 'test@example.invalid');
    run('config', 'user.name', 'Test');
    run('config', 'commit.gpgsign', 'false');

    fs.writeFileSync(path.join(repo, 'config.js'), `const key = '${FIXTURES.awsKey}';\n`);
    run('add', '.');
    run('commit', '--quiet', '-m', 'add config');

    fs.writeFileSync(path.join(repo, 'config.js'), 'const key = process.env.AWS_ACCESS_KEY_ID;\n');
    run('add', '.');
    run('commit', '--quiet', '-m', 'move the key out of the code');

    assert.equal(m.history.isGitRepository(repo), true);

    // The working tree is clean now.
    const workingTree = m.secrets.scanSecrets([
      { path: 'config.js', content: fs.readFileSync(path.join(repo, 'config.js'), 'utf8') },
    ]);
    assert.deepEqual(workingTree, [], 'nothing is left in the current files');

    // The history still has it, and the finding says so.
    const history = m.history.readHistory(repo);
    assert.equal(history.available, true);
    assert.ok(history.commits >= 2);

    const fromHistory = m.secrets.scanSecrets(history.inputs);
    const aws = fromHistory.find((f) => f.detector === 'aws-access-key');
    assert.ok(aws, 'the deleted key is still in the history');
    assert.equal(aws!.inHistoryOnly, true);
    assert.match(aws!.occurrences[0].commitSha ?? '', /^[0-9a-f]{40}$/);
    assert.ok(!JSON.stringify(fromHistory).includes(FIXTURES.awsKey), 'and it is still not stored');
  });

  // On the hosted API a fetched repository is unpacked under the server's own checkout. Until 1 Dec
  // 2026 git walked up from that folder, so a scan read the server's history as the customer's and
  // reported SPECTRA's own test fixtures as the customer's secrets.
  test('a folder inside another repository is not that repository, and its history is never read', () => {
    const outer = path.join(tmp, 'outer');
    fs.mkdirSync(outer, { recursive: true });
    const run = (...args: string[]) =>
      execFileSync('git', args, { cwd: outer, encoding: 'utf8', env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } });
    run('init', '--quiet', '--initial-branch', 'main');
    run('config', 'user.email', 'test@example.invalid');
    run('config', 'user.name', 'Test');
    run('config', 'commit.gpgsign', 'false');
    fs.writeFileSync(path.join(outer, 'fixture.js'), `const key = '${FIXTURES.awsKey}';\n`);
    run('add', '.');
    run('commit', '--quiet', '-m', 'the outer repository');

    const snapshot = path.join(outer, 'artifacts', 'snapshot');
    fs.mkdirSync(snapshot, { recursive: true });
    fs.writeFileSync(path.join(snapshot, 'server.js'), 'module.exports = 1;\n');

    assert.equal(m.history.isGitRepository(snapshot), false, 'the unpacked snapshot is not a repository');
    const history = m.history.readHistory(snapshot);
    assert.equal(history.available, false, 'git does not look above the snapshot');
    assert.deepEqual(history.inputs, []);
    assert.equal(m.history.isGitRepository(outer), true, 'the outer folder is still a repository of its own');
  });
});

/**
 * A credential-shaped value that belongs to nobody, built at run time from a seed so no token-shaped
 * string sits in the repository.
 */
function fake(length: number, seed: number, alphabet = 'ABCDEFGHJKLMNPQRSTUVWYZabcdeghijkmnpqrsuvwyz23456789'): string {
  let out = '';
  for (let block = 0; out.length < length; block++) {
    for (const byte of crypto.createHash('sha256').update(`${seed}:${block}`).digest()) {
      if (out.length < length) out += alphabet[byte % alphabet.length];
    }
  }
  return out;
}
const hex = (length: number, seed: number) => fake(length, seed, '0123456789abcdef');

describe('T-P1B-SEC credentials in configuration and in more formats', () => {
  test('credentials in configuration files are found without quotes', () => {
    const values = {
      properties: fake(18, 1),
      yaml: fake(18, 2),
      env: fake(18, 3),
      json: fake(18, 4),
      webConfig: fake(18, 5),
      compose: fake(18, 6),
      dockerfile: fake(18, 7),
    };
    const findings = m.secrets.scanSecrets([
      {
        path: 'src/main/resources/application.properties',
        content: `spring.datasource.url=jdbc:mysql://db:3306/shop\nspring.datasource.password=${values.properties}\n`,
      },
      { path: 'config/application.yml', content: `mail:\n  host: smtp.contoso.net\n  password: ${values.yaml}\n` },
      { path: '.env.production', content: `DB_PASSWORD=${values.env}\n` },
      { path: 'Api/appsettings.json', content: `{\n  "Smtp": {\n    "Password": "${values.json}",\n  }\n}\n` },
      { path: 'Web.config', content: `<appSettings>\n  <add key="SmtpPassword" value="${values.webConfig}" />\n</appSettings>\n` },
      { path: 'docker-compose.yml', content: `services:\n  api:\n    environment:\n      - API_TOKEN=${values.compose}\n` },
      { path: 'Dockerfile', content: `FROM node:22\nENV CLIENT_SECRET=${values.dockerfile}\n` },
    ]);

    const found = new Set(findings.map((f) => f.sha256));
    for (const [where, value] of Object.entries(values)) {
      assert.ok(found.has(m.secrets.sha256Hex(value)), `the credential in the ${where} file is found`);
    }
    assert.ok(
      findings.every((f) => f.detector === 'config-credential'),
      findings.map((f) => f.detector).join(', ')
    );
  });

  test('settings about credentials, references and local defaults are left alone', () => {
    const findings = m.secrets.scanSecrets([
      {
        path: 'config/application.yml',
        content: [
          'security:',
          '  password-min-length: 12',
          '  token_expiry: 3600',
          '  password: ${DB_PASSWORD}',
          '  api_key_header: X-Api-Key-Header',
          '  password_file: /run/secrets/db_password',
          '  secret_key_base: <%= ENV["SECRET_KEY_BASE"] %>',
          '  client_secret: ENC(AbCdEf0123456789)',
          '  tokenizer: standard-analyzer',
          '  auth: enabled',
        ].join('\n'),
      },
      { path: 'docker-compose.yml', content: 'services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: postgres\n' },
      { path: '.env', content: 'API_TOKEN=$VAULT_API_TOKEN\nSECRET=\n' },
    ]);
    assert.deepEqual(
      findings,
      [],
      findings.map((f) => `${f.detector} ${f.occurrences[0].evidence}`).join(' | ')
    );
  });

  test('the newer credential formats are found, one finding per value', () => {
    const b64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const upper = 'ABCDEFGHJKLMNPQRSTUVWYZ23456789';
    const cases: Array<[string, string, string]> = [
      ['connection-string', 'src/db.ts', `const url = 'mongodb+srv://app:${fake(18, 11)}@cluster0.contoso.mongodb.net/shop';`],
      ['jdbc-password', 'src/Db.java', `String url = "jdbc:postgresql://db:5432/app?user=app&password=${fake(16, 12)}";`],
      ['jdbc-password', 'src/Ora.java', `String url = "jdbc:oracle:thin:scott/${fake(12, 13)}@db:1521:orcl";`],
      ['ado-connection-string', 'src/Db.cs', `var cs = "Server=tcp:db.contoso.net;Database=app;User Id=app;Password=${fake(16, 14)};";`],
      ['azure-storage-key', 'src/Blob.cs', `var cs = "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=${fake(86, 15, b64)}==;";`],
      ['gcp-service-account', 'keys/sa.json', `  "private_key_id": "${hex(40, 16)}",`],
      ['sendgrid-key', 'src/mail.py', `SENDGRID = "SG.${fake(22, 17)}.${fake(43, 18)}"`],
      ['twilio-api-key', 'src/sms.rb', `KEY = "SK${hex(32, 19)}"`],
      ['twilio-auth-token', 'config/sms.yml', `twilio_auth_token: ${hex(32, 20)}`],
      ['npm-token', 'ci/publish.sh', `NPM_TOKEN=npm_${fake(36, 21)}`],
      ['npm-token', '.npmrc', `//registry.npmjs.org/:_authToken=${fake(24, 22)}`],
      ['pypi-token', 'ci/release.sh', `TWINE_PASSWORD=pypi-AgEIcHlwaS5vcmc${fake(60, 23)}`],
      ['gitlab-token', 'ci/clone.sh', `TOKEN=glpat-${fake(20, 24)}`],
      ['slack-webhook', 'src/notify.go', `const hook = "https://hooks.slack.com/services/T${fake(8, 25, upper)}/B${fake(8, 26, upper)}/${fake(24, 27)}"`],
      ['openai-key', 'src/ai.py', `client = OpenAI(api_key="sk-proj-${fake(48, 28)}")`],
      ['anthropic-key', 'src/ai.ts', `const client = new Anthropic({ apiKey: 'sk-ant-api03-${fake(90, 29)}' });`],
    ];
    for (const [detector, file, line] of cases) {
      const findings = m.secrets.scanSecrets([{ path: file, content: `${line}\n` }]);
      const got = findings.map((f) => f.detector).join(', ') || 'nothing';
      assert.ok(findings.some((f) => f.detector === detector), `${detector} in ${file} (got ${got})`);
      assert.equal(findings.length, 1, `${file}: one value, one finding (got ${got})`);
      assert.ok(!JSON.stringify(findings).includes(line.trim()), 'the line is never stored as written');
    }
  });

  test('a connection string with a local default password or a reference is not reported', () => {
    const findings = m.secrets.scanSecrets([
      { path: 'docker-compose.yml', content: '      DATABASE_URL: postgres://postgres:postgres@db:5432/app\n' },
      { path: 'src/cache.ts', content: "const url = 'redis://:${REDIS_PASSWORD}@cache:6379';\n" },
    ]);
    assert.deepEqual(findings, [], findings.map((f) => f.detector).join(', '));
  });

  test('no configuration credential is ever stored', () => {
    const value = fake(20, 31);
    const findings = m.secrets.scanSecrets([{ path: 'config/app.properties', content: `db.password=${value}\n` }]);
    assert.equal(findings.length, 1);
    assert.ok(!JSON.stringify(findings).includes(value));
    assert.equal(findings[0].sha256, m.secrets.sha256Hex(value));
    assert.match(findings[0].occurrences[0].evidence, /^db\.password=\S{4}\*+\S{4}$/);
  });

  test('a value written twice on one line is masked in both places', () => {
    const line = `primary = '${FIXTURES.awsKey}'; fallback = '${FIXTURES.awsKey}'`;
    const [finding] = m.secrets.scanSecrets([{ path: 'src/keys.js', content: `${line}\n` }]);
    assert.ok(finding);
    assert.ok(!finding.occurrences[0].evidence.includes(FIXTURES.awsKey), finding.occurrences[0].evidence);
  });

  test('credential keys are recognised by their words, settings about them are not', () => {
    const credentials = ['password', 'DB_PASSWORD', 'spring.datasource.password', 'clientSecret', 'api-key', 'API_KEY', 'awsSecretAccessKey', 'smtp.passwd', 'auth_token', 'privateKey'];
    for (const key of credentials) assert.equal(m.secrets.isCredentialKey(key), true, key);
    const settings = ['password_min_length', 'tokenExpiry', 'secret_name', 'api_key_header', 'tokenizer', 'passwordPolicy', 'author', 'keyboard', 'password_file'];
    for (const key of settings) assert.equal(m.secrets.isCredentialKey(key), false, key);
  });
});

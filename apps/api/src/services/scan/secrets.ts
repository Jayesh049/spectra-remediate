/**
 * Finding credentials in a repository (Phase 1, WP-1.3).
 *
 * Three signals decide whether a string is a secret: its **shape** (an AWS key always starts AKIA
 * or ASIA and has sixteen more characters), its **randomness** (a real key looks random; `changeme`
 * does not), and its **context** (the variable is called `password`; the file is an example).
 *
 * Two rules matter more than the detection itself:
 *  - the value is never stored. What is kept is a SHA-256 of it, for grouping, and a masked preview
 *    such as `AKIA************MPLE`, so nobody can read a customer's credential out of our database;
 *  - history counts. A key deleted in the latest commit still works until it is rotated, so the
 *    history is scanned once at onboarding and the finding says it is only in history.
 */
import crypto from 'node:crypto';
import { hygieneFingerprint, secretFingerprint } from './fingerprint';

export interface SecretOccurrence {
  path: string;
  line: number;
  /** The line with the secret itself masked out. */
  evidence: string;
  commitSha?: string;
  inHistoryOnly?: boolean;
}

export interface SecretFinding {
  fingerprint: string;
  detector: string;
  title: string;
  severity: 'critical' | 'high' | 'medium';
  confidence: 'high' | 'medium' | 'low';
  /** Hex SHA-256 of the secret. The secret itself is never kept. */
  sha256: string;
  preview: string;
  entropy: number;
  remediation: string;
  occurrences: SecretOccurrence[];
  inHistoryOnly: boolean;
}

interface Detector {
  id: string;
  title: string;
  re: RegExp;
  severity: SecretFinding['severity'];
  confidence: SecretFinding['confidence'];
  /** Which capture group holds the secret; 0 is the whole match. */
  group?: number;
  /** Generic detectors also need the value to look random. */
  minEntropy?: number;
  /** Addresses that carry a password: a local default (postgres, root, admin) is not a leak. */
  skipLocalDefaults?: boolean;
  remediation: string;
}

const DETECTORS: readonly Detector[] = [
  {
    id: 'aws-access-key',
    title: 'AWS access key id',
    re: /\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16})\b/,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Rotate the key in AWS, then remove it from the code and load it from the environment or a secret store.',
  },
  {
    id: 'aws-secret-key',
    title: 'AWS secret access key',
    re: /\baws_secret_access_key\s*[=:]\s*["']?([A-Za-z0-9/+=]{40})["']?/i,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Rotate the key in AWS, then remove it from the code and load it from the environment or a secret store.',
  },
  {
    id: 'github-token',
    title: 'GitHub token',
    re: /\b((?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,255})\b/,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Revoke the token on GitHub and issue a new one that is stored outside the repository.',
  },
  {
    id: 'slack-token',
    title: 'Slack token',
    re: /\b(xox[baprs]-[A-Za-z0-9-]{10,})\b/,
    group: 1,
    severity: 'high',
    confidence: 'high',
    remediation: 'Revoke the token in Slack and move the replacement into your secret store.',
  },
  {
    id: 'stripe-key',
    title: 'Stripe secret key',
    re: /\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,})\b/,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Roll the key in the Stripe dashboard and keep the replacement out of the repository.',
  },
  {
    id: 'google-api-key',
    title: 'Google API key',
    re: /\b(AIza[0-9A-Za-z_-]{35})\b/,
    group: 1,
    severity: 'high',
    confidence: 'high',
    remediation: 'Restrict or delete the key in the Google console, then load its replacement from configuration.',
  },
  {
    id: 'private-key',
    title: 'Private key',
    re: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)/,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Treat the key as compromised: issue a new pair, replace it everywhere, and keep the private half out of the repository.',
  },
  {
    id: 'jwt',
    title: 'JSON web token',
    re: /\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/,
    group: 1,
    severity: 'medium',
    confidence: 'medium',
    remediation: 'If the token is real, revoke the session or signing key; tokens belong in configuration, never in code.',
  },
  // Phase 1b: credentials that live in configuration and in other providers' formats.
  {
    id: 'connection-string',
    skipLocalDefaults: true,
    title: 'Database or broker address with a password in it',
    re: /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|rediss|amqps?|mssql|sqlserver|cockroachdb|clickhouse):\/\/[^:@\s/"'<>]+:([^@\s/"'<>]{3,})@[^\s"'<>]+/i,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Change the password on the server, then build the address at runtime from a password held in the environment or a secret store.',
  },
  {
    id: 'jdbc-password',
    skipLocalDefaults: true,
    title: 'JDBC address with a password in it',
    re: /\bjdbc:(?:[a-z0-9]+:[^\s"'<>]*?[?;&:]password=|oracle:thin:[^/\s"'@<>]+\/)([^&;@\s"'<>]{3,})/i,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Change the database password, then pass it to the driver from the environment or a secret store rather than in the URL.',
  },
  {
    id: 'ado-connection-string',
    skipLocalDefaults: true,
    title: '.NET connection string with a password in it',
    re: /(?:Server|Data Source|Host|Address|Addr)\s*=[^;"'\n]*;[^"'\n]*?\b(?:Password|Pwd)\s*=\s*([^;"'\s]{3,})/i,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Change the database password, then keep the connection string in user secrets, Key Vault or the environment, or use Integrated Security.',
  },
  {
    id: 'azure-storage-key',
    title: 'Azure storage account key',
    re: /\bAccountKey\s*=\s*([A-Za-z0-9+/]{86}==)/,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Rotate the storage account key in Azure, then use a managed identity or a key held in Key Vault.',
  },
  {
    id: 'gcp-service-account',
    title: 'Google Cloud service account key',
    re: /"private_key_id"\s*:\s*"([a-f0-9]{40})"/,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Delete the key in the Google Cloud console, and use workload identity or a key kept outside the repository.',
  },
  {
    id: 'sendgrid-key',
    title: 'SendGrid API key',
    re: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Delete the key in SendGrid and create a replacement that lives in your secret store.',
  },
  {
    id: 'twilio-api-key',
    title: 'Twilio API key',
    re: /\b(SK[0-9a-fA-F]{32})\b/,
    group: 1,
    minEntropy: 3,
    severity: 'high',
    confidence: 'medium',
    remediation: 'Delete the key in the Twilio console and create a replacement held outside the repository.',
  },
  {
    id: 'twilio-auth-token',
    title: 'Twilio auth token',
    re: /twilio[\w.-]*?(?:auth[_-]?token|token|secret)["']?\s*[=:]\s*["']?([0-9a-f]{32})\b/i,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Rotate the auth token in the Twilio console and keep the new one in your secret store.',
  },
  {
    id: 'npm-token',
    title: 'npm access token',
    re: /\b(npm_[A-Za-z0-9]{36})\b|_authToken\s*=\s*([^\s"'${}]{10,})/,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Revoke the token on npmjs.com, then give CI a new one through an environment variable referenced from .npmrc.',
  },
  {
    id: 'pypi-token',
    title: 'PyPI upload token',
    re: /\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})/,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Remove the token on pypi.org and use trusted publishing or a token held in the CI secret store.',
  },
  {
    id: 'gitlab-token',
    title: 'GitLab personal access token',
    re: /\b(glpat-[A-Za-z0-9_-]{20,})\b/,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Revoke the token in GitLab and issue a new one that is stored outside the repository.',
  },
  {
    id: 'slack-webhook',
    title: 'Slack incoming webhook',
    re: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,})/,
    group: 1,
    severity: 'high',
    confidence: 'high',
    remediation: 'Remove the webhook in Slack and create a new one whose address is kept in your secret store.',
  },
  {
    id: 'openai-key',
    title: 'OpenAI API key',
    re: /\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b/,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Revoke the key in the OpenAI dashboard and load its replacement from the environment or a secret store.',
  },
  {
    id: 'anthropic-key',
    title: 'Anthropic API key',
    re: /\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,})/,
    group: 1,
    severity: 'critical',
    confidence: 'high',
    remediation: 'Delete the key in the Anthropic console and load its replacement from the environment or a secret store.',
  },
  {
    id: 'generic-credential',
    title: 'Credential in code',
    re: /\b(?:password|passwd|secret|api[_-]?key|token|access[_-]?key|auth)\b\s*[=:]\s*["']([^"'\s]{12,})["']/i,
    group: 1,
    minEntropy: 3.2,
    severity: 'high',
    confidence: 'medium',
    remediation: 'Move the value into the environment or a secret store, and rotate it if it was ever real.',
  },
];

/**
 * Values that look like secrets and are not: examples, placeholders, obvious fillers. Written as a
 * list so each entry can be read, and joined into one pattern.
 */
const PLACEHOLDER_WORDS = [
  'example',
  'sample',
  'changeme',
  'change[-_]me',
  'placeholder',
  'your[-_]?\\w*',
  'my[-_]?(?:key|token|secret|password)',
  'goes[-_]?here',
  '[-_]here\\b',
  'dummy',
  'test[-_]?(?:key|token|secret)',
  'fake',
  'xxxx',
  '<[^>]+>',
  '\\$\\{',
  '\\{\\{',
  '%s',
  'redacted',
  'removed',
  'todo',
  'fixme',
  'not[-_]?a[-_]?real',
  'insert[-_]?your',
];

const PLACEHOLDER_PATTERN = new RegExp(`(${PLACEHOLDER_WORDS.join('|')})`, 'i');

/** Files where a credential-shaped string is usually documentation rather than a credential. */
const DOCUMENTARY_PATH = /(^|\/)(?:docs?|examples?|samples?|fixtures?)(\/|$)|\.(?:md|rst|txt)$/i;

export function shannonEntropy(value: string): number {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/** `AKIA************MPLE`: enough to recognise the key, not enough to use it. */
export function maskSecret(value: string): string {
  if (value.length <= 8) return '*'.repeat(value.length);
  const head = value.slice(0, 4);
  const tail = value.slice(-4);
  return `${head}${'*'.repeat(Math.min(16, value.length - 8))}${tail}`;
}

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function isPlaceholder(value: string, line: string): boolean {
  if (PLACEHOLDER_PATTERN.test(value) || PLACEHOLDER_PATTERN.test(line)) return true;
  // aaaaaaaaaaaa or 000000000000: filler, not a key.
  if (/^(.)\1+$/.test(value)) return true;
  if (/^[0-9]+$/.test(value)) return true;
  return false;
}

// ---------------------------------------------------------------------------------------------
// Credentials in configuration (Phase 1b, step 5)
// ---------------------------------------------------------------------------------------------

/** Files that hold configuration, where a credential sits after `key=` or `key:` without quotes. */
const CONFIG_FILE =
  /\.(?:properties|ya?ml|env|ini|cfg|conf|toml|tfvars|config|xml|json|sh|bash|zsh|ps1|bat|cmd)$|(?:^|\/)(?:\.env[\w.-]*|Dockerfile[\w.-]*|docker-compose[\w.-]*|\.npmrc|\.pypirc|\.netrc|\.pgpass)$/i;

/** Words in a key that say its value is a credential. */
const CREDENTIAL_WORDS = new Set(['password', 'passwd', 'pwd', 'passphrase', 'secret', 'token', 'apikey', 'credential', 'credentials']);
const CREDENTIAL_PAIRS = /\b(?:api|access|private|secret|auth|signing|encryption|master|account|client)\s(?:key|secret)\b/;

/** A last word that makes the value a setting about the credential, not the credential. */
const SETTING_WORDS = new Set([
  'length', 'min', 'max', 'expiry', 'expires', 'expiration', 'ttl', 'timeout', 'url', 'uri', 'path', 'file', 'dir',
  'name', 'type', 'header', 'field', 'enabled', 'required', 'policy', 'reset', 'prompt', 'hash', 'algorithm', 'salt',
  'endpoint', 'placeholder', 'label', 'regex', 'pattern', 'rotation', 'store', 'location', 'env', 'var', 'variable',
  'ref', 'id', 'format', 'mode', 'strategy', 'provider', 'version', 'count', 'size', 'duration', 'lifetime', 'age',
  'hint', 'strength', 'history', 'attempts', 'lockout', 'validity', 'method', 'kind', 'scope', 'scopes', 'audience',
  'issuer', 'prefix', 'suffix', 'arn', 'source', 'secretref', 'keyref', 'template', 'description', 'help',
]);

/** Values that are defaults for a local database or broker, not a leaked credential. */
const LOCAL_DEFAULTS = new Set([
  'password', 'postgres', 'root', 'admin', 'secret', 'pass', 'test', 'guest', 'user', 'mysql', 'redis', 'default',
  'qwerty', 'letmein', 'welcome', 'rabbitmq', 'mongo', 'oracle', 'sa', 'changeit', 'admin123', 'password1', 'password123',
]);

function keyWords(key: string): string[] {
  return key
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .split(/[\s._\-:]+/)
    .map((w) => w.toLowerCase())
    .filter(Boolean);
}

/** Does this key hold a credential? `spring.datasource.password`, `DB_PASSWORD`, `clientSecret`, `api-key`. */
export function isCredentialKey(key: string): boolean {
  const words = keyWords(key);
  if (!words.length || SETTING_WORDS.has(words[words.length - 1])) return false;
  return words.some((w) => CREDENTIAL_WORDS.has(w)) || CREDENTIAL_PAIRS.test(words.join(' '));
}

/** The value after `=` or `:`, without quotes, a trailing comma or a trailing comment. */
function configValue(rest: string): string {
  const trimmed = rest.trim();
  const quote = trimmed[0];
  if (quote === '"' || quote === "'") {
    const close = trimmed.indexOf(quote, 1);
    return close > 0 ? trimmed.slice(1, close) : trimmed.slice(1);
  }
  return trimmed.replace(/\s+[#;].*$/, '').replace(/[,}\]]+$/, '').trim();
}

/** Is this a value worth reporting, rather than a reference, a default or a setting? */
function isCredentialValue(value: string, line: string, path: string): boolean {
  if (value.length < 6 || value.length > 500) return false;
  // Every XML line has tags, which the placeholder check reads as <your-value>: judge the value alone.
  if (isPlaceholder(value, /.(?:xml|config)$/i.test(path) ? '' : line)) return false;
  if (LOCAL_DEFAULTS.has(value.toLowerCase())) return false;
  if (/^(?:true|false|null|none|nil|yes|no|on|off)$/i.test(value)) return false;
  // References to where the value really lives: $VAR, %(x)s, {{ }}, <%= %>, ENC(...), vault:..., !vault
  if (/^[$%{[<!@&*]|^ENC\(|^(?:vault|secret|ssm|arn|env|file|kms|azurekeyvault|keyvault):/i.test(value)) return false;
  if (/^https?:\/\//i.test(value)) return false;
  return shannonEntropy(value) >= 3;
}

/** `key = value` pairs on a configuration line: properties, YAML, .env, INI, JSON, XML. */
function configPairs(line: string, path: string): Array<{ key: string; value: string }> {
  const pairs: Array<{ key: string; value: string }> = [];
  const kv = /^\s*(?:export\s+|ENV\s+|ARG\s+|set\s+|-\s+)?["']?([A-Za-z_][\w.\-:]*?)["']?\s*[=:]\s*(.+)$/.exec(line);
  if (kv && !/^\s*[:=]/.test(kv[2])) pairs.push({ key: kv[1], value: configValue(kv[2]) });

  if (/\.(?:xml|config)$/i.test(path)) {
    for (const m of line.matchAll(/<add\s+(?:key|name)\s*=\s*"([^"]+)"\s+(?:value|connectionString)\s*=\s*"([^"]*)"/gi)) pairs.push({ key: m[1], value: m[2] });
    for (const m of line.matchAll(/<([\w.:-]+)>([^<]+)<\/\1>/g)) pairs.push({ key: m[1], value: m[2].trim() });
    for (const m of line.matchAll(/\s([\w.:-]+)\s*=\s*"([^"]+)"/g)) pairs.push({ key: m[1], value: m[2] });
  }
  return pairs;
}

/** Credentials in a configuration line, for the file types that hold configuration. */
function configCredentials(line: string, path: string): string[] {
  if (!CONFIG_FILE.test(path)) return [];
  return configPairs(line, path)
    .filter(({ key, value }) => isCredentialKey(key) && isCredentialValue(value, line, path))
    .map(({ value }) => value);
}

const CONFIG_CREDENTIAL: Detector = {
  id: 'config-credential',
  title: 'Credential in configuration',
  re: /$^/, // found by configCredentials, not by a pattern
  severity: 'high',
  confidence: 'medium',
  remediation:
    'Move the value out of the file: an environment variable, your platform secret store, or an encrypted secret the deployment injects. Rotate it if it was ever real.',
};

/** What each detector looks for, for the catalogue of checks (GET /security/rules). */
export const SECRET_DETECTORS: ReadonlyArray<{ id: string; title: string }> = [...DETECTORS, CONFIG_CREDENTIAL].map(({ id, title }) => ({ id, title }));

export interface SecretScanInput {
  path: string;
  content: string;
  commitSha?: string;
  /** True when this content came from history rather than from the working tree. */
  fromHistory?: boolean;
}

export interface SecretScanOptions {
  /** Files larger than this are not searched; a key is not hiding in a 20 MB bundle. */
  maxFileBytes?: number;
}

/**
 * Search files for credentials. The same secret in five files is one finding with five
 * occurrences, because it is one key to rotate.
 */
export function scanSecrets(inputs: readonly SecretScanInput[], options: SecretScanOptions = {}): SecretFinding[] {
  const maxFileBytes = options.maxFileBytes ?? 5 * 1024 ** 2;
  const byKey = new Map<string, SecretFinding>();

  for (const input of inputs) {
    if (Buffer.byteLength(input.content, 'utf8') > maxFileBytes) continue;
    const documentary = DOCUMENTARY_PATH.test(input.path);
    const lines = input.content.split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.length > 4000) continue; // a minified bundle, not a credential in a file
      // One value is one finding: the most specific detector to recognise it on a line wins.
      const reportedOnLine = new Set<string>();

      const record = (detector: Detector, value: string, entropy: number) => {
        reportedOnLine.add(value);
        const sha256 = sha256Hex(value);
        const key = `${detector.id}:${sha256}`;
        const occurrence: SecretOccurrence = {
          path: input.path,
          line: i + 1,
          // Every copy on the line is masked: a value written twice must not survive once.
          evidence: line.split(value).join(maskSecret(value)).trim().slice(0, 200),
          commitSha: input.commitSha,
          inHistoryOnly: input.fromHistory,
        };

        const existing = byKey.get(key);
        if (existing) {
          existing.occurrences.push(occurrence);
          if (!input.fromHistory) existing.inHistoryOnly = false;
          return;
        }

        byKey.set(key, {
          fingerprint: secretFingerprint(detector.id, sha256),
          detector: detector.id,
          title: detector.title,
          // A credential in a documentation folder is still worth saying, with less weight.
          severity: documentary ? 'medium' : detector.severity,
          confidence: documentary ? 'low' : detector.confidence,
          sha256,
          preview: maskSecret(value),
          entropy: Number(entropy.toFixed(2)),
          remediation: detector.remediation,
          occurrences: [occurrence],
          inHistoryOnly: Boolean(input.fromHistory),
        });
      };

      for (const detector of DETECTORS) {
        const re = new RegExp(detector.re.source, detector.re.flags.includes('g') ? detector.re.flags : `${detector.re.flags}g`);
        let match: RegExpExecArray | null;

        while ((match = re.exec(line)) !== null) {
          // A detector with alternatives takes whichever group matched.
          const value = detector.group !== undefined ? match[detector.group] : (match.slice(1).find(Boolean) ?? match[0]);
          if (!value || reportedOnLine.has(value)) continue;
          if (isPlaceholder(value, line)) continue;
          if (detector.skipLocalDefaults && LOCAL_DEFAULTS.has(value.toLowerCase())) continue;

          const entropy = shannonEntropy(value);
          if (detector.minEntropy && entropy < detector.minEntropy) continue;
          record(detector, value, entropy);
        }
      }

      for (const value of configCredentials(line, input.path)) {
        if (reportedOnLine.has(value)) continue;
        record(CONFIG_CREDENTIAL, value, shannonEntropy(value));
      }
    }
  }

  return [...byKey.values()].sort(
    (a, b) => a.occurrences[0].path.localeCompare(b.occurrences[0].path) || a.occurrences[0].line - b.occurrences[0].line
  );
}

/** A repository with no lockfile, a .env committed, and similar: worth saying, never urgent. */
export interface HygieneFinding {
  fingerprint: string;
  ruleId: string;
  title: string;
  message: string;
  remediation: string;
  severity: 'low' | 'info';
  target: string;
}

export function committedEnvFiles(paths: readonly string[]): HygieneFinding[] {
  return paths
    .filter((p) => /(^|\/)\.env(\.[\w-]+)?$/.test(p) && !/\.env\.(?:example|sample|template)$/.test(p))
    .map((target) => ({
      fingerprint: hygieneFingerprint('aise.hygiene.committed-env-file', target),
      ruleId: 'aise.hygiene.committed-env-file',
      title: 'Environment file committed to the repository',
      message: 'This file normally holds credentials, and everything in the repository is visible to everyone who can clone it.',
      remediation: 'Remove it from the repository, rotate anything it held, and add it to .gitignore.',
      severity: 'low' as const,
      target,
    }));
}

// ---------------------------------------------------------------------------------------------
// The detectors as data (P1 QUARANTINE-GATE, 13 October 2026)
// ---------------------------------------------------------------------------------------------

export interface ExportedDetector {
  id: string;
  title: string;
  /** The pattern's source text, in JavaScript syntax; the Python reader translates what differs. */
  source: string;
  /** The pattern's flags (i, and so on). */
  flags: string;
  /** Which capture group holds the secret; 0 is the whole match. */
  group: number;
  minEntropy: number | null;
  skipLocalDefaults: boolean;
  severity: Detector['severity'];
  confidence: Detector['confidence'];
}

/**
 * The 24 detectors as plain data, for the Python gate's redactor (data/algorithms/secret-detectors.json,
 * written by scripts/export-secret-detectors.mjs). config-credential has no pattern: it is found by
 * reading key=value lines, which the gate does the same way from the same word lists, exported here too.
 */
export function exportDetectors(): ExportedDetector[] {
  return [...DETECTORS, CONFIG_CREDENTIAL].map((d) => ({
    id: d.id,
    title: d.title,
    source: d.re.source,
    flags: d.re.flags,
    group: d.group ?? 0,
    minEntropy: d.minEntropy ?? null,
    skipLocalDefaults: d.skipLocalDefaults === true,
    severity: d.severity,
    confidence: d.confidence,
  }));
}

/** The word lists the configuration-credential detector reads, for the same Python reader. */
export function exportCredentialWords(): { credentialWords: string[]; credentialPairs: string; settingWords: string[]; localDefaults: string[]; placeholderWords: string[]; configFile: string } {
  return {
    credentialWords: [...CREDENTIAL_WORDS],
    credentialPairs: CREDENTIAL_PAIRS.source,
    settingWords: [...SETTING_WORDS],
    localDefaults: [...LOCAL_DEFAULTS],
    placeholderWords: PLACEHOLDER_WORDS,
    configFile: CONFIG_FILE.source,
  };
}

/**
 * Checks that apply in every language (Phase 1b, step 4).
 *
 * Both are about a line that is wrong whatever reaches it, so they are pattern rules: certificate
 * checking switched off, and a fast hash (MD5, SHA-1) used on a password. The hash rule asks for the
 * value being hashed to be named like a password or secret, so a checksum of a file is not reported.
 * Fixtures live under test/fixtures/rules/generic, one file per language.
 */
import type { ScanLanguage } from '../tokenize';
import type { ScanRule } from './types';

const CRYPTO = 'A04:2025 - Cryptographic Failures';

const EVERY_LANGUAGE: readonly ScanLanguage[] = ['js', 'jsx', 'ts', 'tsx', 'python', 'java', 'kotlin', 'csharp', 'go', 'php', 'ruby'];

/**
 * A call whose argument is a value named like a password or secret: `(password)`, `($password)`,
 * `(user.password)`, `(password.getBytes("UTF-8"))`, `(self.password)`. The name must be the value
 * itself: `passwordResetRequest.email` is an email.
 */
const PASSWORD_VALUE =
  /(?:^|[^\w$@])[\w$@]*(?:pass(?:word|wd|phrase)?|pwd|secret)\w*\s*(?:\.\s*(?:encode|getBytes|GetBytes|toCharArray|ToCharArray|bytes|to_s|toString|ToString|trim|Trim|strip)\s*\([^()]*\)\s*)?[,)]/i;

/** The last call of a chain, so the arguments read are that call's: `createHash('md5').update(`. */
const after = (chain: string, method: string) => new RegExp(`(?<=${chain}\\s*\\.\\s*)(?:${method})\\b`);

export const GENERIC_RULES: readonly ScanRule[] = [
  {
    id: 'aise.generic.tls.verification-disabled',
    languages: EVERY_LANGUAGE,
    mode: 'pattern',
    cwe: [295],
    owasp: [CRYPTO],
    severity: 'high',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['requests', 'node', 'apache-httpclient', 'okhttp', 'httpclient', 'crypto/tls', 'curl', 'guzzle', 'net/http', 'faraday'],
    title: 'Certificate checking switched off',
    message:
      'This connection accepts any certificate, so anyone on the network path can pose as the server, read the traffic and change it.',
    remediation:
      'Remove the override and let the platform check certificates. For a private certificate authority, add that authority to the trust store rather than turning checking off.',
    sinks: [
      // Python
      { re: /\bverify\s*=\s*False\b/, focus: 'match', label: 'sink: verify=False' },
      { re: /\bssl\s*\.\s*_create_unverified_context\b|\bcheck_hostname\s*=\s*False\b|\bssl\s*\.\s*CERT_NONE\b/, focus: 'match', label: 'sink: ssl.CERT_NONE' },
      // JavaScript and TypeScript
      { re: /\brejectUnauthorized\s*:\s*false\b|\bstrictSSL\s*:\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\b[^\n]*['"`]0['"`]/, focus: 'match', label: 'sink: rejectUnauthorized: false' },
      // Go
      { re: /\bInsecureSkipVerify\s*:\s*true\b/, focus: 'match', label: 'sink: InsecureSkipVerify' },
      // Java and Kotlin
      {
        // Using one, not importing it: an import line names the class without switching anything off.
        re: /(?<!\bimport\s+[\w.]*)\b(?:NoopHostnameVerifier|AllowAllHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllStrategy|TrustSelfSignedStrategy|InsecureTrustManagerFactory)\b/,
        focus: 'match',
        label: 'sink: trust-all verifier',
      },
      { re: /[hH]ostnameVerifier\b[^\n]*(?:->|=>)\s*(?:\{\s*return\s+)?true\b/, focus: 'match', label: 'sink: hostname verifier returns true' },
      { re: /\bvoid\s+checkServerTrusted\s*\(|\bfun\s+checkServerTrusted\s*\(/, focus: 'match', requireInFile: /checkServerTrusted\s*\([^)]*\)[^{;]*\{\s*\}/, label: 'sink: empty checkServerTrusted' },
      // C#
      {
        re: /\bServerCertificate(?:Custom)?ValidationCallback\s*=/,
        focus: 'match',
        requireInFile: /ValidationCallback\s*=\s*(?:delegate\s*(?:\([^)]*\))?|\([^)]*\)\s*=>|\w+\s*=>)\s*(?:\{\s*return\s+)?true\b/,
        label: 'sink: certificate callback returns true',
      },
      { re: /\bDangerousAcceptAnyServerCertificateValidator\b/, focus: 'match', label: 'sink: DangerousAcceptAnyServerCertificateValidator' },
      // PHP
      { re: /\bCURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)\b/i, focus: 'match', label: 'sink: CURLOPT_SSL_VERIFYPEER' },
      { re: /['"]verify(?:_peer|_peer_name)?['"]\s*=>\s*false\b/i, focus: 'match', label: "sink: 'verify' => false" },
      // Ruby
      { re: /\bVERIFY_NONE\b|\bverify(?:_ssl)?\s*:\s*false\b/, focus: 'match', label: 'sink: VERIFY_NONE' },
    ],
  },
  {
    id: 'aise.generic.crypto.weak-password-hash',
    languages: EVERY_LANGUAGE,
    mode: 'pattern',
    cwe: [916, 328],
    owasp: [CRYPTO],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['hashlib', 'node-crypto', 'java.security', 'commons-codec', 'system.security.cryptography', 'crypto/md5', 'php', 'digest'],
    title: 'Password hashed with a fast, broken hash',
    message:
      'A password is hashed with MD5 or SHA-1. Both are fast enough that a leaked table of them can be reversed by guessing billions of candidates a second, and neither is salted here.',
    remediation: 'Use a password hashing function built for it: Argon2id, bcrypt or scrypt (password_hash in PHP, BCrypt in Java and .NET, bcrypt in Ruby, Python and Node).',
    // Each sink reads its whole call, balanced by tokens, and asks whether the value hashed is a password.
    sinks: [
      // Python: hashlib.md5(password.encode()), hashlib.new("sha1", password)
      { re: /\bhashlib\s*\.\s*(?:md5|sha1|new)\s*\(/, focus: 'call', require: PASSWORD_VALUE, unless: /new\s*\(\s*['"](?!md5|sha1)/i, label: 'sink: hashlib.md5' },
      // Node: crypto.createHash('md5').update(password)
      { re: after('\\bcreateHash\\s*\\(\\s*[\'"`](?:md5|sha1)[\'"`]\\s*\\)', 'update'), focus: 'call', require: PASSWORD_VALUE, label: "sink: createHash('md5')" },
      // PHP md5($password), sha1(), hash('md5', ...); the md5 npm package
      { re: /(?<![\w.$>:])(?:md5|sha1)\s*\(|\bhash\s*\(\s*['"](?:md5|sha1)['"]/i, focus: 'call', require: PASSWORD_VALUE, label: 'sink: md5()' },
      // Java: DigestUtils.md5Hex(password)
      { re: /\bDigestUtils\s*\.\s*(?:md5|sha1|sha|md5Hex|sha1Hex|shaHex)\s*\(/, focus: 'call', require: PASSWORD_VALUE, label: 'sink: DigestUtils.md5Hex' },
      // Ruby: Digest::MD5.hexdigest(password), with or without brackets
      { re: after('\\bDigest\\s*::\\s*(?:MD5|SHA1)', 'hexdigest|digest|base64digest'), focus: 'call', require: /pass(?:word|wd|phrase)?|pwd|secret/i, label: 'sink: Digest::MD5' },
      // Go: md5.Sum([]byte(password))
      { re: /\b(?:md5|sha1)\s*\.\s*Sum\s*\(/, focus: 'call', require: PASSWORD_VALUE, label: 'sink: md5.Sum' },
      // C#: MD5.HashData(Encoding.UTF8.GetBytes(password)), MD5.Create().ComputeHash(...)
      { re: /\b(?:MD5|SHA1)\s*\.\s*HashData\s*\(/, focus: 'call', require: PASSWORD_VALUE, label: 'sink: MD5.HashData' },
      { re: after('\\b(?:MD5|SHA1)\\s*\\.\\s*Create\\s*\\(\\s*\\)', 'ComputeHash'), focus: 'call', require: PASSWORD_VALUE, label: 'sink: MD5.ComputeHash' },
      // Two statements: a weak digest created above, the password fed to it here.
      {
        re: /\.\s*(?:digest|update|ComputeHash|Write)\s*\(/,
        focus: 'call',
        require: PASSWORD_VALUE,
        requireInFile: /getInstance\s*\(\s*"(?:MD5|SHA-?1)"|\b(?:MD5|SHA1)\s*\.\s*Create\s*\(|\bnew\s+(?:MD5|SHA1)(?:CryptoServiceProvider|Managed)\b|\b(?:md5|sha1)\s*\.\s*New\s*\(/,
        label: 'sink: weak MessageDigest',
      },
    ],
  },
];

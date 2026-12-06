/**
 * Cryptography checks shared by every language (coverage wave 1, 28 Sep 2026; Java, Kotlin and Python
 * added in wave 2, 29 Sep 2026).
 *
 * All are pattern rules: a key fixed in the code, a fixed IV, a broken cipher or mode, a weak hash,
 * a guessable random number for a secret, or an RSA key too short to hold are wrong whatever data
 * passes through them. Each sink names the languages it is written for, so one language's pattern
 * never fires on another's code. Wave 3 adds PHP, Go and Ruby the same way.
 *
 * Fixtures: test/fixtures/rules/crypto, one file per language.
 */
import type { ScanLanguage } from '../tokenize';
import type { ScanRule } from './types';

const CRYPTO = 'A04:2025 - Cryptographic Failures';

/** The languages the shared rules have sinks for so far (coverage waves 1–3). */
export const SHARED_LANGUAGES: readonly ScanLanguage[] = [
  'js',
  'jsx',
  'ts',
  'tsx',
  'csharp',
  'java',
  'kotlin',
  'python',
  'php',
  'go',
  'ruby',
];

/** Sink language groups for the shared rules. */
export const JS: readonly ScanLanguage[] = ['js', 'jsx', 'ts', 'tsx'];
export const CS: readonly ScanLanguage[] = ['csharp'];
export const JVM: readonly ScanLanguage[] = ['java', 'kotlin'];
export const PY: readonly ScanLanguage[] = ['python'];
export const PH: readonly ScanLanguage[] = ['php'];
export const GO: readonly ScanLanguage[] = ['go'];
export const RU: readonly ScanLanguage[] = ['ruby'];

/** A value named like a secret a random number would be used for. */
const SECRET_NAME = String.raw`[\w$]*(?:token|otp|password|passwd|secret|nonce|salt|apikey|api_key|resetcode|reset_code|verificationcode|verification_code|csrf|sessionid|session_id)[\w$]*`;

/** A call whose argument is named like a password: those belong to the weak password hash rule. */
const PASSWORD_ARGUMENT = /\(\s*[\w$.]*(?:pass(?:word|wd)?|pwd)\w*\b/i;

/** Java cipher transformations that are broken: DES, 3DES, RC2, RC4, Blowfish, any ECB, and bare "AES" (ECB by default). */
const WEAK_JAVA_CIPHER = /["'](?:(?:DES|DESede|TripleDES|3DES|RC2|RC4|ARCFOUR|Blowfish)(?:\/[^"']*)?|AES|[^"'/]+\/ECB\/[^"']*)["']/i;

export const CRYPTO_RULES: readonly ScanRule[] = [
  {
    id: 'aise.generic.crypto.hardcoded-key',
    languages: SHARED_LANGUAGES,
    mode: 'pattern',
    skipTests: true,
    requiresHardcodedValue: true,
    cwe: [321, 798],
    owasp: [CRYPTO],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['crypto-js', 'node-crypto', 'jsonwebtoken', 'express-jwt', 'system.security.cryptography', 'microsoft.identitymodel.tokens', 'javax.crypto', 'jjwt', 'java-jwt', 'pyjwt', 'cryptography', 'pycryptodome', 'flask', 'django'],
    title: 'Encryption or signing key written into the code',
    message:
      'The key is fixed in the source, so anyone with the code, or with the JavaScript bundle a browser downloads, has it and can read the data or forge signatures with it. Rotating it means shipping new code.',
    remediation:
      'Load the key from a secret store or an environment variable on the server, never from front-end code. Data a browser must not read should be encrypted on the server; a browser cannot keep a key secret.',
    sinks: [
      // JavaScript and TypeScript
      { re: /\bCryptoJS\s*\.\s*(?:AES|DES|TripleDES|Rabbit|RC4|RC4Drop)\s*\.\s*(?:encrypt|decrypt)\s*\(/, focus: 1, languages: JS, label: 'sink: CryptoJS key' },
      { re: /\bCryptoJS\s*\.\s*Hmac\w+\s*\(/, focus: 1, languages: JS, label: 'sink: CryptoJS HMAC key' },
      { re: /\bcreate(?:Cipheriv|Decipheriv|Hmac)\s*\(/, focus: 1, languages: JS, label: 'sink: crypto key' },
      { re: /\bjwt\s*\.\s*(?:sign|verify)\s*\(/, focus: 1, languages: JS, label: 'sink: jwt secret' },
      { re: /(?<=\bcookieParser\s*\(\s*)["'`][^"'`]+["'`]/, focus: 'match', languages: JS, label: 'sink: cookieParser secret' },
      { re: /(?<=\b(?:secret|secretOrKey|secretOrPrivateKey)\s*:\s*)(?:["'`][^"'`]{4,}["'`]|environment\s*\.\s*\w+)/, focus: 'match', languages: JS, requireInFile: /jsonwebtoken|express-jwt|passport-jwt|expressjwt|\bjwt\b/i, label: 'sink: JWT secret option' },
      // Every language: a setting named like a key or secret, given a literal: `cookieSecret: "..."`,
      // `encKeyProd: '...'`, `const JWT_SECRET = "..."`, `SECRET_KEY = '...'`. Names that point at a
      // secret (secretName, keyPath) are not one.
      {
        re: new RegExp(
          String.raw`(?<=\b[\w$]*(?:secret|Secret|SECRET|encKey|EncKey|ENC_KEY|encryptionKey|EncryptionKey|ENCRYPTION_KEY|signingKey|SigningKey|SIGNING_KEY|privateKey|PrivateKey|PRIVATE_KEY|jwtKey|JwtKey|JWT_KEY|hmacKey|HmacKey|HMAC_KEY|aesKey|AesKey|AES_KEY)[\w$]*(?<!Name|NAME|Id|ID|Path|PATH|File|FILE|Url|URL|Uri|Header|Field|Label|Env|Var|Ref|Arn|Type|Length|Size)\s*(?::\s*(?:string|String|str|bytes)\s*)?[:=]\s*)[bBrRuU]{0,2}["'\x60][^"'\x60\s]{4,}["'\x60]`
        ),
        focus: 'match',
        label: 'sink: secret setting',
      },
      // C#
      { re: /\bnew\s+SymmetricSecurityKey\s*\(/, focus: 0, languages: CS, label: 'sink: SymmetricSecurityKey' },
      { re: /\bnew\s+HMAC(?:SHA\d+|MD5)\s*\(/, focus: 0, languages: CS, label: 'sink: HMAC key' },
      { re: /\.\s*CreateEncryptor\s*\(|\.\s*CreateDecryptor\s*\(/, focus: 0, languages: CS, label: 'sink: CreateEncryptor key' },
      { re: /\b\w+\s*\.\s*Key\s*=(?![=>])/, focus: 'rhs', languages: CS, requireInFile: /\b(?:Aes|Rijndael\w*|TripleDES|DES|RC2|SymmetricAlgorithm)\b/, label: 'sink: cipher.Key' },
      // Java and Kotlin
      { re: /\b(?:new\s+)?SecretKeySpec\s*\(/, focus: 0, languages: JVM, label: 'sink: SecretKeySpec' },
      { re: /\bAlgorithm\s*\.\s*HMAC(?:256|384|512)\s*\(/, focus: 0, languages: JVM, label: 'sink: Algorithm.HMAC256' },
      { re: /\.\s*signWith\s*\(/, focus: 0, languages: JVM, label: 'sink: jjwt signWith' },
      { re: /\.\s*signWith\s*\(/, focus: 1, languages: JVM, label: 'sink: jjwt signWith' },
      { re: /\.\s*setSigningKey\s*\(/, focus: 0, languages: JVM, label: 'sink: jjwt setSigningKey' },
      { re: /\bKeys\s*\.\s*hmacShaKeyFor\s*\(/, focus: 0, languages: JVM, label: 'sink: Keys.hmacShaKeyFor' },
      { re: /\b(?:new\s+)?PBEKeySpec\s*\(/, focus: 0, languages: JVM, label: 'sink: PBEKeySpec password' },
      // Python
      { re: /\bjwt\s*\.\s*(?:encode|decode)\s*\(/, focus: 1, languages: PY, label: 'sink: jwt key' },
      { re: /\bFernet\s*\(/, focus: 0, languages: PY, label: 'sink: Fernet key' },
      { re: /\b(?:AES|DES3?|ARC4|Blowfish|ChaCha20|Salsa20)\s*\.\s*new\s*\(/, focus: 0, languages: PY, label: 'sink: Cipher.new key' },
      { re: /\bhmac\s*\.\s*new\s*\(/, focus: 0, languages: PY, label: 'sink: hmac.new key' },
      { re: /\b(?:app|application)\s*\.\s*secret_key\s*=(?!=)/, focus: 'rhs', languages: PY, label: 'sink: app.secret_key' },
      { re: /\bconfig\s*\[\s*["'](?:SECRET_KEY|JWT_SECRET_KEY|SECURITY_PASSWORD_SALT)["']\s*\]\s*=(?!=)/, focus: 'rhs', languages: PY, label: "sink: config['SECRET_KEY']" },
      // PHP
      { re: /\bhash_hmac\s*\(/, focus: 2, languages: PH, label: 'sink: hash_hmac key' },
      { re: /\bopenssl_(?:encrypt|decrypt|sign|pkey_new)\s*\(/, focus: 0, languages: PH, label: 'sink: openssl key material' },
      // Go
      { re: /\bjwt\s*\.\s*Sign\s*\(/, focus: 0, languages: GO, label: 'sink: jwt.Sign key' },
      {
        re: /\[\s*\]\s*byte\s*\(\s*["'][^"']{4,}["']\s*\)/,
        focus: 'match',
        languages: GO,
        requireInFile: /\bcrypto\/(?:aes|cipher|hmac|tls)\b|\bjwt\b/,
        unless: /\bNew(?:CBC|CFB|OFB|CTR|GCM)(?:Encrypter|Decrypter|Read|Seal|Open)\s*\(/,
        label: 'sink: []byte key literal',
      },
      // Ruby
      // OpenSSL::HMAC.hexdigest(digest, key, data) — key is argument 1.
      { re: /\bOpenSSL::HMAC\s*\.\s*(?:hex)?digest\s*\(/, focus: 1, languages: RU, label: 'sink: OpenSSL::HMAC key' },
    ],
  },
  {
    id: 'aise.generic.crypto.static-iv',
    languages: SHARED_LANGUAGES,
    mode: 'pattern',
    skipTests: true,
    requiresHardcodedValue: true,
    cwe: [329, 1204],
    owasp: [CRYPTO],
    severity: 'medium',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['crypto-js', 'node-crypto', 'system.security.cryptography', 'javax.crypto', 'cryptography', 'pycryptodome'],
    title: 'The same IV is used for every encryption',
    message:
      'The initialisation vector is fixed in the code (or is the key itself), so the same message always encrypts to the same text and an observer can tell when data repeats. In some modes it leaks far more.',
    remediation:
      'Generate a new random IV for every encryption (crypto.randomBytes(16), RandomNumberGenerator.GetBytes(16), SecureRandom.nextBytes, os.urandom(16)) and send it with the ciphertext.',
    sinks: [
      { re: /\bcreate(?:Cipheriv|Decipheriv)\s*\(/, focus: 2, languages: JS, label: 'sink: createCipheriv IV' },
      { re: /(?<=\biv\s*:\s*)[\w$.]+(?:\s*\([^()]*\))?/, focus: 'match', languages: JS, requireInFile: /CryptoJS|crypto-js/, label: 'sink: CryptoJS iv' },
      { re: /\b\w+\s*\.\s*IV\s*=(?![=>])/, focus: 'rhs', languages: CS, label: 'sink: cipher.IV' },
      { re: /\.\s*Create(?:En|De)cryptor\s*\(/, focus: 1, languages: CS, label: 'sink: CreateEncryptor IV' },
      // Java and Kotlin
      { re: /\b(?:new\s+)?IvParameterSpec\s*\(/, focus: 0, languages: JVM, label: 'sink: IvParameterSpec' },
      { re: /\b(?:new\s+)?GCMParameterSpec\s*\(/, focus: 1, languages: JVM, label: 'sink: GCMParameterSpec nonce' },
      // Python: PyCryptodome AES.new(key, mode, iv) or iv=/nonce=, and cryptography's modes.CBC(iv).
      { re: /\b(?:AES|DES3?|Blowfish|ARC2|CAST)\s*\.\s*new\s*\(/, focus: 2, languages: PY, label: 'sink: Cipher.new IV' },
      { re: /(?<=\.\s*new\s*\([^()]*\b(?:iv|nonce)\s*=\s*)[^,()]+(?:\([^()]*\))?/, focus: 'match', languages: PY, label: 'sink: iv= argument' },
      { re: /\bmodes\s*\.\s*(?:CBC|CFB|CFB8|OFB|CTR|GCM)\s*\(/, focus: 0, languages: PY, label: 'sink: modes.CBC(iv)' },
      // PHP: openssl_encrypt(..., $iv) with a fixed IV argument.
      { re: /\bopenssl_(?:encrypt|decrypt)\s*\(/, focus: 4, languages: PH, label: 'sink: openssl_encrypt IV' },
      // Go: cipher.NewCBCEncrypter(block, iv) and friends.
      { re: /\bcipher\s*\.\s*New(?:CBC|CFB|OFB|CTR)(?:Encrypter|Decrypter)\s*\(/, focus: 1, languages: GO, label: 'sink: cipher.NewCBCEncrypter IV' },
      // Ruby: cipher.iv = with a literal (capture the value so requiresHardcodedValue can see it).
      {
        re: /(?<=\.\s*iv\s*=\s*)["'][^"']+["']/,
        focus: 'match',
        languages: RU,
        requireInFile: /\bOpenSSL::Cipher\b/,
        label: 'sink: cipher.iv fixed',
      },
    ],
  },
  {
    id: 'aise.generic.crypto.weak-cipher',
    languages: SHARED_LANGUAGES,
    mode: 'pattern',
    skipTests: true,
    cwe: [327],
    owasp: [CRYPTO],
    severity: 'high',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['crypto-js', 'node-crypto', 'system.security.cryptography', 'javax.crypto', 'cryptography', 'pycryptodome'],
    title: 'Broken cipher or cipher mode',
    message:
      'DES, 3DES, RC2, RC4 and Blowfish can be broken with today\'s hardware, and ECB mode encrypts equal blocks to equal output, so patterns in the data show through. createCipher derives its key with MD5 and no IV, and Java\'s bare "AES" means AES in ECB mode.',
    remediation:
      'Use AES-256-GCM (or ChaCha20-Poly1305) with a random IV per message: crypto.createCipheriv("aes-256-gcm", key, iv), AesGcm in .NET, Cipher.getInstance("AES/GCM/NoPadding") in Java, AESGCM in Python.',
    sinks: [
      // JavaScript and TypeScript
      { re: /\bcreate(?:Cipher|Decipher)\s*\(/, focus: 'match', languages: JS, label: 'sink: createCipher' },
      { re: /\bcreate(?:Cipheriv|Decipheriv)\s*\(\s*["'`](?:des|des-ede|des-ede3|des3|rc2|rc4|bf|blowfish|cast|idea|seed)[\w-]*["'`]/i, focus: 'match', languages: JS, label: 'sink: weak cipher' },
      { re: /\bcreate(?:Cipheriv|Decipheriv)\s*\(\s*["'`][\w-]*-ecb["'`]/i, focus: 'match', languages: JS, label: 'sink: ECB mode' },
      { re: /\bCryptoJS\s*\.\s*(?:DES|TripleDES|RC4|RC4Drop)\s*\.\s*(?:encrypt|decrypt)\s*\(/, focus: 'match', languages: JS, label: 'sink: CryptoJS weak cipher' },
      { re: /\bCryptoJS\s*\.\s*mode\s*\.\s*ECB\b/, focus: 'match', languages: JS, label: 'sink: CryptoJS ECB' },
      // C#
      { re: /\b(?:DES|TripleDES|RC2)\s*\.\s*Create\s*\(/, focus: 'match', languages: CS, label: 'sink: DES.Create' },
      { re: /\bnew\s+(?:DES|TripleDES|RC2)CryptoServiceProvider\s*\(/, focus: 'match', languages: CS, label: 'sink: DESCryptoServiceProvider' },
      { re: /\bCipherMode\s*\.\s*ECB\b/, focus: 'match', languages: CS, label: 'sink: CipherMode.ECB' },
      // Java and Kotlin: the transformation, followed through variables and getProperty defaults.
      { re: /\bCipher\s*\.\s*getInstance\s*\(/, focus: 0, languages: JVM, requireValue: WEAK_JAVA_CIPHER, label: 'sink: Cipher.getInstance' },
      // Python
      { re: /\b(?:DES|DES3|ARC4|ARC2|Blowfish|CAST)\s*\.\s*new\s*\(/, focus: 'match', languages: PY, label: 'sink: weak cipher' },
      { re: /\bAES\s*\.\s*MODE_ECB\b|\bmodes\s*\.\s*ECB\s*\(/, focus: 'match', languages: PY, label: 'sink: ECB mode' },
      { re: /\balgorithms\s*\.\s*(?:TripleDES|ARC4|Blowfish|CAST5|IDEA|SEED)\s*\(/, focus: 'match', languages: PY, label: 'sink: weak algorithm' },
      // PHP: DES/RC4 in openssl/mcrypt algorithm names.
      {
        re: /\bopenssl_(?:encrypt|decrypt|cipher_iv_length)\s*\([^)]*["'](?:DES|RC4|BF|CAST)[^"']*["']/i,
        focus: 'match',
        languages: PH,
        label: 'sink: openssl weak cipher',
      },
      { re: /\bmcrypt_(?:encrypt|decrypt|module_open)\s*\(/, focus: 'match', languages: PH, label: 'sink: mcrypt weak cipher' },
      // Go: des, rc4 packages.
      { re: /\b(?:des|rc4)\s*\.\s*New(?:Cipher|TripleDESCipher)\s*\(/, focus: 'match', languages: GO, label: 'sink: des/rc4 cipher' },
      // Ruby: OpenSSL cipher names.
      {
        re: /\bOpenSSL::Cipher\s*\.\s*new\s*\(\s*["'](?:DES|RC4|BF|IDEA|CAST)[^"']*["']/i,
        focus: 'match',
        languages: RU,
        label: 'sink: OpenSSL::Cipher weak',
      },
    ],
  },
  {
    id: 'aise.generic.crypto.weak-hash',
    languages: SHARED_LANGUAGES,
    mode: 'pattern',
    skipTests: true,
    cwe: [328],
    owasp: [CRYPTO],
    severity: 'low',
    confidence: 'medium',
    likelihood: 'low',
    impact: 'medium',
    frameworks: ['java.security', 'commons-codec', 'hashlib', 'node-crypto', 'system.security.cryptography'],
    title: 'MD5 or SHA-1 used as a hash',
    message:
      'MD5 and SHA-1 are broken: two different inputs with the same hash can be made on demand. Anything that relies on the hash to identify or protect data (a signature, an integrity check, a token) can be forged.',
    remediation:
      'Use SHA-256 or SHA-3 for integrity, HMAC-SHA-256 for tokens, and bcrypt or Argon2id for passwords. If this is only a cache key or checksum, say so: hashlib.md5(data, usedforsecurity=False).',
    sinks: [
      { re: /\bMessageDigest\s*\.\s*getInstance\s*\(/, focus: 0, languages: JVM, requireValue: /["'](?:MD2|MD4|MD5|SHA-?1|SHA)["']/i, label: 'sink: MessageDigest MD5/SHA-1' },
      { re: /\bDigestUtils\s*\.\s*(?:md5|sha1|sha|md2)(?:Hex|Base64)?\s*\(/, focus: 'call', languages: JVM, unless: PASSWORD_ARGUMENT, label: 'sink: DigestUtils.md5' },
      { re: /\bhashlib\s*\.\s*(?:md5|sha1)\s*\(/, focus: 'call', languages: PY, unless: /usedforsecurity\s*=\s*False/, label: 'sink: hashlib.md5' },
      { re: /\bhashlib\s*\.\s*new\s*\(\s*["'](?:md5|sha1|md4)["']/i, focus: 'call', languages: PY, unless: /usedforsecurity\s*=\s*False/, label: "sink: hashlib.new('md5')" },
      { re: /\bcreateHash\s*\(\s*["'`](?:md5|md4|sha1)["'`]\s*\)/i, focus: 'match', languages: JS, label: "sink: createHash('md5')" },
      { re: /\b(?:MD5|SHA1)\s*\.\s*(?:Create|HashData)\s*\(|\bnew\s+(?:MD5|SHA1)(?:CryptoServiceProvider|Managed|Cng)\s*\(/, focus: 'match', languages: CS, label: 'sink: MD5.Create' },
      { re: /\b(?:md5|sha1)\s*\(/, focus: 'call', languages: PH, unless: PASSWORD_ARGUMENT, label: 'sink: md5()' },
      { re: /\bhash\s*\(\s*["'](?:md5|sha1|md4)["']/i, focus: 'call', languages: PH, unless: PASSWORD_ARGUMENT, label: "sink: hash('md5')" },
      { re: /\b(?:md5|sha1)\s*\.\s*Sum(?:256)?\s*\(/, focus: 'call', languages: GO, unless: PASSWORD_ARGUMENT, label: 'sink: md5.Sum' },
      { re: /\bDigest::(?:MD5|SHA1)\s*\.\s*(?:hexdigest|digest|base64digest)\s*\(/, focus: 'call', languages: RU, unless: PASSWORD_ARGUMENT, label: 'sink: Digest::MD5' },
    ],
  },
  {
    id: 'aise.generic.crypto.weak-random',
    languages: SHARED_LANGUAGES,
    mode: 'pattern',
    skipTests: true,
    cwe: [338, 330],
    owasp: [CRYPTO],
    severity: 'medium',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['node', 'browser', '.net', 'java.util', 'commons-lang', 'python-random'],
    title: 'Guessable random number used for a secret',
    message:
      'Math.random, System.Random, java.util.Random and Python\'s random module are not built to be unpredictable: after seeing a few outputs an attacker can work out the next ones, so a token, code or password made from them can be guessed.',
    remediation:
      'Use a cryptographic generator: crypto.randomBytes or crypto.randomUUID in Node, crypto.getRandomValues in the browser, RandomNumberGenerator in .NET, SecureRandom in Java, the secrets module in Python.',
    sinks: [
      {
        re: new RegExp(String.raw`\b${SECRET_NAME}\s*(?::\s*[\w<>\[\]]+\s*)?(?:=(?![=>])|:)[^;\n]*\bMath\s*\.\s*random\s*\(`, 'i'),
        focus: 'match',
        languages: JS,
        label: 'sink: Math.random for a secret',
      },
      {
        re: new RegExp(String.raw`\b${SECRET_NAME}\s*=(?![=>])[^;\n]*\b\w+\s*\.\s*Next(?:Bytes|Int64|Double)?\s*\(`, 'i'),
        focus: 'match',
        languages: CS,
        requireInFile: /\bnew\s+Random\s*\(|\bRandom\s*\.\s*Shared\b/,
        label: 'sink: System.Random for a secret',
      },
      // Java and Kotlin: java.util.Random and friends, in a file that makes cookies, session values or
      // secrets. A shuffle in a file that deals with none of those is left alone.
      {
        re: /\bnew\s+(?:java\s*\.\s*util\s*\.\s*)?Random\s*\(|\bMath\s*\.\s*random\s*\(|\bThreadLocalRandom\s*\.\s*current\s*\(|\bRandomStringUtils\s*\.\s*random\w*\s*\(/,
        focus: 'match',
        languages: JVM,
        requireInFile: /\bnew\s+(?:javax\s*\.\s*servlet\s*\.\s*http\s*\.\s*)?Cookie\s*\(|\bsetAttribute\s*\(|\b\w*(?:token|Token|TOKEN|password|Password|secret|Secret|otp|Otp|OTP|nonce|Nonce|salt|Salt|rememberMe|RememberMe|sessionId|SessionId|resetCode|apiKey|ApiKey)\w*\b/,
        label: 'sink: java.util.Random for a secret',
      },
      // Python: the random module for a value named like a secret.
      {
        re: new RegExp(String.raw`\b${SECRET_NAME}\s*(?::\s*\w+\s*)?=(?!=)[^\n]*\brandom\s*\.\s*(?:random|randint|randrange|choice|choices|getrandbits|sample|uniform)\s*\(`, 'i'),
        focus: 'match',
        languages: PY,
        label: 'sink: random module for a secret',
      },
      {
        re: new RegExp(String.raw`\b${SECRET_NAME}\s*=(?!=)[^\n;]*\b(?:rand|mt_rand|random_int)\s*\(`, 'i'),
        focus: 'match',
        languages: PH,
        unless: /\brandom_int\s*\(\s*0\s*,\s*PHP_INT_MAX/,
        label: 'sink: rand() for a secret',
      },
      {
        re: new RegExp(String.raw`\b${SECRET_NAME}\s*(?::=|=(?![=>]))\s*[^;\n]*\b(?:rand|mrand)\s*\.\s*(?:Int|Intn|Int63|Float64)\s*\(`, 'i'),
        focus: 'match',
        languages: GO,
        requireInFile: /math\/rand|"math\/rand"/,
        label: 'sink: math/rand for a secret',
      },
      {
        re: new RegExp(String.raw`\b${SECRET_NAME}\s*=(?!=)[^\n]*\b(?:rand|Random)\s*\.\s*(?:rand|new|bytes)\b`, 'i'),
        focus: 'match',
        languages: RU,
        label: 'sink: Random.rand for a secret',
      },
    ],
  },
  {
    id: 'aise.generic.crypto.short-key',
    languages: SHARED_LANGUAGES,
    mode: 'pattern',
    skipTests: true,
    cwe: [326],
    owasp: [CRYPTO],
    severity: 'medium',
    confidence: 'high',
    likelihood: 'low',
    impact: 'high',
    frameworks: ['node-crypto', 'system.security.cryptography', 'java.security', 'cryptography', 'pycryptodome'],
    title: 'RSA key too short',
    message: 'An RSA key of 1024 bits or fewer can be factored with enough computing power, which recovers the private key.',
    remediation: 'Use at least 2048-bit RSA keys (3072 for data that must stay secret past 2030), or elliptic-curve keys (P-256, Ed25519).',
    sinks: [
      { re: /\bmodulusLength\s*:\s*(?:256|384|512|768|1024)\b/, focus: 'match', languages: JS, label: 'sink: modulusLength' },
      { re: /\bnew\s+RSACryptoServiceProvider\s*\(\s*(?:256|384|512|768|1024)\s*\)/, focus: 'match', languages: CS, label: 'sink: RSACryptoServiceProvider' },
      { re: /\bRSA\s*\.\s*Create\s*\(\s*(?:256|384|512|768|1024)\s*\)/, focus: 'match', languages: CS, label: 'sink: RSA.Create' },
      // 256 is a normal AES key size, so only the sizes no symmetric cipher uses.
      { re: /\bKeySize\s*=\s*(?:512|768|1024)\b/, focus: 'match', languages: CS, requireInFile: /\b(?:RSA|DSA)\w*\b/, label: 'sink: KeySize' },
      { re: /\.\s*initialize\s*\(\s*(?:256|384|512|768|1024)\s*[,)]/, focus: 'match', languages: JVM, requireInFile: /\bKeyPairGenerator\b/, label: 'sink: KeyPairGenerator.initialize' },
      { re: /\bkey_size\s*=\s*(?:256|384|512|768|1024)\b/, focus: 'match', languages: PY, label: 'sink: key_size' },
      { re: /\b(?:RSA|DSA)\s*\.\s*generate\s*\(\s*(?:256|384|512|768|1024)\b/, focus: 'match', languages: PY, label: 'sink: RSA.generate' },
      {
        re: /\bopenssl_pkey_new\s*\(/,
        focus: 'call',
        languages: PH,
        require: /\b['"]?(?:private_key_bits|rsa_key_size)['"]?\s*=>\s*(?:256|384|512|768|1024)\b/,
        label: 'sink: openssl_pkey_new bits',
      },
      { re: /\brsa\s*\.\s*GenerateKey\s*\(\s*[^,]+,\s*(?:256|384|512|768|1024)\s*\)/, focus: 'match', languages: GO, label: 'sink: rsa.GenerateKey' },
      {
        re: /\bOpenSSL::PKey::RSA\s*\.\s*(?:new|generate)\s*\(\s*(?:256|384|512|768|1024)\b/,
        focus: 'match',
        languages: RU,
        label: 'sink: OpenSSL::PKey::RSA.generate',
      },
    ],
  },
];

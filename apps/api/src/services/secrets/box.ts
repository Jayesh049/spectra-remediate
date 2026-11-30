/**
 * Seals a secret for storage: AES-256-GCM with a random 12-byte IV, written as `v1.<iv>.<tag>.<data>` in
 * base64url. The key is AISE_SECRET_KEY (32 bytes, base64 or hex), or, when that is not set, one derived
 * from JWT_SECRET with HKDF, so a deployment that has a stable JWT secret has a stable sealing key too.
 * A sealed value opened with another key fails its tag check; it never decrypts to something wrong.
 */
import crypto from 'node:crypto';

const VERSION = 'v1';

export class SecretBoxError extends Error {}

function derive(base: string): Buffer {
  return Buffer.from(crypto.hkdfSync('sha256', base, 'spectra.secret-box', 'spectra.github-app', 32));
}

function decodeKey(raw: string): Buffer | null {
  const trimmed = raw.trim();
  if (/^[0-9a-f]{64}$/i.test(trimmed)) return Buffer.from(trimmed, 'hex');
  const b = Buffer.from(trimmed, 'base64');
  if (b.length === 32) return b;
  // A generated value of another encoding (Render's generateValue) is long enough to derive from.
  return trimmed.length >= 32 ? derive(trimmed) : null;
}

export function secretKey(env: NodeJS.ProcessEnv = process.env): Buffer {
  if (env.AISE_SECRET_KEY) {
    const key = decodeKey(env.AISE_SECRET_KEY);
    if (!key) throw new SecretBoxError('AISE_SECRET_KEY must be at least 32 characters, or 32 bytes as hex or base64');
    return key;
  }
  return derive(env.JWT_SECRET || 'dev-only-change-me');
}

const b64 = (b: Buffer) => b.toString('base64url');

export function seal(plain: string, key: Buffer = secretKey()): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return [VERSION, b64(iv), b64(cipher.getAuthTag()), b64(data)].join('.');
}

export function open(sealed: string, key: Buffer = secretKey()): string {
  const [version, iv, tag, data] = sealed.split('.');
  if (version !== VERSION || !iv || !tag || data === undefined) throw new SecretBoxError('not a sealed value');
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64url'));
    decipher.setAuthTag(Buffer.from(tag, 'base64url'));
    return Buffer.concat([decipher.update(Buffer.from(data, 'base64url')), decipher.final()]).toString('utf8');
  } catch {
    throw new SecretBoxError('the sealed value does not open with this key');
  }
}

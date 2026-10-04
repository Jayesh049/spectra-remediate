// Fixtures for the shared cryptography rules in JavaScript and TypeScript (coverage wave 1).
// Keys here are made-up placeholders; the point is where they come from, not what they are.
import crypto from 'crypto';
import * as CryptoJS from 'crypto-js';
import jwt from 'jsonwebtoken';
import { environment } from '../environments/environment';

// ruleid: aise.generic.crypto.hardcoded-key
const SIGNING_SECRET = 'placeholder-signing-secret';

export const settings = {
  // ruleid: aise.generic.crypto.hardcoded-key
  cookieSecret: 'placeholder-cookie-secret',
  // ok: aise.generic.crypto.hardcoded-key
  secretName: 'jwt-signing-key',
  // ok: aise.generic.crypto.hardcoded-key
  sessionSecret: process.env.SESSION_SECRET,
};

export function cookies(app: { use(handler: unknown): void }, cookieParser: (secret?: string) => unknown) {
  // ruleid: aise.generic.crypto.hardcoded-key
  app.use(cookieParser('kekse-placeholder'));
  // ok: aise.generic.crypto.hardcoded-key
  app.use(cookieParser(process.env.COOKIE_SECRET));
}

// The Unify shape: the key and the IV both come from environment.ts, which ships in the bundle.
export function encryptPayload(payload: object): string {
  const key = CryptoJS.enc.Utf8.parse(environment.encKeyProd);
  const iv = CryptoJS.enc.Utf8.parse(environment.encKeyProd);
  // ruleid: aise.generic.crypto.hardcoded-key
  return CryptoJS.AES.encrypt(JSON.stringify(payload), key, {
    // ruleid: aise.generic.crypto.static-iv
    iv: iv,
    mode: CryptoJS.mode.CBC,
  }).toString();
}

// A key handed in by the caller, and a fresh IV each time: nothing fixed here.
export function encryptWith(payload: object, key: CryptoJS.lib.WordArray): string {
  const iv = CryptoJS.lib.WordArray.random(16);
  // ok: aise.generic.crypto.hardcoded-key
  return CryptoJS.AES.encrypt(JSON.stringify(payload), key, {
    // ok: aise.generic.crypto.static-iv
    iv: iv,
  }).toString();
}

export function sign(userId: string): string {
  // ruleid: aise.generic.crypto.hardcoded-key
  return jwt.sign({ sub: userId }, SIGNING_SECRET, { expiresIn: '1h' });
}

export function signFromEnvironment(userId: string): string {
  // ok: aise.generic.crypto.hardcoded-key
  return jwt.sign({ sub: userId }, process.env.JWT_SECRET as string, { expiresIn: '1h' });
}

export function nodeCipher(data: string): Buffer {
  const key = crypto.randomBytes(32);
  // ruleid: aise.generic.crypto.static-iv
  const cipher = crypto.createCipheriv('aes-256-cbc', key, Buffer.alloc(16));
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

export function nodeCipherFixedKey(data: string): Buffer {
  const iv = crypto.randomBytes(16);
  // ruleid: aise.generic.crypto.hardcoded-key
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from('0123456789abcdef0123456789abcdef'), iv);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

export function nodeCipherDone(data: string, key: Buffer): Buffer {
  const iv = crypto.randomBytes(12);
  // ok: aise.generic.crypto.static-iv
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

export function legacy(data: string, key: string): string {
  // ruleid: aise.generic.crypto.weak-cipher
  const cipher = crypto.createCipher('aes192', key);
  return cipher.update(data, 'utf8', 'hex') + cipher.final('hex');
}

export function des(data: string, key: Buffer, iv: Buffer): string {
  // ruleid: aise.generic.crypto.weak-cipher
  const cipher = crypto.createCipheriv('des-ede3-cbc', key, iv);
  return cipher.update(data, 'utf8', 'hex') + cipher.final('hex');
}

export function ecb(data: string, key: Buffer): string {
  // ruleid: aise.generic.crypto.weak-cipher
  const cipher = crypto.createCipheriv('aes-128-ecb', key, null);
  return cipher.update(data, 'utf8', 'hex') + cipher.final('hex');
}

export function cryptoJsDes(data: string, key: CryptoJS.lib.WordArray): string {
  // ruleid: aise.generic.crypto.weak-cipher
  return CryptoJS.TripleDES.encrypt(data, key).toString();
}

export function resetCode(): string {
  // ruleid: aise.generic.crypto.weak-random
  const resetToken = Math.random().toString(36).slice(2);
  return resetToken;
}

export function strongResetCode(): string {
  // ok: aise.generic.crypto.weak-random
  const resetToken = crypto.randomBytes(24).toString('hex');
  return resetToken;
}

export function shuffle<T>(items: T[]): T[] {
  // ok: aise.generic.crypto.weak-random
  const offset = Math.floor(Math.random() * items.length);
  return [...items.slice(offset), ...items.slice(0, offset)];
}

export function keyPair() {
  // ruleid: aise.generic.crypto.short-key
  return crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
}

export function strongKeyPair() {
  // ok: aise.generic.crypto.short-key
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
}

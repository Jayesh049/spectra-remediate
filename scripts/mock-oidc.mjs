/**
 * CLI stub for Phase 7 mock OIDC — issues fake id_token claims for local tests.
 *
 * Usage:
 *   node scripts/mock-oidc.mjs --email owner@acme.test --nonce <nonce>
 */
import { createHash, randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const MOCK_ISSUER = process.env.OIDC_ISSUER || 'https://mock-oidc.spectra.local';
const MOCK_AUDIENCE = process.env.OIDC_CLIENT_ID || 'spectra-remediate-mock';

function b64url(value) {
  return Buffer.from(typeof value === 'string' ? value : JSON.stringify(value), 'utf8').toString(
    'base64url',
  );
}

function parseArgs(argv) {
  const out = { email: '', nonce: '', asCode: false, ttlSec: 300 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--email') out.email = String(argv[++i] ?? '');
    else if (a === '--nonce') out.nonce = String(argv[++i] ?? '');
    else if (a === '--code') out.asCode = true;
    else if (a === '--ttl') out.ttlSec = Number(argv[++i] ?? 300);
  }
  return out;
}

export function issueMockIdToken({ email, nonce, sub, ttlSec = 300 }) {
  const normalized = String(email).trim().toLowerCase();
  const claims = {
    sub: sub ?? createHash('sha256').update(normalized).digest('hex').slice(0, 24),
    email: normalized,
    nonce,
    iss: MOCK_ISSUER,
    aud: MOCK_AUDIENCE,
    exp: Math.floor(Date.now() / 1000) + ttlSec,
  };
  return {
    claims,
    idToken: `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url(claims)}.${b64url('mock')}`,
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const args = parseArgs(process.argv.slice(2));
  if (!args.email || !args.nonce) {
    console.error('Usage: node scripts/mock-oidc.mjs --email <email> --nonce <nonce> [--code]');
    process.exit(1);
  }
  const { claims, idToken } = issueMockIdToken(args);
  if (args.asCode) {
    console.log(
      JSON.stringify(
        {
          code: `mock_${randomBytes(20).toString('hex')}`,
          claims,
          note: 'Prefer apps/api mockOidc.issueMockAuthCode for exchangeable codes',
        },
        null,
        2,
      ),
    );
  } else {
    console.log(JSON.stringify({ idToken, claims }, null, 2));
  }
}

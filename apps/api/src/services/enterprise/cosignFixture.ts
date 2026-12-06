/**
 * T-P7-RUN-01 cosign fixture verifier — refuse unsigned / tampered image digests.
 * Not a real cosign client; proves the refuse path for hybrid runner image policy.
 */
import { createHash, createHmac } from 'node:crypto';

const FIXTURE_SECRET = process.env.SPECTRA_COSIGN_FIXTURE_SECRET ?? 'spectra-cosign-fixture-dev';

export type CosignVerifyResult =
  | { ok: true; digest: string }
  | { ok: false; code: 'unsigned' | 'tampered' | 'malformed' };

export function signImageDigest(digest: string, secret = FIXTURE_SECRET): string {
  const d = digest.trim().toLowerCase();
  return createHmac('sha256', secret).update(d).digest('hex');
}

export function verifyCosignFixture(input: {
  digest?: string | null;
  signature?: string | null;
  secret?: string;
}): CosignVerifyResult {
  const digest = (input.digest ?? '').trim().toLowerCase();
  const signature = (input.signature ?? '').trim().toLowerCase();
  if (!digest || !/^sha256:[a-f0-9]{64}$/.test(digest)) {
    return { ok: false, code: 'malformed' };
  }
  if (!signature) return { ok: false, code: 'unsigned' };
  const expected = signImageDigest(digest, input.secret ?? FIXTURE_SECRET);
  if (signature !== expected) return { ok: false, code: 'tampered' };
  return { ok: true, digest };
}

/** Stable content digest helper for fixtures. */
export function contentDigest(bytes: string | Buffer): string {
  const h = createHash('sha256').update(bytes).digest('hex');
  return `sha256:${h}`;
}

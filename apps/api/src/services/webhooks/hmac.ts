/**
 * Shared HMAC verification for Stripe / Jira / Slack raw-body webhooks (WP-2.8 / WP-2.9).
 *
 * SPECTRA_WEBHOOK_FAKE=1 accepts the sentinel header value `fake` (or sha256=fake) so e2e doubles
 * can exercise the same route without live provider secrets. Production always HMAC-checks raw bytes.
 */
import crypto from 'node:crypto';

export interface HmacResult {
  ok: boolean;
  reason?: string;
  fake?: boolean;
}

export function webhookFakeMode(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.SPECTRA_WEBHOOK_FAKE === '1';
}

/** Timing-safe compare of `sha256=<hex>` (or bare hex) against HMAC-SHA256(raw, secret). */
export function verifyHmacSha256(
  rawBody: Buffer | string,
  signatureHeader: string | undefined,
  secret: string,
  opts: { allowFake?: boolean } = {},
): HmacResult {
  if (opts.allowFake && webhookFakeMode()) {
    const v = (signatureHeader ?? '').trim().toLowerCase();
    if (v === 'fake' || v === 'sha256=fake' || v === 'v1=fake') {
      return { ok: true, fake: true };
    }
  }

  if (!secret) return { ok: false, reason: 'no webhook secret is configured' };
  if (!signatureHeader) return { ok: false, reason: 'no signature' };

  let provided = signatureHeader.trim();
  // Stripe-style: t=…,v1=hex[,v1=…] — take first v1=
  if (provided.includes('v1=')) {
    const part = provided.split(',').map((p) => p.trim()).find((p) => p.startsWith('v1='));
    if (!part) return { ok: false, reason: 'no v1 signature' };
    provided = `sha256=${part.slice(3)}`;
  }
  if (provided.startsWith('sha1=')) return { ok: false, reason: 'sha1 signatures are not accepted' };
  if (!provided.startsWith('sha256=')) {
    // Bare hex from some adapters.
    if (/^[0-9a-f]+$/i.test(provided)) provided = `sha256=${provided}`;
    else return { ok: false, reason: 'unknown signature scheme' };
  }

  const expected = `sha256=${crypto.createHmac('sha256', secret).update(rawBody).digest('hex')}`;
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return { ok: false, reason: 'signature does not match' };
  if (!crypto.timingSafeEqual(a, b)) return { ok: false, reason: 'signature does not match' };
  return { ok: true };
}

export function signHmacSha256(rawBody: Buffer | string, secret: string): string {
  return `sha256=${crypto.createHmac('sha256', secret).update(rawBody).digest('hex')}`;
}

export function asRawBuffer(body: unknown): Buffer {
  if (Buffer.isBuffer(body)) return body;
  if (typeof body === 'string') return Buffer.from(body);
  return Buffer.from(JSON.stringify(body ?? {}));
}

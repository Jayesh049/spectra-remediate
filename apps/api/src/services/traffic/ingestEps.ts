/**
 * WP-3.4 eng stub — per-tenant ingest events-per-second (EPS) soft cap.
 * Does not claim partner 5k-eps×10min live ClickHouse soak.
 */

export class IngestRateLimitedError extends Error {
  readonly status = 429;
  readonly code = 'ingest_rate_limited';
  constructor(message = 'Ingest rate limit exceeded') {
    super(message);
    this.name = 'IngestRateLimitedError';
  }
}

type Window = { secondStartMs: number; count: number };

const windows = new Map<string, Window>();

/** Default 5_000 eps (aligns with batch max); override via SPECTRA_INGEST_MAX_EPS. */
export function ingestMaxEps(): number {
  const raw = Number(process.env.SPECTRA_INGEST_MAX_EPS ?? 5_000);
  if (!Number.isFinite(raw) || raw <= 0) return 5_000;
  return Math.floor(raw);
}

export function resetIngestEps(): void {
  windows.clear();
}

/**
 * Reserve `eventCount` against the tenant's current 1s window.
 * Throws IngestRateLimitedError when the window would exceed max EPS.
 */
export function assertIngestEpsOk(input: {
  tenantId: string;
  eventCount: number;
  nowMs?: number;
  maxEps?: number;
}): { used: number; limit: number } {
  const limit = input.maxEps ?? ingestMaxEps();
  const count = Math.max(0, Math.floor(input.eventCount));
  if (count === 0) return { used: 0, limit };
  const now = input.nowMs ?? Date.now();
  const secondStart = Math.floor(now / 1000) * 1000;
  let w = windows.get(input.tenantId);
  if (!w || w.secondStartMs !== secondStart) {
    w = { secondStartMs: secondStart, count: 0 };
    windows.set(input.tenantId, w);
  }
  if (w.count + count > limit) {
    throw new IngestRateLimitedError(
      `ingest EPS ${w.count + count} would exceed ${limit}/s for tenant`,
    );
  }
  w.count += count;
  return { used: w.count, limit };
}

/**
 * WP-6.3 eng stub — per-playbook max_actions_per_hour + page-on-halt.
 * Does not claim partner game-day rate-limit exercise (T-P6-GD-01).
 */

export type PlaybookLimits = {
  maxActionsPerHour?: number;
};

export type PageEvent = {
  id: string;
  tenantId: string;
  playbookId: string;
  reason: 'rate_limit';
  message: string;
  at: string;
};

type WindowBucket = { windowStartMs: number; count: number };

const buckets = new Map<string, WindowBucket>();
const pages: PageEvent[] = [];

function key(tenantId: string, playbookId: string): string {
  return `${tenantId}::${playbookId}`;
}

export function resetRateLimits(): void {
  buckets.clear();
  pages.length = 0;
}

export function parsePlaybookLimits(body: unknown): PlaybookLimits {
  if (body == null || typeof body !== 'object' || Array.isArray(body)) return {};
  const raw = (body as { limits?: unknown }).limits;
  if (raw == null || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const max = Number((raw as { maxActionsPerHour?: unknown; max_actions_per_hour?: unknown }).maxActionsPerHour
    ?? (raw as { max_actions_per_hour?: unknown }).max_actions_per_hour);
  if (!Number.isFinite(max) || max <= 0) return {};
  return { maxActionsPerHour: Math.floor(max) };
}

export function rateOk(input: {
  tenantId: string;
  playbookId: string;
  limits: PlaybookLimits;
  nowMs?: number;
}): { ok: true; used: number; limit: number | null } | { ok: false; used: number; limit: number; code: 'rate_limit' } {
  const limit = input.limits.maxActionsPerHour ?? null;
  if (limit == null) return { ok: true, used: 0, limit: null };
  const now = input.nowMs ?? Date.now();
  const k = key(input.tenantId, input.playbookId);
  let bucket = buckets.get(k);
  if (!bucket || now - bucket.windowStartMs >= 3_600_000) {
    bucket = { windowStartMs: now, count: 0 };
    buckets.set(k, bucket);
  }
  if (bucket.count >= limit) {
    return { ok: false, used: bucket.count, limit, code: 'rate_limit' };
  }
  return { ok: true, used: bucket.count, limit };
}

export function recordAction(input: {
  tenantId: string;
  playbookId: string;
  limits: PlaybookLimits;
  nowMs?: number;
}): void {
  if (input.limits.maxActionsPerHour == null) return;
  const now = input.nowMs ?? Date.now();
  const k = key(input.tenantId, input.playbookId);
  let bucket = buckets.get(k);
  if (!bucket || now - bucket.windowStartMs >= 3_600_000) {
    bucket = { windowStartMs: now, count: 0 };
    buckets.set(k, bucket);
  }
  bucket.count += 1;
}

export function pageOnCall(input: {
  tenantId: string;
  playbookId: string;
  message?: string;
}): PageEvent {
  const row: PageEvent = {
    id: `page_${Date.now().toString(36)}_${pages.length}`,
    tenantId: input.tenantId,
    playbookId: input.playbookId,
    reason: 'rate_limit',
    message: input.message ?? 'Playbook halted: max_actions_per_hour exceeded',
    at: new Date().toISOString(),
  };
  pages.unshift(row);
  if (pages.length > 200) pages.length = 200;
  return row;
}

export function listPages(tenantId?: string, limit = 50): PageEvent[] {
  const rows = tenantId ? pages.filter((p) => p.tenantId === tenantId) : pages;
  return rows.slice(0, Math.max(1, Math.min(200, limit)));
}

/** Assert live apply is within rate; pages on-call and throws when exceeded. */
export function assertRateOkOrPage(input: {
  tenantId: string;
  playbookId: string;
  limits: PlaybookLimits;
}): void {
  const check = rateOk(input);
  if (check.ok) return;
  pageOnCall({
    tenantId: input.tenantId,
    playbookId: input.playbookId,
    message: `Playbook halted: ${check.used}/${check.limit} actions in the last hour`,
  });
  throw Object.assign(
    new Error(`Playbook rate limit exceeded (${check.used}/${check.limit} per hour)`),
    { status: 429, code: 'rate_limit', halted: true, pageQueued: true },
  );
}

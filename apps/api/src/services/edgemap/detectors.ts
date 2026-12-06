/**
 * Phase 3 rule detectors (WP-3.6): privacy-safe — path/method/status/ip/ua only, never bodies.
 */
export type DetectorSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface RuntimeEvent {
  method: string;
  path: string;
  status: number;
  ip?: string;
  ua?: string;
  ts?: number;
}

export interface DetectorHit {
  ruleId: string;
  severity: DetectorSeverity;
  title: string;
  detail: Record<string, unknown>;
}

const SQLi = /(\bunion\b.+\bselect\b|%27|'|--|%3B|;)\s*$/i;
const XSS = /(<script|%3Cscript|javascript:|onerror=)/i;
const PATH_TRAVERSAL = /(\.\.%2f|\.\.\/|\.\.%5c)/i;
const SCANNER_UA = /(sqlmap|nikto|nmap|masscan|zgrab|dirbuster|burp)/i;
const AUTH_PATH = /\/(login|signin|token|oauth|auth)/i;

/** Evaluate one event; returns zero or more hits. Never inspects request bodies. */
export function detectRuntimeEvent(event: RuntimeEvent): DetectorHit[] {
  const hits: DetectorHit[] = [];
  const path = event.path ?? '';
  const ua = event.ua ?? '';

  if (SQLi.test(path)) {
    hits.push({
      ruleId: 'rule.sqli_probe',
      severity: 'high',
      title: 'SQL injection probe in path',
      detail: { method: event.method, path, status: event.status },
    });
  }
  if (XSS.test(path)) {
    hits.push({
      ruleId: 'rule.xss_probe',
      severity: 'high',
      title: 'XSS probe in path',
      detail: { method: event.method, path, status: event.status },
    });
  }
  if (PATH_TRAVERSAL.test(path)) {
    hits.push({
      ruleId: 'rule.path_traversal',
      severity: 'medium',
      title: 'Path traversal probe',
      detail: { method: event.method, path, status: event.status },
    });
  }
  if (SCANNER_UA.test(ua)) {
    hits.push({
      ruleId: 'rule.scanner_ua',
      severity: 'medium',
      title: 'Known scanner user-agent',
      detail: { ua, ip: event.ip ?? null },
    });
  }

  if (AUTH_PATH.test(path) && (event.status === 401 || event.status === 403)) {
    hits.push({
      ruleId: 'rule.auth_fail',
      severity: 'low',
      title: 'Authentication failure',
      detail: { method: event.method, path, status: event.status, ip: event.ip ?? null },
    });
  }

  return hits;
}

/** Burst of auth failures from one IP → elevate to high. */
export function detectAuthBurst(
  events: readonly RuntimeEvent[],
  opts: { windowMs?: number; threshold?: number } = {},
): DetectorHit[] {
  const windowMs = opts.windowMs ?? 60_000;
  const threshold = opts.threshold ?? 20;
  const byIp = new Map<string, number>();
  const now = Math.max(...events.map((e) => e.ts ?? 0), Date.now());
  for (const e of events) {
    if (!e.ip) continue;
    if ((e.ts ?? now) < now - windowMs) continue;
    if (!AUTH_PATH.test(e.path)) continue;
    if (e.status !== 401 && e.status !== 403) continue;
    byIp.set(e.ip, (byIp.get(e.ip) ?? 0) + 1);
  }
  const hits: DetectorHit[] = [];
  for (const [ip, count] of byIp) {
    if (count >= threshold) {
      hits.push({
        ruleId: 'rule.auth_burst',
        severity: 'high',
        title: `Auth failure burst (${count})`,
        detail: { ip, count, windowMs },
      });
    }
  }
  return hits;
}

/** Run per-event rules plus auth-burst aggregation. Never reads bodies. */
export function detectEvents(
  events: readonly RuntimeEvent[],
  opts?: { windowMs?: number; threshold?: number },
): DetectorHit[] {
  const hits: DetectorHit[] = [];
  for (const event of events) {
    hits.push(...detectRuntimeEvent(event));
  }
  hits.push(...detectAuthBurst(events, opts));
  return hits;
}

/**
 * Shield scoring core — mirrors planned Cloudflare Durable Object per tenant+IP.
 * Deploy target: apps/shield-worker as Cloudflare Worker + DO (deferred).
 */

export type BlockMode = 'none' | 'temporary' | 'permanent';

export interface IpState {
  score: number;
  offenses: number;
  blockMode: BlockMode;
  blockedUntil?: number;
  signatures: string[];
}

export interface TenantPolicy {
  scoreThreshold: number;
  rateBurstPerMin: number;
  tempBlockMs: number;
}

export const DEFAULT_POLICY: TenantPolicy = {
  scoreThreshold: 80,
  rateBurstPerMin: 120,
  tempBlockMs: 15 * 60 * 1000,
};

const MALICIOUS = [
  /('\s*or\s*'1'='1)/i,
  /<script>/i,
  /(\$ne\b|\$where\b)/i,
  /(\bunion\s+select\b)/i,
];

export class ShieldEngine {
  private states = new Map<string, IpState>();
  private allowlist = new Set<string>();
  private audit: Array<Record<string, unknown>> = [];

  constructor(private policy: TenantPolicy = DEFAULT_POLICY) {}

  key(tenantId: string, ip: string) {
    return `${tenantId}:${ip}`;
  }

  allowlistIp(tenantId: string, ip: string) {
    this.allowlist.add(this.key(tenantId, ip));
    this.audit.push({ action: 'ip_allowlisted', tenantId, ip, at: new Date().toISOString() });
  }

  getState(tenantId: string, ip: string): IpState {
    const k = this.key(tenantId, ip);
    if (!this.states.has(k)) {
      this.states.set(k, { score: 0, offenses: 0, blockMode: 'none', signatures: [] });
    }
    return this.states.get(k)!;
  }

  inspect(input: {
    tenantId: string;
    ip: string;
    path: string;
    body?: string;
    now?: number;
  }): { allowed: boolean; status: number; state: IpState } {
    const now = input.now ?? Date.now();
    const k = this.key(input.tenantId, input.ip);

    if (this.allowlist.has(k)) {
      return { allowed: true, status: 200, state: this.getState(input.tenantId, input.ip) };
    }

    const state = this.getState(input.tenantId, input.ip);
    if (state.blockMode === 'permanent') {
      return { allowed: false, status: 403, state };
    }
    if (state.blockMode === 'temporary' && state.blockedUntil && state.blockedUntil > now) {
      return { allowed: false, status: 403, state };
    }
    if (state.blockMode === 'temporary' && state.blockedUntil && state.blockedUntil <= now) {
      state.blockMode = 'none';
      state.blockedUntil = undefined;
      state.score = Math.max(0, state.score - 40);
    }

    const haystack = `${input.path} ${input.body || ''}`;
    const hits = MALICIOUS.filter((re) => re.test(haystack)).map((re) => re.source);
    if (hits.length) {
      state.score += 50 * hits.length;
      state.signatures.push(...hits);
    }

    // mild rate signal placeholder (caller can batch)
    if (state.score >= this.policy.scoreThreshold) {
      state.offenses += 1;
      if (state.offenses >= 3) {
        state.blockMode = 'permanent';
      } else {
        state.blockMode = 'temporary';
        state.blockedUntil = now + this.policy.tempBlockMs;
      }
      this.audit.push({
        action: 'ip_blocked',
        tenantId: input.tenantId,
        ip: input.ip,
        score: state.score,
        signatures: [...state.signatures],
        blockMode: state.blockMode,
        at: new Date().toISOString(),
      });
      return { allowed: false, status: 403, state };
    }

    return { allowed: true, status: 200, state };
  }

  getAudit() {
    return this.audit;
  }
}

/**
 * CONSTELLATE runtime defaults (data/algorithms/constellate.yaml + safe fallbacks).
 */
import fs from 'node:fs';
import path from 'node:path';

export interface ConstellateConfig {
  reopenHorizonS: number;
  linkThreshold: number;
  tauIpS: number;
  tauActorS: number;
}

const DEFAULTS: ConstellateConfig = {
  reopenHorizonS: 86_400,
  linkThreshold: 0.6,
  tauIpS: 21_600,
  tauActorS: 86_400,
};

let cached: ConstellateConfig | null = null;

function yamlNumber(src: string, key: string, fallback: number): number {
  const m = src.match(new RegExp(`^${key}:\\s*([0-9.]+)\\s*$`, 'm'));
  if (!m) return fallback;
  const n = Number(m[1]);
  return Number.isFinite(n) ? n : fallback;
}

/** Load reopen/affinity params; never throws — falls back to blueprint defaults. */
export function loadConstellateConfig(): ConstellateConfig {
  if (cached) return cached;
  try {
    const yamlPath = path.resolve(__dirname, '../../../../../data/algorithms/constellate.yaml');
    const raw = fs.readFileSync(yamlPath, 'utf8');
    cached = {
      reopenHorizonS: yamlNumber(raw, 'reopen_horizon_s', DEFAULTS.reopenHorizonS),
      linkThreshold: yamlNumber(raw, 'link_threshold', DEFAULTS.linkThreshold),
      tauIpS: yamlNumber(raw, 'tau_ip_s', DEFAULTS.tauIpS),
      tauActorS: yamlNumber(raw, 'tau_actor_s', DEFAULTS.tauActorS),
    };
  } catch {
    cached = { ...DEFAULTS };
  }
  return cached;
}

/** Test helper: clear cache between cases. */
export function resetConstellateConfigCache(): void {
  cached = null;
}

/** Pure reopen decision for T-A6-CONST-04c/d. */
export function shouldReopenClosedIncident(
  closedAtMs: number | null | undefined,
  nowMs: number,
  horizonS: number = loadConstellateConfig().reopenHorizonS,
): boolean {
  if (closedAtMs == null || !Number.isFinite(closedAtMs)) return false;
  return nowMs - closedAtMs <= horizonS * 1000;
}

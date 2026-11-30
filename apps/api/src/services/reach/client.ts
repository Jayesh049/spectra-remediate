/**
 * The client for the Python sidecar's POST /v1/reach (Phase 2, WP-2.2).
 *
 * Fail closed: a missing configuration, a refused token, a timeout, a malformed answer, or an engine
 * version this code does not expect all come back as `unknown` for every query. An answer of
 * `not_reachable` is only ever taken from a well-formed reply that names every query.
 */
import { z } from 'zod';

/** Must match ENGINE_VERSION in apps/ml-python/spectra_analysis/reach/project.py. */
export const REACH_ENGINE_VERSION = 'reach-1.1.0';

export type ReachStatus = 'reachable' | 'unknown' | 'not_reachable';

export interface ReachQuery {
  /** The finding's fingerprint: echoed back, so each answer meets its finding. */
  id: string;
  symbols: string[];
}

/** One hop of a call path: the file and line of a project function, or nulls for a library symbol. */
export interface ReachLocation {
  qualname: string;
  path: string | null;
  line: number | null;
}

export interface ReachAnswer {
  id: string;
  status: ReachStatus;
  path: string[];
  approximate: boolean;
  note: string;
  locations: ReachLocation[];
}

export interface ReachFile {
  path: string;
  content: string;
}

const ReplySchema = z.object({
  engine: z.string(),
  results: z.array(
    z.object({
      id: z.string(),
      status: z.enum(['reachable', 'unknown', 'not_reachable']),
      path: z.array(z.string()),
      approximate: z.boolean(),
      note: z.string(),
      locations: z
        .array(z.object({ qualname: z.string(), path: z.string().nullable(), line: z.number().int().nullable() }))
        .default([]),
    })
  ),
});

/** Why no answer was taken. The message is kept with each unknown finding, so it can be read later. */
export class ReachUnavailable extends Error {}

export function sidecarConfig(env: NodeJS.ProcessEnv = process.env): { url: string; token: string | null; timeoutMs: number } | null {
  if ((env.AI_PYTHON_ENABLED ?? 'false') !== 'true') return null;
  const url = (env.AI_PYTHON_URL ?? '').replace(/\/+$/, '');
  if (!url) return null;
  const timeoutMs = Number(env.AI_REACH_TIMEOUT_MS ?? 60_000);
  return { url, token: env.AI_PYTHON_TOKEN ?? null, timeoutMs: Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : 60_000 };
}

/** Ask the sidecar. Throws ReachUnavailable for anything that is not a usable answer. */
export async function callReach(files: readonly ReachFile[], queries: readonly ReachQuery[], env: NodeJS.ProcessEnv = process.env): Promise<ReachAnswer[]> {
  const config = sidecarConfig(env);
  if (!config) throw new ReachUnavailable('the reachability service is not configured (AI_PYTHON_ENABLED, AI_PYTHON_URL)');
  let res: Response;
  try {
    res = await fetch(`${config.url}/v1/reach`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(config.token ? { authorization: `Bearer ${config.token}` } : {}) },
      body: JSON.stringify({ files, queries: queries.map((q) => ({ id: q.id, symbols: q.symbols })) }),
      signal: AbortSignal.timeout(config.timeoutMs),
    });
  } catch (error) {
    throw new ReachUnavailable(`the reachability service did not answer: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!res.ok) throw new ReachUnavailable(`the reachability service answered ${res.status}`);

  let body: z.infer<typeof ReplySchema>;
  try {
    body = ReplySchema.parse(await res.json());
  } catch {
    throw new ReachUnavailable('the reachability service sent an answer this build does not read');
  }
  if (body.engine !== REACH_ENGINE_VERSION) {
    throw new ReachUnavailable(`the reachability service runs ${body.engine}, this build expects ${REACH_ENGINE_VERSION}`);
  }
  const answered = new Map(body.results.map((r) => [r.id, r]));
  return queries.map((q): ReachAnswer => {
    const r = answered.get(q.id);
    if (!r) return { id: q.id, status: 'unknown', path: [], approximate: false, note: 'the reachability service gave no answer for this finding', locations: [] };
    return { id: q.id, status: r.status, path: r.path, approximate: r.approximate, note: r.note, locations: r.locations };
  });
}

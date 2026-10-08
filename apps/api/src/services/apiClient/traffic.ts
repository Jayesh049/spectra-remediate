/**
 * Every send is traffic too (7 October 2026).
 *
 * The exchange goes through the same engine the proxy feeds, as source `probe` and flagged as SPECTRA's
 * own test traffic: the engine redacts it, summarises it (no bodies reach traffic_events), puts the
 * endpoint on the map, tells Live, and runs the passive analyzers. The flag keeps it from ever counting
 * as an outside hit, so nothing a tester sends raises a finding's exposure or risk. Recording never
 * fails a send: when the engine cannot take it, the run is kept without a traffic event id.
 */
import { withTenant } from '../../db/client';
import { engineFor } from '../../traffic/engine';
import type { RawExchange, RawHeaders } from '../../traffic/normalizer';
import { MASKED, maskSecretBytes, maskSecrets, secretForms } from './history';
import type { BodyCapture, SendResult, SentRequest } from './send';
import type { KeyValue } from './types';

/** The same slice the proxy keeps for analysis. */
const CAPTURE_BYTES = 256 * 1024;

function bodyBuffer(body: BodyCapture): Buffer | undefined {
  if (body.kind === 'text' && body.text !== undefined) return Buffer.from(body.text, 'utf8').subarray(0, CAPTURE_BYTES);
  if (body.kind === 'base64' && body.base64) return Buffer.from(body.base64, 'base64').subarray(0, CAPTURE_BYTES);
  return undefined;
}

function rawHeaders(list: readonly KeyValue[]): RawHeaders {
  const out: RawHeaders = {};
  for (const { key, value } of list) {
    const name = key.toLowerCase();
    const existing = out[name];
    if (existing === undefined) out[name] = value;
    else out[name] = Array.isArray(existing) ? [...existing, value] : [existing, value];
  }
  return out;
}

/**
 * What the engine sees of a send. Secret values are taken out first: the engine keeps the path as
 * written (traffic_events, the endpoint map, Live), so a secret used in a path segment would otherwise
 * be stored in clear there. In an address the placeholder is the word "masked", which needs no escaping.
 */
export function toRawExchange(result: SendResult, observedAt: string, secretValues: readonly string[] = []): RawExchange {
  const forms = secretForms(secretValues);
  const url = forms.length ? maskSecrets(result.finalUrl, forms).split(MASKED).join('masked') : result.finalUrl;
  const headers = (list: readonly KeyValue[]) => (forms.length ? list.map((h) => ({ key: h.key, value: maskSecrets(h.value, forms) })) : list);
  const body = (capture: BodyCapture) => {
    const bytes = bodyBuffer(capture);
    return bytes && forms.length ? maskSecretBytes(bytes, forms) : bytes;
  };
  // The request the answer belongs to: after a 303 a POST went on as a GET without its body, and the
  // endpoint called is the last hop's method and address, not the first hop's method at the last address.
  const dropped = result.finalHasBody === false;
  const sentHeaders = dropped ? result.sent.headers.filter((h) => !['content-type', 'content-length'].includes(h.key.toLowerCase())) : result.sent.headers;
  return {
    source: 'probe',
    observedAt,
    method: result.finalMethod ?? result.sent.method,
    url,
    headers: rawHeaders(headers(sentHeaders)),
    body: dropped ? undefined : body(result.sent.body),
    bodyBytes: dropped ? 0 : result.sent.body.bytes,
    testTraffic: true,
    response: {
      statusCode: result.status,
      headers: rawHeaders(headers(result.headers)),
      body: body(result.body),
      bodyBytes: result.body.bytes,
      durationMs: result.timing.totalMs,
    },
  };
}

/** Hand the send to the traffic engine inside a short tenant transaction. Returns the event id, or null when it could not be recorded. */
export async function recordAsTraffic(input: { tenantId: string; userId: string; projectId: string; result: SendResult; observedAt: string; secretValues?: readonly string[] }): Promise<string | null> {
  try {
    return await withTenant(input.tenantId, input.userId, async () => {
      const engine = await engineFor(input.tenantId, input.projectId);
      const observed = await engine.observeRaw(toRawExchange(input.result, input.observedAt, input.secretValues));
      await engine.flush();
      return observed.event.id;
    });
  } catch {
    return null;
  }
}

/**
 * A send that reached the target but got no answer in time is traffic too, with no response, as the Live
 * observer proxy records an upstream timeout. A refused send (nothing went out) and a connection that
 * never opened are not traffic.
 */
export async function recordUnansweredAsTraffic(input: { tenantId: string; userId: string; projectId: string; sent: SentRequest; observedAt: string; secretValues?: readonly string[] }): Promise<string | null> {
  const forms = secretForms(input.secretValues ?? []);
  const url = forms.length ? maskSecrets(input.sent.url, forms).split(MASKED).join('masked') : input.sent.url;
  const headers = forms.length ? input.sent.headers.map((h) => ({ key: h.key, value: maskSecrets(h.value, forms) })) : input.sent.headers;
  const bytes = bodyBuffer(input.sent.body);
  const raw: RawExchange = {
    source: 'probe',
    observedAt: input.observedAt,
    method: input.sent.method,
    url,
    headers: rawHeaders(headers),
    body: bytes && forms.length ? maskSecretBytes(bytes, forms) : bytes,
    bodyBytes: input.sent.body.bytes,
    testTraffic: true,
  };
  try {
    return await withTenant(input.tenantId, input.userId, async () => {
      const engine = await engineFor(input.tenantId, input.projectId);
      const observed = await engine.observeRaw(raw);
      await engine.flush();
      return observed.event.id;
    });
  } catch {
    return null;
  }
}

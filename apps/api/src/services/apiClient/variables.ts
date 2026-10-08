/**
 * {{variables}} (7 October 2026).
 *
 * A request may name a variable anywhere a value goes: the address, a query row, a header, a text
 * body, a form field, an auth field. Values come from four layers, the first that knows the name wins:
 *   1. secrets      values marked secret, sent from the browser for this one send and never stored;
 *   2. environment  the chosen environment's rows (a secret row with no value this time is unresolved,
 *                   never filled from a lower layer, never sent as a literal {{name}});
 *   3. collection   the collection's own rows;
 *   4. session      what SPECTRA knows, such as {{appUrl}} of a running copy.
 * A name no layer knows is reported, and the send is refused: a literal `{{x}}` never goes out.
 */
import type { AuthSpec, BodySpec, KeyValue, RequestSpec } from './types';

export interface EnvironmentVariable extends KeyValue {
  /** The value lives in the browser; the stored row carries the name and an empty value. */
  secret?: boolean;
}

export interface VariableLayers {
  secrets?: Record<string, string>;
  environment?: readonly EnvironmentVariable[];
  collection?: readonly KeyValue[];
  session?: Record<string, string>;
}

export const PLACEHOLDER = /\{\{\s*([A-Za-z_][\w.-]*)\s*\}\}/g;
const MAX_PASSES = 3;

export interface Lookup {
  get(name: string): string | undefined;
  /** True when the value came from the secrets layer: it is used as typed, never read again as a template. */
  isSecret(name: string): boolean;
  /** Values that came from the secrets layer, for masking in history. */
  secretValues: string[];
}

export function buildLookup(layers: VariableLayers): Lookup {
  const environment = new Map<string, EnvironmentVariable>();
  const switchedOff = new Set<string>();
  for (const row of layers.environment ?? []) {
    if (!row.key) continue;
    if (row.enabled === false) switchedOff.add(row.key);
    else if (!environment.has(row.key)) environment.set(row.key, row);
  }
  // A secret whose environment row is switched off is not used, exactly as a plain row that is off.
  const secrets: Record<string, string> = {};
  for (const [name, value] of Object.entries(layers.secrets ?? {})) if (!switchedOff.has(name) || environment.has(name)) secrets[name] = value;
  const collection = new Map<string, string>();
  for (const row of layers.collection ?? []) if (row.enabled !== false && row.key && !collection.has(row.key)) collection.set(row.key, row.value);
  const session = layers.session ?? {};
  const has = (o: Record<string, string>, k: string) => Object.prototype.hasOwnProperty.call(o, k);
  return {
    get(name) {
      if (has(secrets, name)) return secrets[name];
      const env = environment.get(name);
      if (env) return env.secret ? undefined : env.value;
      if (collection.has(name)) return collection.get(name);
      if (has(session, name)) return session[name];
      return undefined;
    },
    isSecret: (name) => has(secrets, name),
    secretValues: Object.values(secrets).filter((v) => typeof v === 'string' && v.length > 0),
  };
}

/** The variable names a piece of text names, each once, in order. */
export function placeholdersIn(text: string): string[] {
  const names: string[] = [];
  for (const m of text.matchAll(PLACEHOLDER)) if (!names.includes(m[1])) names.push(m[1]);
  return names;
}

/**
 * Fill the variables in one piece of text. A plain value may itself name a variable, which is filled
 * in turn, a few levels deep; a secret value is used exactly as typed, so a secret that happens to
 * contain {{ }} is never read as a template (and never has another value spliced into it).
 */
export function resolveTemplate(text: string, lookup: Lookup): { text: string; unresolved: string[] } {
  const unresolved: string[] = [];
  // `chain` is the names being expanded on the way here: a name that refers back to itself (a={{b}},
  // b={{a}}) or a chain deeper than MAX_PASSES is unresolved, so a literal {{x}} never goes out.
  const expand = (input: string, depth: number, chain: readonly string[]): string =>
    input.replace(new RegExp(PLACEHOLDER.source, 'g'), (whole, name: string) => {
      const value = lookup.get(name);
      if (value === undefined || chain.includes(name) || (depth > MAX_PASSES && !lookup.isSecret(name))) {
        if (!unresolved.includes(name)) unresolved.push(name);
        return whole;
      }
      if (lookup.isSecret(name)) return value;
      return expand(value, depth + 1, [...chain, name]);
    });
  return { text: expand(text, 1, []), unresolved };
}

export interface ResolvedRequest {
  request: RequestSpec;
  unresolved: string[];
  secretValues: string[];
}

/** Every value of the request with its variables filled in, and the names nobody could fill. */
export function resolveRequest(spec: RequestSpec, layers: VariableLayers): ResolvedRequest {
  const lookup = buildLookup(layers);
  const missing = new Set<string>();
  const fill = (text: string): string => {
    const r = resolveTemplate(text, lookup);
    for (const name of r.unresolved) missing.add(name);
    return r.text;
  };
  const rows = <T extends KeyValue>(list: readonly T[]): T[] => list.map((row) => (row.enabled === false ? row : { ...row, key: fill(row.key), value: fill(row.value) }));

  let body: BodySpec = spec.body;
  switch (body.mode) {
    case 'raw':
      body = { ...body, text: fill(body.text) };
      break;
    case 'urlencoded':
      body = { ...body, fields: rows(body.fields) };
      break;
    case 'formdata':
      body = { ...body, fields: body.fields.map((f) => (f.enabled === false ? f : f.kind === 'file' ? { ...f, key: fill(f.key) } : { ...f, key: fill(f.key), value: fill(f.value) })) };
      break;
    default:
      break;
  }

  let auth: AuthSpec = spec.auth;
  switch (auth.type) {
    case 'bearer':
      auth = { type: 'bearer', token: fill(auth.token) };
      break;
    case 'basic':
      auth = { type: 'basic', username: fill(auth.username), password: fill(auth.password) };
      break;
    case 'apikey':
      auth = { type: 'apikey', key: fill(auth.key), value: fill(auth.value), in: auth.in };
      break;
    default:
      break;
  }

  const request: RequestSpec = { method: spec.method, url: fill(spec.url), query: rows(spec.query), headers: rows(spec.headers), body, auth };
  return { request, unresolved: [...missing], secretValues: lookup.secretValues };
}

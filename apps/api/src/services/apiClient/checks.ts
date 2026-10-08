/**
 * Checks on an answer, without scripts (7 October 2026).
 *
 * A saved request may carry checks in the same words a project's spectra.checks.json uses: status,
 * statusBelow, bodyContains, bodyExcludes, headersAbsent, headersPresent, plus jsonEquals for a value
 * at a path in a JSON answer. They are read strictly and judged by the one evaluator the runtime
 * checks use, so a check means the same thing here and in a fix's proof.
 */
import { evaluateExpect, type CheckOutcome, type ProjectCheck } from '../../verification/runtimeCheck';
import { ApiClientError } from './errors';
import { MASKED, isMaskedHeader } from './history';
import type { SendResult } from './send';

export type Expectation = ProjectCheck['expect'];

export interface RequestCheck {
  id: string;
  title: string;
  expect: Expectation;
}

const MAX_CHECKS = 50;
const ID = /^[\w.-]{1,64}$/;
const JSON_PATH = /^[\w$.[\]-]{0,200}$/;

function refuse(message: string): never {
  throw new ApiClientError(400, 'INVALID_CHECKS', message);
}

/** An HTTP header name, as RFC 9110 allows it: a check naming anything else could never be judged. */
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

function headerNames(names: string[], at: string): string[] {
  for (const name of names) if (!HEADER_NAME.test(name.trim())) refuse(`${at} names "${name}", which is not a header name.`);
  return names.map((n) => n.trim());
}

function strings(value: unknown, at: string, field: string): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((s) => typeof s !== 'string')) refuse(`${at} ${field} must be a list of text.`);
  // History keeps checks in PostgreSQL, which cannot hold a NUL: refused before anything is sent.
  if ((value as string[]).some((s) => s.includes('\u0000'))) refuse(`${at} ${field} contains a NUL character.`);
  return value as string[];
}

/** Read the checks a request carries. Anything malformed is refused whole, with the reason. */
export function parseChecks(value: unknown): RequestCheck[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) refuse('checks must be a list.');
  if (value.length > MAX_CHECKS) refuse(`checks has ${value.length} entries; at most ${MAX_CHECKS} are run.`);
  const ids = new Set<string>();
  return value.map((raw, i) => {
    const at = `check ${i + 1}`;
    if (!raw || typeof raw !== 'object') refuse(`${at} is not an object.`);
    const c = raw as Record<string, unknown>;
    const id = typeof c.id === 'string' && c.id.trim() ? c.id.trim() : `check-${i + 1}`;
    if (!ID.test(id)) refuse(`${at} needs an id of letters, digits, dots, dashes or underscores.`);
    if (ids.has(id)) refuse(`two checks share the id "${id}".`);
    ids.add(id);
    const expect = (c.expect ?? {}) as Record<string, unknown>;
    if (typeof expect !== 'object' || Array.isArray(expect)) refuse(`${at} (${id}) expect must be an object.`);

    const status = expect.status === undefined ? [] : Array.isArray(expect.status) ? expect.status : [expect.status];
    if (status.some((s) => typeof s !== 'number' || !Number.isInteger(s) || s < 100 || s > 599)) refuse(`${at} (${id}) expect.status must be HTTP status numbers.`);
    const below = expect.statusBelow;
    if (below !== undefined && (typeof below !== 'number' || !Number.isInteger(below) || below < 100 || below > 600)) refuse(`${at} (${id}) expect.statusBelow must be an HTTP status number.`);
    const contains = strings(expect.bodyContains, `${at} (${id})`, 'bodyContains');
    const excludes = strings(expect.bodyExcludes, `${at} (${id})`, 'bodyExcludes');
    const absent = headerNames(strings(expect.headersAbsent, `${at} (${id})`, 'headersAbsent'), `${at} (${id})`);
    const present = headerNames(strings(expect.headersPresent, `${at} (${id})`, 'headersPresent'), `${at} (${id})`);
    const jsonEquals: Array<{ path: string; value: unknown }> = [];
    if (expect.jsonEquals !== undefined) {
      if (!Array.isArray(expect.jsonEquals)) refuse(`${at} (${id}) jsonEquals must be a list of {path, value}.`);
      for (const entry of expect.jsonEquals) {
        if (!entry || typeof entry !== 'object' || typeof (entry as { path?: unknown }).path !== 'string') refuse(`${at} (${id}) jsonEquals entries need a path.`);
        const e = entry as { path: string; value?: unknown };
        if (!JSON_PATH.test(e.path)) refuse(`${at} (${id}) jsonEquals path "${e.path}" is not a path such as data.items[0].id.`);
        if (!('value' in e)) refuse(`${at} (${id}) jsonEquals at ${e.path} needs a value.`);
        if ((JSON.stringify(e.value) ?? '').includes('\\u0000')) refuse(`${at} (${id}) jsonEquals at ${e.path} contains a NUL character.`);
        jsonEquals.push({ path: e.path, value: e.value });
      }
    }
    if (!status.length && !contains.length && !excludes.length && !absent.length && !present.length && below === undefined && !jsonEquals.length) {
      refuse(`${at} (${id}) says nothing to check: give expect.status, statusBelow, bodyContains, bodyExcludes, headersAbsent, headersPresent or jsonEquals.`);
    }
    if (typeof c.title === 'string' && c.title.includes('\u0000')) refuse(`${at} (${id}) title contains a NUL character.`);
    const checked: Expectation = {
      ...(status.length ? { status: status as number[] } : {}),
      ...(below !== undefined ? { statusBelow: below as number } : {}),
      ...(contains.length ? { bodyContains: contains } : {}),
      ...(excludes.length ? { bodyExcludes: excludes } : {}),
      ...(absent.length ? { headersAbsent: absent } : {}),
      ...(present.length ? { headersPresent: present } : {}),
      ...(jsonEquals.length ? { jsonEquals } : {}),
    };
    // An untitled check keeps an empty title; it is named after what it checks when it is judged, so an
    // edit to the expectation never leaves an old name behind.
    return { id, title: typeof c.title === 'string' ? c.title.trim() : '', expect: checked };
  });
}

const QUOTE_MAX = 40;
function clip(text: string): string {
  return text.length > QUOTE_MAX ? `${text.slice(0, QUOTE_MAX)}...` : text;
}
function quoted(text: string): string {
  return JSON.stringify(clip(text));
}

/** A short title for a check, from its expectations: "Status is 200", "Body contains "ok"" and so on. */
export function describeExpect(expect: Expectation): string {
  const parts: string[] = [];
  if (expect.status?.length) parts.push(`Status is ${expect.status.join(' or ')}`);
  if (expect.statusBelow !== undefined) parts.push(`Status below ${expect.statusBelow}`);
  for (const t of expect.bodyContains ?? []) parts.push(`Body contains ${quoted(t)}`);
  for (const t of expect.bodyExcludes ?? []) parts.push(`Body does not contain ${quoted(t)}`);
  for (const h of expect.headersAbsent ?? []) parts.push(`No ${h} header`);
  for (const h of expect.headersPresent ?? []) parts.push(`Has a ${h} header`);
  for (const j of expect.jsonEquals ?? []) parts.push(`JSON ${j.path || '$'} is ${clip(JSON.stringify(j.value) ?? 'null')}`);
  if (parts.length <= 2) return parts.join(', ');
  return `${parts.slice(0, 2).join(', ')} and ${parts.length - 2} more`;
}

function readsBody(expect: Expectation): boolean {
  return Boolean(expect.bodyContains?.length || expect.bodyExcludes?.length || expect.jsonEquals?.length);
}

/**
 * Judge every check against one answer. Wording follows the runtime checks. A check on a credential
 * header (Set-Cookie, Authorization, an API key) sees the header but not its value: a failed
 * headersAbsent quotes the value, and the detail is kept in history and in a collection run.
 */
export function evaluateChecks(checks: readonly RequestCheck[], result: SendResult): CheckOutcome[] {
  const headers = new Headers();
  for (const h of result.headers) {
    try {
      headers.append(h.key, isMaskedHeader(h.key) ? MASKED : h.value);
    } catch {
      /* a header name or value the standard refuses; the check cannot see it */
    }
  }
  const body = result.body.kind === 'text' ? (result.body.text ?? '') : '';
  let where: string;
  try {
    const u = new URL(result.finalUrl);
    where = `${result.sent.method} ${u.pathname}${u.search}`;
  } catch {
    where = `${result.sent.method} ${result.finalUrl}`;
  }
  return checks.map((check) => {
    const reasons = evaluateExpect(check.expect, { status: result.status, headers, body });
    if (result.body.kind === 'base64' && readsBody(check.expect)) reasons.push('the answer is binary, so its body cannot be read as text');
    // Checks saved before 8 October 2026 carry their id as the title when none was given.
    const title = check.title && check.title !== check.id ? check.title : describeExpect(check.expect);
    return reasons.length
      ? { id: check.id, title, kind: 'behaviour' as const, status: 'failed' as const, detail: `${where}: ${reasons.join('; ')}.` }
      : { id: check.id, title, kind: 'behaviour' as const, status: 'passed' as const, detail: `${where}: answered as expected.` };
  });
}

/**
 * The choices a person can make for a fix that needs one (5 Oct 2026): which origins CORS may
 * allow, what Content-Security-Policy to send. Only these names are taken, each a short line of text;
 * anything else is refused with the reason rather than passed to a fix.
 */
import { WorkflowError } from './errors';

export const FIX_OPTIONS = {
  corsOrigins: 'The origins that may call the application, separated by commas: https://app.example.org',
  csp: 'The Content-Security-Policy to send.',
  hsts: 'The Strict-Transport-Security value, such as max-age=31536000.',
  frameOptions: 'X-Frame-Options: DENY or SAMEORIGIN.',
  referrerPolicy: 'The Referrer-Policy value.',
  permissionsPolicy: 'The Permissions-Policy value.',
  errorPage: 'The page customErrors sends callers to, such as ~/Error.html.',
} as const;

const MAX = 1000;

export function readFixOptions(value: unknown): Record<string, string> | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'object' || Array.isArray(value)) throw new WorkflowError(400, 'INVALID_OPTIONS', 'options must be an object of named choices.');
  const out: Record<string, string> = {};
  for (const [name, choice] of Object.entries(value as Record<string, unknown>)) {
    if (!(name in FIX_OPTIONS)) throw new WorkflowError(400, 'INVALID_OPTIONS', `Unknown choice "${name}". Known: ${Object.keys(FIX_OPTIONS).join(', ')}.`);
    if (choice === undefined || choice === null || choice === '') continue;
    if (typeof choice !== 'string') throw new WorkflowError(400, 'INVALID_OPTIONS', `${name} must be text.`);
    if (choice.length > MAX || /[\r\n<>]/.test(choice)) throw new WorkflowError(400, 'INVALID_OPTIONS', `${name} must be one line of at most ${MAX} characters, without < or >.`);
    out[name] = choice.trim();
  }
  return Object.keys(out).length ? out : undefined;
}

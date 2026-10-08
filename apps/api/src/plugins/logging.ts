/**
 * Logging baseline (Phase 0, WP-0.9).
 *
 * One JSON line per request, carrying the request id, the tenant, the user and the module, so a
 * question like "what happened to this tenant at 11:02" has an answer. Authorization headers,
 * cookies, tokens and passwords are redacted, and source code is never logged.
 */
import type { FastifyReply, FastifyRequest } from 'fastify';

const REDACT = [
  'req.headers.authorization',
  'req.headers.cookie',
  'req.headers["x-api-key"]',
  'req.body.password',
  'req.body.token',
  'req.body.ownerPassword',
  'res.headers["set-cookie"]',
  'token',
  '*.password',
  '*.password_hash',
  '*.token_hash',
];

export function loggerOptions() {
  return {
    level: process.env.LOG_LEVEL || 'info',
    redact: { paths: REDACT, censor: '[redacted]' },
    // The body can hold source code, so only its shape is ever logged.
    serializers: {
      req(req: FastifyRequest) {
        return { method: req.method, url: redactQueryToken(req.url), id: req.id };
      },
    },
  };
}

/** A token in a query string (the Live stream passes the session token there, as EventSource cannot send a header) never reaches the log. */
export function redactQueryToken(url: string): string {
  return url.replace(/([?&](?:token|access_token)=)[^&#]*/gi, '$1[redacted]');
}

export function moduleOf(url: string): string {
  const first = url.split('?')[0].split('/').filter(Boolean)[0] ?? 'root';
  return first;
}

export function requestLogFields(req: FastifyRequest, reply: FastifyReply) {
  const user = req.user as { id?: string; tenantId?: string; role?: string } | undefined;
  return {
    requestId: req.id,
    module: moduleOf(req.url),
    method: req.method,
    route: (req.routeOptions?.url as string | undefined) ?? redactQueryToken(req.url),
    status: reply.statusCode,
    durationMs: Math.round(reply.elapsedTime),
    tenantId: user?.tenantId ?? null,
    userId: user?.id ?? null,
    role: user?.role ?? null,
  };
}

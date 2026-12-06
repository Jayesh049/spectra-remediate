/**
 * Phase 3 OTLP-style HTTP telemetry ingest.
 * Authenticated by ingest key (no session): Authorization Bearer sk_ingest_... or X-Ingest-Key.
 * Encapsulated plugin: buffer JSON parser + gzip bounds (WP-A5.1 ingest_limits).
 */
import type { FastifyInstance } from 'fastify';
import {
  extractIngestKey,
  ingestEvents,
  IngestAuthError,
  type RawIngestEvent,
} from '../services/traffic/ingest';
import {
  decodeIngestRawBody,
  INGEST_MAX_COMPRESSED_BYTES,
  IngestPayloadCorruptError,
  IngestPayloadTooLargeError,
} from '../services/traffic/ingestLimits';
import { IngestRateLimitedError } from '../services/traffic/ingestEps';

function asRawBuffer(body: unknown): Buffer {
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof Uint8Array) return Buffer.from(body);
  if (typeof body === 'string') return Buffer.from(body);
  return Buffer.from(JSON.stringify(body ?? {}));
}

export async function registerIngestRoutes(app: FastifyInstance) {
  await app.register(async (scope) => {
    scope.addContentTypeParser(
      'application/json',
      { parseAs: 'buffer', bodyLimit: INGEST_MAX_COMPRESSED_BYTES },
      (_req, body, done) => {
        done(null, body);
      },
    );

    scope.post(
      '/ingest/v1/events',
      {
        config: { noTenantScope: true },
        bodyLimit: INGEST_MAX_COMPRESSED_BYTES,
      },
      async (req, reply) => {
        const headers = req.headers as Record<string, unknown>;
        const rawKey = extractIngestKey(headers);
        if (!rawKey) {
          return reply
            .code(401)
            .send({ error: 'Missing ingest key (Authorization Bearer sk_ingest_... or X-Ingest-Key)' });
        }

        let decoded: Buffer;
        try {
          decoded = decodeIngestRawBody(asRawBuffer(req.body), req.headers['content-encoding']);
        } catch (e) {
          if (e instanceof IngestPayloadTooLargeError) {
            return reply.code(413).send({ error: e.message, code: e.code });
          }
          if (e instanceof IngestPayloadCorruptError) {
            return reply.code(400).send({ error: e.message, code: e.code });
          }
          throw e;
        }

        let body: { events?: RawIngestEvent[]; projectId?: string; raiseAlerts?: boolean };
        try {
          body = JSON.parse(decoded.toString('utf8')) as typeof body;
        } catch {
          return reply.code(400).send({ error: 'invalid JSON body' });
        }

        if (!Array.isArray(body.events)) {
          return reply.code(400).send({ error: 'events array required' });
        }
        if (body.events.length > 5_000) {
          return reply.code(413).send({ error: 'batch too large (max 5000 events)' });
        }

        try {
          const result = await ingestEvents({
            rawKey,
            events: body.events,
            projectId: body.projectId ?? null,
            raiseAlerts: body.raiseAlerts,
          });
          return {
            accepted: result.accepted,
            stripped: result.stripped,
            alertsRaised: result.alertsRaised,
          };
        } catch (e) {
          if (e instanceof IngestAuthError) {
            return reply.code(401).send({ error: e.message });
          }
          if (e instanceof IngestRateLimitedError) {
            return reply.code(429).send({ error: e.message, code: e.code });
          }
          throw e;
        }
      },
    );
  });
}

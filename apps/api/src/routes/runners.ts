/**
 * Hybrid runner poll contract (Phase 7 stub).
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { withoutTenant, withTenant } from '../db/client';
import {
  buildPollEnvelope,
  resolveRunnerFromBearer,
  touchRunnerLastSeen,
} from '../services/enterprise/runnerPoll';

async function runnerAuth(req: FastifyRequest, reply: FastifyReply) {
  const header = req.headers.authorization ?? '';
  const bearer = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  const auth = await withoutTenant(null, () => resolveRunnerFromBearer(bearer));
  if (!auth) {
    reply.code(401).send({ error: 'Unauthorized' });
    return null;
  }
  return auth;
}

export async function registerRunnerRoutes(app: FastifyInstance) {
  app.get('/runners/v1/jobs', { config: { noTenantScope: true } }, async (req, reply) => {
    const auth = await runnerAuth(req, reply);
    if (!auth) return;
    await withTenant(auth.tenantId, null, async () => {
      await touchRunnerLastSeen(auth.tenantId, auth.runnerId);
    });
    return buildPollEnvelope();
  });

  app.post('/runners/v1/findings', { config: { noTenantScope: true } }, async (req, reply) => {
    const auth = await runnerAuth(req, reply);
    if (!auth) return;
    await withTenant(auth.tenantId, null, async () => {
      await touchRunnerLastSeen(auth.tenantId, auth.runnerId);
    });
    const body = (req.body ?? {}) as {
      findings?: unknown;
      imageDigest?: string;
      imageSignature?: string;
    };
    const { assertFindingsOnlyPayload } = await import('../services/enterprise/runnerPoll');
    const shape = assertFindingsOnlyPayload(body);
    if (!shape.ok) {
      return reply.code(400).send({ error: 'findings-only contract', code: shape.code });
    }
    // Optional T-P7-RUN-01: when a digest is declared, signature must verify (fixture cosign).
    if (body.imageDigest) {
      const { verifyCosignFixture } = await import('../services/enterprise/cosignFixture');
      const v = verifyCosignFixture({ digest: body.imageDigest, signature: body.imageSignature });
      if (!v.ok) {
        return reply.code(400).send({ error: 'image signature refused', code: v.code });
      }
    }
    return {
      ok: true,
      stub: true,
      contractVersion: 'spectra-hybrid-v1',
      acceptedBytes: JSON.stringify(body).length,
      note: 'Findings-only upload stub — normalize server-side in a later batch.',
    };
  });
}
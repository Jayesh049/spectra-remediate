/**
 * SCIM 2.0 Users surface (Phase 7): token-auth, list, full PATCH, DELETE kill path.
 */
import { createHash } from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { q, q1, withTenant, withoutTenant } from '../db/client';
import {
  applyScimActiveFalse,
  applyScimPatch,
  persistScimUserPatch,
  scimDictToDbPatch,
  type ScimPatchOp,
} from '../services/scim/applyPatch';

async function scimTenantFromBearer(req: FastifyRequest, reply: FastifyReply): Promise<{ tenantId: string } | null> {
  const header = req.headers.authorization ?? '';
  const bearer = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  if (!bearer) {
    reply.code(401).send({ schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'], detail: 'Unauthorized', status: '401' });
    return null;
  }
  const tokenHash = createHash('sha256').update(bearer).digest('hex');
  const row = await withoutTenant(null, async () =>
    q1<{ tenant_id: string }>('SELECT tenant_id FROM lookup_scim_token($1)', [tokenHash]),
  );
  if (!row) {
    reply.code(401).send({ schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'], detail: 'Unauthorized', status: '401' });
    return null;
  }
  return { tenantId: row.tenant_id };
}

function userToDict(u: { id: string; email: string; name: string; role: string }) {
  return {
    active: true,
    userName: u.email,
    displayName: u.name,
    emails: [{ value: u.email, type: 'work', primary: true }],
    roles: [{ value: u.role }],
  };
}

function scimUser(u: { id: string; email: string; name: string; role: string }, active = true) {
  return {
    schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
    id: u.id,
    userName: u.email,
    displayName: u.name,
    active,
    roles: [{ value: u.role }],
    meta: { resourceType: 'User' },
  };
}

async function loadUser(tenantId: string, id: string) {
  return withTenant(tenantId, null, async () =>
    q1<{ id: string; email: string; name: string; role: string }>(
      `SELECT id, email, name, role FROM users WHERE tenant_id = $1 AND id = $2`,
      [tenantId, id],
    ),
  );
}

export async function registerScimRoutes(app: FastifyInstance) {
  app.get('/scim/v2/Users', { config: { noTenantScope: true } }, async (req, reply) => {
    const auth = await scimTenantFromBearer(req, reply);
    if (!auth) return;
    const users = await withTenant(auth.tenantId, null, async () =>
      q<{ id: string; email: string; name: string; role: string }>(
        `SELECT id, email, name, role FROM users WHERE tenant_id = $1 ORDER BY created_at ASC LIMIT 200`,
        [auth.tenantId],
      ),
    );
    return {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
      totalResults: users.length,
      Resources: users.map((u) => scimUser(u)),
    };
  });

  app.patch('/scim/v2/Users/:id', { config: { noTenantScope: true } }, async (req, reply) => {
    const auth = await scimTenantFromBearer(req, reply);
    if (!auth) return;
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as { Operations?: ScimPatchOp[] };

    const user = await loadUser(auth.tenantId, id);
    if (!user) {
      return reply.code(404).send({
        schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'],
        detail: 'User not found',
        status: '404',
      });
    }

    let patched: Record<string, unknown>;
    try {
      patched = applyScimPatch(userToDict(user), body.Operations ?? []);
    } catch (err) {
      return reply.code(400).send({
        schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'],
        detail: err instanceof Error ? err.message : String(err),
        status: '400',
      });
    }
    const dbPatch = scimDictToDbPatch(patched);
    await withTenant(auth.tenantId, null, () => persistScimUserPatch(auth.tenantId, id, dbPatch));

    const fresh = dbPatch.deactivated ? null : await loadUser(auth.tenantId, id);
    if (dbPatch.deactivated) {
      return scimUser(user, false);
    }
    return scimUser(fresh ?? user, true);
  });

  app.delete('/scim/v2/Users/:id', { config: { noTenantScope: true } }, async (req, reply) => {
    const auth = await scimTenantFromBearer(req, reply);
    if (!auth) return;
    const { id } = req.params as { id: string };
    const user = await loadUser(auth.tenantId, id);
    if (!user) {
      return reply.code(404).send({
        schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'],
        detail: 'User not found',
        status: '404',
      });
    }
    await withTenant(auth.tenantId, null, () => applyScimActiveFalse(auth.tenantId, id));
    return reply.code(204).send();
  });
}
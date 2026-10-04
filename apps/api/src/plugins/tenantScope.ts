/**
 * One transaction per request, with the tenant set before the first query (Phase 0, WP-0.5).
 *
 * Every route handler runs inside `withTenant`, so a handler cannot forget to filter by tenant: the
 * database only shows it rows that belong to the signed-in tenant, and a query that tries to reach
 * further simply finds nothing. Routes that run before sign-in (the login route, webhooks) get no
 * scope and open their own.
 */
import type { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import { withTenant } from '../db/pg';
import { can, type Capability } from './roles';

declare module 'fastify' {
  interface FastifyContextConfig {
    /** Set on a route that must run outside the per-request tenant transaction. */
    noTenantScope?: boolean;
  }
  interface FastifyInstance {
    authorize: (capability: Capability) => (req: FastifyRequest, reply: FastifyReply) => Promise<void>;
  }
}

export function registerTenantScope(app: FastifyInstance) {
  app.decorate('authorize', (capability: Capability) => async (req: FastifyRequest, reply: FastifyReply) => {
    const user = req.user as { role?: string } | undefined;
    if (!user) return reply.code(401).send({ error: 'Unauthorized' });
    if (!can(user.role, capability)) {
      return reply.code(403).send({ error: 'Forbidden', detail: `role ${user.role} cannot ${capability}` });
    }
  });

  app.addHook('onRoute', (route) => {
    if (route.config?.noTenantScope) return;
    const handler = route.handler as unknown as (this: FastifyInstance, req: FastifyRequest, reply: FastifyReply) => unknown;
    if (typeof handler !== 'function') return;

    route.handler = function (this: FastifyInstance, req: FastifyRequest, reply: FastifyReply) {
      const user = req.user as { id?: string; tenantId?: string } | undefined;
      if (!user?.tenantId) return handler.call(this, req, reply);
      return withTenant(user.tenantId, user.id ?? null, async () => handler.call(this, req, reply));
    } as typeof route.handler;
  });
}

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

    route.handler = async function (this: FastifyInstance, req: FastifyRequest, reply: FastifyReply) {
      const user = req.user as { id?: string; tenantId?: string } | undefined;
      if (!user?.tenantId) return handler.call(this, req, reply);
      const answer = holdUntilCommitted(reply);
      let result: unknown;
      try {
        result = await withTenant(user.tenantId, user.id ?? null, async () => handler.call(this, req, reply));
      } catch (error) {
        // The work was rolled back, so an answer the handler had already given would be untrue.
        answer.drop();
        throw error;
      }
      return answer.release(result);
    } as typeof route.handler;
  });
}

/**
 * A handler that calls `reply.send()` inside the transaction would otherwise answer before COMMIT,
 * and a caller who asks again straight away could be told that what it just created does not exist
 * (5 Oct 2026: an upload answered 201, the next request got 404). The answer is held and sent once
 * the transaction has committed. The first answer wins, as it does in Fastify itself.
 *
 * A Fastify reply is thenable: awaiting it, or returning it from an async handler, waits until the
 * response has been written. While the answer is held that would wait forever, because the response
 * is written only after the commit and the commit only happens once the handler returns. So while
 * the answer is held, waiting on the reply resolves at once.
 */
function holdUntilCommitted(reply: FastifyReply) {
  const send = reply.send;
  const thenable = reply as unknown as { then?: (fulfilled?: () => void) => void };
  let held: { payload: unknown } | null = null;
  reply.send = function (payload?: unknown) {
    held ??= { payload };
    return reply;
  } as FastifyReply['send'];
  thenable.then = (fulfilled) => fulfilled?.();
  const restore = () => {
    reply.send = send;
    delete thenable.then;
  };
  return {
    drop() {
      restore();
    },
    release(result: unknown) {
      restore();
      if (!held) return result;
      send.call(reply, held.payload);
      return reply;
    },
  };
}

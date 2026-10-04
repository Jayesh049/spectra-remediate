/**
 * Cloudflare Worker entry (deferred deploy).
 * Binding plan: IP_SCORE Durable Object, BLOCKLIST KV, AUDIT Queue.
 */
export default {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/shield/health') {
      return Response.json({
        ok: true,
        deferred: true,
        pricing: 'free',
        note: 'Deploy with wrangler when Remediate is proven. See engine.ts + TC-SHIELD-001.',
      });
    }
    return new Response('Shield worker placeholder — enable DNS/CNAME onboarding later.', {
      status: 501,
    });
  },
};

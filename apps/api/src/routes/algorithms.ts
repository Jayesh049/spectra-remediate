/**
 * The algorithm programme's own routes (P2, 22 October 2026).
 *
 * The sanitizer ledger: what the Python plane inferred for a project, and an owner's or admin's
 * decision on each entry. A confirmed entry acts from the project's next scan; a rejected one never
 * acts. The verdict suggestion a finding carries, and the Disagree button. Every route runs inside
 * the per-request tenant transaction.
 */
import type { FastifyInstance } from 'fastify';
import { writeAudit } from '../services/audit';
import { decideEntry, listLedger } from '../services/algorithms/ledger';
import { algorithmEnabled } from '../services/algorithms/settings';
import { currentSuggestion, disagreeWithSuggestion } from '../services/algorithms/verdicts/capture';
import { getFinding } from '../services/scan/store';

const DECISIONS = new Set(['inferred', 'confirmed', 'rejected']);

export async function registerAlgorithmRoutes(app: FastifyInstance) {
  /** The ledger of one project, current entries first. Empty when the flag is off. */
  app.get('/security/sanitizers', { preHandler: [app.authenticate] }, async (req, reply) => {
    const { projectId } = req.query as { projectId?: string };
    if (!projectId) return reply.code(400).send({ error: 'projectId is required' });
    return { enabled: algorithmEnabled('cleanse-infer'), entries: algorithmEnabled('cleanse-infer') ? await listLedger(req.user.tenantId, projectId) : [] };
  });

  /** Confirm, reject, or set an entry back to inferred. Owners and admins only: it changes every later scan. */
  app.put('/security/sanitizers/:id', { preHandler: [app.authenticate, app.authorize('tenant.manage')] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const { status } = (req.body ?? {}) as { status?: string };
    if (!status || !DECISIONS.has(status)) return reply.code(400).send({ error: 'status must be confirmed, rejected or inferred' });
    const entry = await decideEntry({ tenantId: req.user.tenantId, id, status: status as 'inferred' | 'confirmed' | 'rejected', userId: req.user.id, role: req.user.role });
    if (!entry) return reply.code(404).send({ error: 'Not found' });
    await writeAudit({
      tenantId: req.user.tenantId,
      actorUserId: req.user.id,
      action: `sanitizer.${status}`,
      resourceType: 'sanitizer',
      resourceId: id,
      metadata: { name: entry.name, path: entry.path, line: entry.lineStart, classes: Object.keys(entry.classes), role: req.user.role },
    });
    return { entry };
  });

  /** The one remembered decision this finding matches, fetched when the drawer opens. */
  app.get('/security/findings/:id/suggestion', { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const finding = await getFinding(req.user.tenantId, id);
    if (!finding) return reply.code(404).send({ error: 'Not found' });
    if (!algorithmEnabled('verdict-memory')) return { enabled: false, suggestion: null };
    return { enabled: true, suggestion: await currentSuggestion(req.user.tenantId, id) };
  });

  /** The suggestion is wrong for this shape: a counter-signature, and nothing of that shape is suggested again in the project. */
  app.post('/security/findings/:id/suggestion/disagree', { preHandler: [app.authenticate, app.authorize('finding.write')] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const finding = await getFinding(req.user.tenantId, id);
    if (!finding) return reply.code(404).send({ error: 'Not found' });
    if (!algorithmEnabled('verdict-memory')) return reply.code(409).send({ error: 'Verdict memory is off for this installation (ALG_VERDICT_MEMORY_ENABLED)' });
    const result = await disagreeWithSuggestion({ tenantId: req.user.tenantId, projectId: finding.projectId, findingId: id, userId: req.user.id, role: req.user.role });
    if (!result.ok) return reply.code(409).send({ error: 'This finding carries no suggestion' });
    return result;
  });
}

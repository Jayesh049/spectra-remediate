/**
 * What the finding page shows beyond the finding row itself (Phase 13, section 22).
 *
 * The row already carries WHERE, WHY, WHAT CAN HAPPEN, the evidence and the latest proposal. This
 * joins the rest: every verification and proposal from their own tables, the runtime endpoint the
 * finding is pinned to, and the last few exchanges seen on that endpoint. Requests are the redacted
 * shapes the traffic engine stored; nothing here reads a header value, a cookie or a body.
 */
import { listRemediationProposals, listVerifications } from '../../security-core/findingState';
import type { Endpoint, Remediation, VerificationResult } from '../../security-core/models';
import { listTraffic, loadEndpoints } from '../../traffic/eventStore';
import type { StoredFinding } from './store';

export interface RequestSummary {
  id: string;
  observedAt: string;
  source: string;
  method: string;
  path: string;
  routeTemplate?: string;
  status: number | null;
  durationMs: number | null;
  contentType: string | null;
  bodyKind: string;
  parameters: Array<{ name: string; location: string; valueKind: string }>;
  authentication: { scheme: string; authenticated: boolean | 'unknown' };
}

export interface FindingDetail {
  verifications: VerificationResult[];
  proposals: Remediation[];
  endpoint: Endpoint | null;
  requests: RequestSummary[];
}

const MAX_REQUESTS = 10;
const TRAFFIC_WINDOW = 300;

export async function findingDetail(tenantId: string, finding: StoredFinding): Promise<FindingDetail> {
  // One tenant client, one query at a time: the request runs inside a single transaction.
  const verifications = await listVerifications(tenantId, finding.id);
  const proposals = await listRemediationProposals(tenantId, finding.id);
  const endpoint = await endpointFor(tenantId, finding);
  const requests = endpoint ? await requestsOn(tenantId, finding.projectId, endpoint.id) : [];
  return {
    verifications: verifications.length ? verifications : fromRow(finding),
    proposals,
    endpoint,
    requests,
  };
}

/** The endpoint the finding names: by id when the engine pinned one, else by method and route. */
async function endpointFor(tenantId: string, finding: StoredFinding): Promise<Endpoint | null> {
  const declared = (finding.where as { endpoint?: { method?: string; routeTemplate?: string } }).endpoint;
  if (!finding.endpointId && !declared?.routeTemplate) return null;
  const endpoints = await loadEndpoints(tenantId, finding.projectId).catch(() => [] as Endpoint[]);
  if (!endpoints.length) return null;
  if (finding.endpointId) {
    const byId = endpoints.find((e) => e.id === finding.endpointId);
    if (byId) return byId;
  }
  if (!declared?.routeTemplate) return null;
  const route = normaliseRoute(declared.routeTemplate);
  const method = (declared.method ?? '').toUpperCase();
  return endpoints.find((e) => normaliseRoute(e.routeTemplate) === route && (!method || e.method === method)) ?? null;
}

function normaliseRoute(template: string): string {
  return `/${template.replace(/^\/+/, '').replace(/\/+$/, '')}`.toLowerCase();
}

async function requestsOn(tenantId: string, projectId: string, endpointId: string): Promise<RequestSummary[]> {
  const events = await listTraffic(tenantId, projectId, TRAFFIC_WINDOW).catch(() => []);
  return events
    .filter((e) => e.endpointId === endpointId)
    .slice(0, MAX_REQUESTS)
    .map((e) => ({
      id: e.id,
      observedAt: e.request.observedAt,
      source: e.request.source,
      method: e.request.method,
      path: e.request.path,
      routeTemplate: e.request.routeTemplate,
      status: e.response?.statusCode ?? null,
      durationMs: e.response?.durationMs ?? null,
      contentType: e.request.contentType ?? null,
      bodyKind: e.request.body?.kind ?? 'none',
      parameters: (e.request.parameters ?? []).map((p) => ({ name: p.name, location: p.location, valueKind: p.valueKind })),
      authentication: { scheme: e.request.authentication?.scheme ?? 'unknown', authenticated: e.request.authentication?.authenticated ?? 'unknown' },
    }));
}

/** The copy kept on the finding row, for a finding verified before the table existed or outside it. */
function fromRow(finding: StoredFinding): VerificationResult[] {
  return Array.isArray(finding.verification)
    ? finding.verification.filter((v): v is VerificationResult => Boolean(v) && typeof v === 'object' && typeof (v as VerificationResult).kind === 'string')
    : [];
}

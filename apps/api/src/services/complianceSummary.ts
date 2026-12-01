/**
 * Tenant-scoped compliance evidence summary for reviewer / auditor inspection (WP-8).
 *
 * Queries only live database state inside the caller's RLS-enforced tenant transaction and joins
 * those counts to the documented SOC 2 (2017 TSC / 2022 PoF) and ISO/IEC 27001:2022 Annex A
 * evidence mapping in `docs/compliance/soc2-iso27001-mapping.md`.
 */
import { q1 } from '../db/pg';
import { verifyAudit } from './audit';

export const COMPLIANCE_DISCLAIMER = 'Evidence mapping for review. SPECTRA is not certified or audited.';

export interface ComplianceControlSummary {
  framework: 'SOC2' | 'ISO27001';
  controlId: string;
  title: string;
  evidenceKeys: string[];
  artifacts: string[];
}

export interface ComplianceSummary {
  disclaimer: string;
  generatedAt: string;
  auditChain: {
    ok: boolean;
    totalEntries: number;
    brokenEntries: number;
  };
  evidence: {
    users: number;
    activeApiTokens: number;
    revokedApiTokens: number;
    authorizedHosts: number;
    scansCompleted: number;
    dependenciesTracked: number;
    openFindings: number;
    findingDecisionsRecorded: number;
    remediationApprovedSessions: number;
    deliveriesVerified: number;
    pullRequestsOpened: number;
    pullRequestsMerged: number;
    pullRequestsMergedUnedited: number;
    refusedRequests: number;
  };
  controls: ComplianceControlSummary[];
}

async function countOf(sql: string, params: unknown[]): Promise<number> {
  const row = await q1<{ n: string }>(sql, params);
  return Number(row?.n ?? 0);
}

export async function buildComplianceSummary(tenantId: string): Promise<ComplianceSummary> {
  const nowIso = new Date().toISOString();

  // Execute sequentially inside the active per-request PostgreSQL tenant transaction.
  const chain = await verifyAudit(tenantId);
  const totalEntries = await countOf('SELECT count(*)::text AS n FROM audit_log WHERE tenant_id = $1', [tenantId]);
  const users = await countOf('SELECT count(*)::text AS n FROM users WHERE tenant_id = $1', [tenantId]);
  const activeApiTokens = await countOf(
    'SELECT count(*)::text AS n FROM api_tokens WHERE tenant_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $2)',
    [tenantId, nowIso]
  );
  const revokedApiTokens = await countOf(
    'SELECT count(*)::text AS n FROM api_tokens WHERE tenant_id = $1 AND revoked_at IS NOT NULL',
    [tenantId]
  );
  const authorizedHosts = await countOf('SELECT count(*)::text AS n FROM authorized_hosts WHERE tenant_id = $1', [tenantId]);
  const scansCompleted = await countOf(
    "SELECT count(*)::text AS n FROM scans WHERE tenant_id = $1 AND status = 'completed'",
    [tenantId]
  );
  const dependenciesTracked = await countOf('SELECT count(*)::text AS n FROM dependencies WHERE tenant_id = $1', [tenantId]);
  const openFindings = await countOf(
    "SELECT count(*)::text AS n FROM scan_findings WHERE tenant_id = $1 AND status IN ('open', 'confirmed')",
    [tenantId]
  );
  const findingDecisionsRecorded = await countOf(
    "SELECT count(*)::text AS n FROM scan_findings WHERE tenant_id = $1 AND status IN ('false_positive', 'accepted_risk', 'fixed')",
    [tenantId]
  );
  const remediationApprovedSessions = await countOf(
    'SELECT count(*)::text AS n FROM remediation_sessions WHERE tenant_id = $1 AND approved_at IS NOT NULL',
    [tenantId]
  );
  const deliveriesVerified = await countOf('SELECT count(*)::text AS n FROM fix_bundles WHERE tenant_id = $1', [tenantId]);
  const pullRequestsOpened = await countOf('SELECT count(*)::text AS n FROM fix_pull_requests WHERE tenant_id = $1', [tenantId]);
  const pullRequestsMerged = await countOf(
    "SELECT count(*)::text AS n FROM fix_pull_requests WHERE tenant_id = $1 AND state = 'merged'",
    [tenantId]
  );
  const pullRequestsMergedUnedited = await countOf(
    "SELECT count(*)::text AS n FROM fix_pull_requests WHERE tenant_id = $1 AND state = 'merged' AND accepted_without_edits = true",
    [tenantId]
  );
  const refusedRequests = await countOf(
    "SELECT count(*)::text AS n FROM request_runs WHERE tenant_id = $1 AND outcome = 'refused'",
    [tenantId]
  );

  const controls: ComplianceControlSummary[] = [
    {
      framework: 'SOC2',
      controlId: 'CC6.1',
      title: 'Logical Access Controls & Boundary Protection',
      evidenceKeys: ['users', 'activeApiTokens', 'authorizedHosts', 'dependenciesTracked', 'refusedRequests'],
      artifacts: ['apps/api/src/db/pg.ts', 'apps/api/src/plugins/auth.ts', 'apps/api/src/services/secrets/box.ts', 'GET /security/scans/:id/sbom'],
    },
    {
      framework: 'SOC2',
      controlId: 'CC6.2',
      title: 'User & Credential Registration / Revocation Lifecycle',
      evidenceKeys: ['users', 'activeApiTokens', 'revokedApiTokens', 'authorizedHosts'],
      artifacts: ['apps/api/src/plugins/auth.ts', 'apps/api/src/db/migrations/0003_auth.sql', 'apps/api/src/services/apiClient/targets.ts'],
    },
    {
      framework: 'SOC2',
      controlId: 'CC6.3',
      title: 'Role-Based Access, Least Privilege & Segregation of Duties',
      evidenceKeys: ['users', 'remediationApprovedSessions', 'pullRequestsOpened'],
      artifacts: ['apps/api/src/plugins/roles.ts', 'apps/api/src/services/github/pr.ts', 'apps/api/src/services/remediation/workflow.ts'],
    },
    {
      framework: 'SOC2',
      controlId: 'CC7.2',
      title: 'System Operations & Security Event Anomaly Monitoring',
      evidenceKeys: ['refusedRequests'],
      artifacts: ['apps/api/src/db/migrations/0001_tenancy.sql', 'apps/api/src/services/audit.ts', 'GET /audit/export'],
    },
    {
      framework: 'SOC2',
      controlId: 'CC8.1',
      title: 'Authorized, Tested & Approved Change Management',
      evidenceKeys: ['remediationApprovedSessions', 'deliveriesVerified', 'pullRequestsOpened', 'pullRequestsMerged', 'pullRequestsMergedUnedited', 'findingDecisionsRecorded'],
      artifacts: ['apps/api/src/services/remediation/workflow.ts', 'apps/api/src/services/remediation/fixProof.ts', 'apps/api/src/services/remediation/deliveryService.ts'],
    },
    {
      framework: 'ISO27001',
      controlId: 'A.5.15',
      title: 'Access control',
      evidenceKeys: ['users', 'activeApiTokens', 'revokedApiTokens'],
      artifacts: ['apps/api/src/plugins/roles.ts', 'apps/api/src/db/migrations/0001_tenancy.sql', 'apps/api/src/plugins/auth.ts'],
    },
    {
      framework: 'ISO27001',
      controlId: 'A.8.9',
      title: 'Configuration management',
      evidenceKeys: ['authorizedHosts', 'dependenciesTracked', 'scansCompleted'],
      artifacts: ['GET /security/rules', 'apps/api/src/services/scan/rules/config.ts', 'GET /security/scans/:id/sbom'],
    },
    {
      framework: 'ISO27001',
      controlId: 'A.8.25',
      title: 'Secure development life cycle',
      evidenceKeys: ['scansCompleted', 'dependenciesTracked', 'openFindings'],
      artifacts: ['apps/api/src/services/scan/pipeline.ts', 'apps/api/src/services/github/checks.ts', 'scripts/check-licences.mjs'],
    },
    {
      framework: 'ISO27001',
      controlId: 'A.8.28',
      title: 'Secure coding',
      evidenceKeys: ['scansCompleted', 'dependenciesTracked', 'openFindings', 'findingDecisionsRecorded'],
      artifacts: ['apps/api/src/services/scan/rules/', 'apps/api/src/services/scan/dependencies.ts', 'packages/fix-adapters/'],
    },
    {
      framework: 'ISO27001',
      controlId: 'A.8.32',
      title: 'Change management',
      evidenceKeys: ['remediationApprovedSessions', 'deliveriesVerified', 'pullRequestsOpened', 'pullRequestsMerged', 'pullRequestsMergedUnedited'],
      artifacts: ['apps/api/src/services/remediation/workflow.ts', 'apps/api/src/services/remediation/pullRequests.ts', 'docs/compliance/soc2-iso27001-mapping.md'],
    },
  ];

  return {
    disclaimer: COMPLIANCE_DISCLAIMER,
    generatedAt: nowIso,
    auditChain: {
      ok: chain.ok,
      totalEntries,
      brokenEntries: chain.problems.length,
    },
    evidence: {
      users,
      activeApiTokens,
      revokedApiTokens,
      authorizedHosts,
      scansCompleted,
      dependenciesTracked,
      openFindings,
      findingDecisionsRecorded,
      remediationApprovedSessions,
      deliveriesVerified,
      pullRequestsOpened,
      pullRequestsMerged,
      pullRequestsMergedUnedited,
      refusedRequests,
    },
    controls,
  };
}

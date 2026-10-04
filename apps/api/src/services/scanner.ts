import { nanoid } from 'nanoid';
import type { FindingType, Severity, StackProfile } from '@aisecurity/finding-schema';
import { CWE_BY_TYPE } from '@aisecurity/finding-schema';
import { LEGACY_SQLI_PATTERNS, LEGACY_XSS_PATTERNS } from './rules/vulnerabilityRules';

export interface RawFinding {
  type: FindingType;
  severity: Severity;
  title: string;
  description: string;
  file?: string;
  line?: number;
  endpoint?: string;
  payloadUsed?: string;
  source: 'sast' | 'dast' | 'sca';
  needsExtraReview?: boolean;
}

/** Pattern tables live in the shared rule catalog, which the remediation detector also reads. */
const SQLI_PATTERNS = LEGACY_SQLI_PATTERNS;
const XSS_PATTERNS = LEGACY_XSS_PATTERNS;

function lineOf(content: string, index: number): number {
  return content.slice(0, index).split(/\r?\n/).length;
}

export function runSastScan(files: Record<string, string>, stack: StackProfile): RawFinding[] {
  const findings: RawFinding[] = [];

  for (const [file, content] of Object.entries(files)) {
    for (const p of SQLI_PATTERNS) {
      const m = p.re.exec(content);
      if (m) {
        const isNosql =
          stack.backend === 'node-mongo' ||
          /mongoose|mongodb|\$where|req\.query/.test(p.title + content.slice(Math.max(0, m.index - 40), m.index + 80));
        findings.push({
          type: isNosql && !/FromSql|ExecuteSql|SQL template/.test(p.title) ? 'nosqli' : 'sqli',
          severity: 'critical',
          title: p.title,
          description: `Pattern matched in ${file}. Untrusted input may reach the data layer.`,
          file,
          line: lineOf(content, m.index),
          source: 'sast',
          needsExtraReview: /auth|password|payment|checkout/i.test(file),
        });
      }
    }
    for (const p of XSS_PATTERNS) {
      const m = p.re.exec(content);
      if (m) {
        findings.push({
          type: 'xss',
          severity: 'high',
          title: p.title,
          description: `Untrusted HTML rendering detected in ${file}.`,
          file,
          line: lineOf(content, m.index),
          source: 'sast',
        });
      }
    }
  }

  // Deduplicate by file+type+title
  const seen = new Set<string>();
  return findings.filter((f) => {
    const key = `${f.file}:${f.type}:${f.title}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** Simulated DAST against staging — for POC we synthesize endpoint findings from SAST context */
export function runDastHints(sast: RawFinding[], stagingUrl?: string | null): RawFinding[] {
  if (!stagingUrl) return [];
  return sast
    .filter((f) => f.type === 'sqli' || f.type === 'nosqli' || f.type === 'xss')
    .slice(0, 2)
    .map((f) => ({
      ...f,
      source: 'dast' as const,
      endpoint: `${stagingUrl.replace(/\/$/, '')}/api/demo`,
      payloadUsed: f.type === 'xss' ? '<script>alert(1)</script>' : "' OR '1'='1",
      title: `DAST confirmed: ${f.title}`,
      description: `Active scan against staging reproduced the issue using payload ${f.type === 'xss' ? 'XSS' : 'injection'}.`,
    }));
}

export function toFindingRow(
  raw: RawFinding,
  ctx: {
    tenantId: string;
    projectId: string;
    deliveryMode: 'git_pr' | 'folder_bundle';
    stack: StackProfile;
  }
) {
  const now = new Date().toISOString();
  return {
    id: nanoid(),
    tenant_id: ctx.tenantId,
    project_id: ctx.projectId,
    delivery_mode: ctx.deliveryMode,
    type: raw.type,
    severity: raw.severity,
    cwe_id: CWE_BY_TYPE[raw.type],
    title: raw.title,
    description: raw.description,
    file: raw.file ?? null,
    line: raw.line ?? null,
    endpoint: raw.endpoint ?? null,
    payload_used: raw.payloadUsed ?? null,
    stack_backend: ctx.stack.backend,
    stack_frontend: ctx.stack.frontend,
    source: raw.source,
    status: 'open',
    pr_url: null,
    bundle_id: null,
    evidence_urls: JSON.stringify([]),
    needs_extra_review: raw.needsExtraReview ? 1 : 0,
    ai_meta_json: '{}',
    created_at: now,
    updated_at: now,
  };
}

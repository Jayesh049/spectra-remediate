/**
 * Everything a search can find in one project (Remediate search, 4 Oct 2026): the session's fixable
 * findings and every open scan finding, with no cap, so a result is never missing because a list was
 * cut short. A scan finding that is the same weakness as a fixable one (same file, a line inside it,
 * same CWE) is shown once, as the fixable one, exactly as the review screen does.
 */
import { q } from '../../../db/client';
import type { FindingRecord } from '../repository';
import type { CandidateSource, SearchCandidate } from './rank';
import type { Severity } from './query';
import type { ScanEvidence } from './locate';

export interface FixableCandidate extends SearchCandidate {
  ref: { kind: 'remediation'; id: string };
  record: FindingRecord;
}

export interface ScanCandidate extends SearchCandidate {
  ref: { kind: 'scan'; id: string };
  evidence: ScanEvidence;
  remediation: string;
  message: string;
}

export function fixableCandidates(findings: readonly FindingRecord[]): FixableCandidate[] {
  return findings.map((f) => ({
    ref: { kind: 'remediation', id: f.findingId },
    source: 'fixable',
    title: f.name,
    text: [f.name, f.attackType, f.explanation, f.vulnClass].join(' ').toLowerCase(),
    cwe: cweNumbers(f.cweId),
    severity: f.severity as Severity,
    ruleIds: f.ruleIds,
    file: f.file,
    line: f.lineStart,
    endLine: f.lineEnd,
    record: f,
  }));
}

interface ScanRow {
  id: string;
  kind: string;
  rule_id: string;
  title: string;
  message: string;
  remediation: string;
  cwe: number[] | null;
  severity: Severity;
  extra: Record<string, unknown> | null;
  where_facts: Record<string, unknown> | null;
  path: string | null;
  start_line: number | null;
  end_line: number | null;
  snippet: string | null;
  secret_sha256: string | null;
}

/** Every open or confirmed finding of the project, with the evidence the location check needs. */
export async function scanCandidates(tenantId: string, projectId: string): Promise<ScanCandidate[]> {
  const rows = await q<ScanRow>(
    `SELECT f.id, f.kind, f.rule_id, f.title, f.message, f.remediation, f.cwe, f.severity, f.extra, f.where_facts,
            o.path, o.start_line, o.end_line, o.snippet, s.secret_sha256
       FROM scan_findings f
       LEFT JOIN scan_finding_occurrences o
         ON o.tenant_id = f.tenant_id AND o.finding_id = f.id AND o.scan_id = f.last_seen_scan
       LEFT JOIN secret_details s ON s.tenant_id = f.tenant_id AND s.finding_id = f.id
      WHERE f.tenant_id = $1 AND f.project_id = $2 AND f.status IN ('open','confirmed')`,
    [tenantId, projectId]
  );
  return rows.map((r) => {
    const extra = r.extra ?? {};
    const isConfig = r.rule_id.startsWith('aise.dotnet.config.');
    const configKey = isConfig ? r.rule_id.slice('aise.dotnet.config.'.length) : null;
    const pkg =
      r.kind === 'dependency' && typeof extra.package === 'string'
        ? {
            name: extra.package,
            version: typeof extra.version === 'string' ? extra.version : null,
            fixedVersion: typeof extra.fixedVersion === 'string' ? extra.fixedVersion : null,
            advisoryId: typeof extra.advisoryId === 'string' ? extra.advisoryId : null,
            aliases: Array.isArray(extra.aliases) ? (extra.aliases as unknown[]).filter((a): a is string => typeof a === 'string') : [],
          }
        : undefined;
    const source: CandidateSource =
      r.kind === 'dependency' ? 'library' : r.kind === 'secret' ? 'secret' : r.kind === 'hygiene' ? 'hygiene' : r.kind === 'runtime' ? 'runtime' : isConfig ? 'config' : 'code';
    const file = r.path || (typeof r.where_facts?.file === 'string' ? (r.where_facts.file as string) : null);
    const line = r.start_line ?? (typeof r.where_facts?.startLine === 'number' ? (r.where_facts.startLine as number) : null);
    return {
      ref: { kind: 'scan', id: r.id },
      source,
      title: r.title,
      text: [r.title, r.message, r.rule_id, pkg?.name ?? ''].join(' ').toLowerCase(),
      cwe: r.cwe ?? [],
      severity: r.severity,
      ruleIds: [r.rule_id],
      file,
      line: line || null,
      endLine: r.end_line || line || null,
      package: pkg,
      remediation: r.remediation,
      message: r.message,
      evidence: {
        kind: r.kind,
        ruleId: r.rule_id,
        file,
        line: line || null,
        snippet: r.snippet,
        secretSha256: r.secret_sha256,
        configKey,
        package: pkg ? { name: pkg.name, version: pkg.version } : null,
      },
    };
  });
}

/** Leave out a scan finding that the session already lists as a fixable finding. */
export function withoutCovered(scan: readonly ScanCandidate[], fixable: readonly FixableCandidate[]): ScanCandidate[] {
  return scan.filter(
    (s) =>
      !fixable.some(
        (f) =>
          f.file === s.file &&
          s.line !== null &&
          s.line >= (f.line ?? 0) &&
          s.line <= (f.endLine ?? f.line ?? 0) &&
          s.cwe.some((cwe) => f.cwe.includes(cwe))
      )
  );
}

function cweNumbers(cweId: string | null | undefined): number[] {
  const m = /(\d+)/.exec(cweId ?? '');
  return m ? [Number(m[1])] : [];
}

/**
 * ToolRegistry — declared tools only; each has tier READ | PROPOSE | ACT.
 * ACT tools never side-effect here; they park SEAL approval and resume via gate.
 */
import type { ToolTier } from './loop';

export const TOOL_RESULT_TRUNCATE_CHARS = 8_000;
export const PROVENANCE_MIN_OVERLAP = 8;

export type AgentToolName =
  | 'list_findings'
  | 'list_incident_alerts'
  | 'get_incident'
  | 'query_events'
  | 'propose_fix'
  | 'request_playbook'
  | 'finish_investigation'
  | 'block_ip'
  | 'open_github_pr'
  | 'scan_diff'
  | 'check_package';

export interface ToolDefinition {
  name: AgentToolName;
  tier: ToolTier;
  description: string;
  /** When true, ACT args must overlap provenance text by ≥8 chars. */
  requireProvenance?: boolean;
}

export const TOOL_REGISTRY: Record<AgentToolName, ToolDefinition> = {
  list_findings: {
    name: 'list_findings',
    tier: 'READ',
    description: 'List tenant findings (read-only).',
  },
  list_incident_alerts: {
    name: 'list_incident_alerts',
    tier: 'READ',
    description: 'List alerts for the run incident (read-only).',
  },
  get_incident: {
    name: 'get_incident',
    tier: 'READ',
    description: 'Fetch one incident by id.',
  },
  query_events: {
    name: 'query_events',
    tier: 'READ',
    description: 'Safe event query compiler (bounded).',
  },
  scan_diff: {
    name: 'scan_diff',
    tier: 'READ',
    description: 'Scan a unified diff (≤200KB). Shared with MCP.',
  },
  check_package: {
    name: 'check_package',
    tier: 'READ',
    description: 'Check package risk summary. Shared with MCP.',
  },
  propose_fix: {
    name: 'propose_fix',
    tier: 'PROPOSE',
    description: 'Draft a fix proposal (no external write).',
  },
  request_playbook: {
    name: 'request_playbook',
    tier: 'PROPOSE',
    description: 'Request a Phase 6 playbook dry-run id (no live apply).',
  },
  finish_investigation: {
    name: 'finish_investigation',
    tier: 'PROPOSE',
    description: 'Conclude the run with a narrative summary.',
  },
  block_ip: {
    name: 'block_ip',
    tier: 'ACT',
    description: 'Block an IP via SEAL + FakeWaf.',
    requireProvenance: true,
  },
  open_github_pr: {
    name: 'open_github_pr',
    tier: 'ACT',
    description: 'Open a GitHub PR via SEAL-wrapped FakeGithub.',
    requireProvenance: true,
  },
};

export function getTool(name: string): ToolDefinition | null {
  const key = name as AgentToolName;
  return TOOL_REGISTRY[key] ?? null;
}

export function listTools(): ToolDefinition[] {
  return Object.values(TOOL_REGISTRY);
}

export function assertKnownTool(name: string): ToolDefinition {
  const tool = getTool(name);
  if (!tool) {
    throw Object.assign(new Error(`Unknown tool: ${name}`), { status: 400, code: 'tool_unknown' });
  }
  return tool;
}

export function truncateToolResult(value: unknown): { truncated: boolean; result: unknown } {
  const raw = JSON.stringify(value ?? null);
  if (raw.length <= TOOL_RESULT_TRUNCATE_CHARS) {
    return { truncated: false, result: value };
  }
  return {
    truncated: true,
    result: {
      truncated: true,
      maxChars: TOOL_RESULT_TRUNCATE_CHARS,
      preview: raw.slice(0, TOOL_RESULT_TRUNCATE_CHARS),
    },
  };
}

/** ACT args must share ≥8 consecutive chars with provenance text (or incident id). */
export function provenanceOverlaps(args: unknown, provenanceText: string): boolean {
  const hay = provenanceText.toLowerCase();
  if (hay.length < PROVENANCE_MIN_OVERLAP) return false;
  const blob = JSON.stringify(args ?? {}).toLowerCase();
  for (let i = 0; i <= hay.length - PROVENANCE_MIN_OVERLAP; i++) {
    const slice = hay.slice(i, i + PROVENANCE_MIN_OVERLAP);
    if (blob.includes(slice)) return true;
  }
  return false;
}

import { api, apiUpload } from './api';

export type Stage = 'analyzed' | 'approved' | 'proposed' | 'delivered';
export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type Language = 'js' | 'jsx' | 'ts' | 'tsx' | 'cs' | 'html' | 'cshtml' | 'other';

export interface CodeWindow {
  startLine: number;
  lines: string[];
  flaggedStart: number;
  flaggedEnd: number;
}

export interface FindingFix {
  outcome: 'fix' | 'no_safe_fix';
  strategyId: string | null;
  strategyTitle: string | null;
  attempt: number;
  summary: string;
  whySafer: string;
  feedback: string | null;
  alternativesLeft: number;
}

export interface FindingView {
  id: string;
  file: string;
  language: Language;
  lineStart: number;
  lineEnd: number;
  name: string;
  attackType: string;
  severity: Severity;
  cweId: string;
  explanation: string;
  ruleIds: string[];
  sink: { line: number; text: string } | null;
  codeWindow: CodeWindow | null;
  fix: FindingFix | null;
}

export interface SessionView {
  id: string;
  projectId: string;
  projectName: string;
  stage: Stage;
  createdAt: string;
  approvedAt: string | null;
  approvedBy: string | null;
  sourceChanged: boolean;
  counts: {
    findings: number;
    bySeverity: Record<Severity, number>;
    fixed: number;
    unfixed: number;
    regenerated: number;
  };
  findings: FindingView[];
  delivery: null | { id: string; createdAt: string; outdated: boolean; files: string[] };
  /** What else the full scan found, with no automatic fix here (coverage wave 1). */
  reportOnly?: ReportOnlyFinding[];
  dependencies?: { total: number; bySeverity: Record<string, number> };
}

export interface ReportOnlyFinding {
  id: string;
  kind: 'sast' | 'secret';
  ruleId: string;
  title: string;
  message: string;
  remediation: string;
  severity: string;
  cwe: number[];
  file: string;
  line: number;
  snippet: string | null;
}

export interface PatchHunk {
  oldStart: number;
  oldLines: number;
  newStart: number;
  newLines: number;
  lines: string[];
}

export interface ChangeEntry {
  findingId: string;
  name: string;
  attackType: string;
  severity: Severity;
  cweId: string;
  lineStart: number;
  lineEnd: number;
  strategyId: string;
  strategyTitle: string;
  attempt: number;
  summary: string;
  whySafer: string;
  feedback: string | null;
}

export interface FileChangeView {
  path: string;
  language: Language;
  before: string;
  after: string;
  hunks: PatchHunk[];
  unifiedDiff: string;
  additions: number;
  deletions: number;
  changes: ChangeEntry[];
  helpersAdded: Array<{ id: string; name: string }>;
  helperBlock: { startLine: number; endLine: number } | null;
}

export interface UnfixedEntry {
  findingId: string;
  name: string;
  file: string;
  lineStart: number;
  lineEnd: number;
  severity: Severity;
  reason: string;
}

export interface ChangeSet {
  files: FileChangeView[];
  unfixed: UnfixedEntry[];
  totals: { files: number; fixed: number; unfixed: number; additions: number; deletions: number };
}

export interface RegenerateResult {
  exhausted: boolean;
  reason: string | null;
  alternativesLeft: number;
  understood: string[];
}

export interface DeliveryResult {
  deliveryId: string;
  createdAt: string;
  files: Array<{ path: string; additions: number; deletions: number; fixes: number }>;
  originalsVerified: number;
}

export interface ProjectOption {
  id: string;
  name: string;
  createdAt: string;
  hasSource: boolean;
  stack: { backend: string; frontend: string };
}

export type AnalyzeInput =
  | { kind: 'zip'; file: File; name?: string }
  | { kind: 'folder'; files: File[]; name?: string }
  | { kind: 'project'; projectId: string };

const post = <T>(path: string, body: unknown = {}) => api<T>(path, { method: 'POST', body: JSON.stringify(body) });
const id = (value: string) => encodeURIComponent(value);

/** Typed client for the remediation workflow endpoints. */
export const remediationApi = {
  listProjects: () => api<{ projects: ProjectOption[] }>('/remediation/projects').then((r) => r.projects),

  /** `onProgress` reports the upload of a ZIP or folder, which can be gigabytes. */
  analyze(input: AnalyzeInput, onProgress?: (sent: number, total: number) => void): Promise<SessionView> {
    if (input.kind === 'project') {
      return post<{ session: SessionView }>('/remediation/sessions', { projectId: input.projectId }).then((r) => r.session);
    }
    const form = new FormData();
    if (input.name) form.append('name', input.name);
    if (input.kind === 'zip') {
      form.append('archive', input.file, input.file.name);
    } else {
      for (const file of input.files) {
        // Multipart drops directories from filenames, so each file's relative path travels first.
        form.append('path', (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name);
        form.append('file', file, file.name);
      }
    }
    return apiUpload<{ session: SessionView }>('/remediation/sessions', form, onProgress).then((r) => r.session);
  },

  getSession: (sessionId: string) =>
    api<{ session: SessionView }>(`/remediation/sessions/${id(sessionId)}`).then((r) => r.session),

  approve: (sessionId: string) =>
    post<{ session: SessionView }>(`/remediation/sessions/${id(sessionId)}/approve`).then((r) => r.session),

  generateFixes: (sessionId: string) =>
    post<{ session: SessionView; changeSet: ChangeSet }>(`/remediation/sessions/${id(sessionId)}/fixes`),

  getChanges: (sessionId: string) =>
    api<{ changeSet: ChangeSet }>(`/remediation/sessions/${id(sessionId)}/changes`).then((r) => r.changeSet),

  regenerate: (sessionId: string, findingId: string, feedback: string) =>
    post<{ result: RegenerateResult; session: SessionView; changeSet: ChangeSet }>(
      `/remediation/sessions/${id(sessionId)}/findings/${id(findingId)}/regenerate`,
      { feedback: feedback.trim() || null }
    ),

  deliver: (sessionId: string) =>
    post<{ delivery: DeliveryResult; session: SessionView }>(`/remediation/sessions/${id(sessionId)}/deliver`, { confirm: true }),
};

export const remediationDownloads = {
  file: (deliveryId: string, path: string) => `/remediation/deliveries/${id(deliveryId)}/file?path=${encodeURIComponent(path)}`,
  archive: (deliveryId: string) => `/remediation/deliveries/${id(deliveryId)}/archive`,
  changelog: (deliveryId: string) => `/remediation/deliveries/${id(deliveryId)}/changelog`,
};

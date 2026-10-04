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

export type AnalysisStepKey = 'unpack' | 'detect' | 'scan' | 'findings' | 'explain' | 'libraries' | 'risk' | 'review';

/** How far an analysis has got, as GET /remediation/progress/:id reports it. */
export interface AnalysisProgress {
  id: string;
  status: 'running' | 'done' | 'failed';
  percent: number;
  current: AnalysisStepKey | null;
  elapsedMs: number;
  roundTripMs: number | null;
  error: string | null;
  steps: Array<{
    key: AnalysisStepKey;
    label: string;
    why: string;
    status: 'waiting' | 'running' | 'done' | 'skipped';
    done: number | null;
    total: number | null;
    ms: number | null;
  }>;
}

// ---- searching for a vulnerability, and fixing one ------------------------------------------------

export interface LocationCheck {
  status: 'verified' | 'moved' | 'changed' | 'file_missing' | 'file_level' | 'not_comparable';
  line: number | null;
  detail: string;
}

export interface SearchResult {
  ref: { kind: 'remediation' | 'scan'; id: string };
  source: 'fixable' | 'code' | 'secret' | 'config' | 'library' | 'hygiene' | 'runtime';
  title: string;
  cwe: number[];
  severity: Severity | 'info';
  ruleIds: string[];
  file: string | null;
  line: number | null;
  endLine: number | null;
  package: { name: string; version: string | null; fixedVersion: string | null; advisoryId: string | null } | null;
  score: number;
  reasons: string[];
  location: LocationCheck;
  fix: { automatic: boolean; method: 'code-pattern' | 'config-setting' | 'library-upgrade' | null; detail: string };
  remediation: string | null;
}

export interface CatalogueResult {
  id: string;
  cweId: number;
  kind: 'weakness' | 'category';
  name: string;
  status: string;
  summary: string;
  aliases: string[];
  inProject: number;
  checkedBy: { checked: boolean; rules: number; technologies: string[]; analyzers: string[]; scanners: string[] };
  mitigations: number;
}

export interface SearchResponse {
  query: { text: string; understood: string[] };
  catalogueVersion: string | null;
  project: { total: number; results: SearchResult[] };
  catalogue: CatalogueResult[];
}

export interface CatalogueEntry {
  id: string;
  cweId: number;
  name: string;
  status: string;
  description: string;
  extendedDescription: string;
  aliases: string[];
  languages: string[];
  mitigations: Array<{ phases: string[]; strategy: string | null; description: string; effectiveness: string | null }>;
  consequences: Array<{ scopes: string[]; impacts: string[] }>;
  sourceVersion: string;
}

export interface EvidenceCheck {
  check: string;
  status: 'passed' | 'failed' | 'not_run';
  detail: string;
}

export interface FixAttempt {
  attempt: number;
  strategyId: string;
  strategyTitle: string;
  verdict: 'proven' | 'failed';
  checks: EvidenceCheck[];
}

export interface FixJob {
  id: string;
  status: 'running' | 'done' | 'failed';
  target: { kind: 'remediation' | 'scan'; id: string };
  current: { step: string; detail: string } | null;
  steps: Array<{ step: string; detail: string; at: string }>;
  attempts: FixAttempt[];
  elapsedMs: number;
  error: string | null;
  result: {
    verdict: 'proven' | 'no_proven_fix';
    file: string | null;
    location: LocationCheck | null;
    attempts: FixAttempt[];
    proposal: { file: string; strategyId: string; strategyTitle: string; summary: string; whySafer: string; diff: string } | null;
    reason: string | null;
  } | null;
}

const post = <T>(path: string, body: unknown = {}) => api<T>(path, { method: 'POST', body: JSON.stringify(body) });
const id = (value: string) => encodeURIComponent(value);

/** Typed client for the remediation workflow endpoints. */
export const remediationApi = {
  listProjects: () => api<{ projects: ProjectOption[] }>('/remediation/projects').then((r) => r.projects),

  /**
   * `onProgress` reports the upload of a ZIP or folder, which can be gigabytes. `progressId`, when
   * given, lets `getProgress` follow the analysis itself while this request is still running.
   */
  analyze(input: AnalyzeInput, onProgress?: (sent: number, total: number) => void, progressId?: string): Promise<SessionView> {
    const url = progressId ? `/remediation/sessions?progressId=${encodeURIComponent(progressId)}` : '/remediation/sessions';
    if (input.kind === 'project') {
      return post<{ session: SessionView }>(url, { projectId: input.projectId }).then((r) => r.session);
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
    return apiUpload<{ session: SessionView }>(url, form, onProgress).then((r) => r.session);
  },

  getProgress: (progressId: string) =>
    api<{ progress: AnalysisProgress }>(`/remediation/progress/${id(progressId)}`).then((r) => r.progress),

  /** Search the analysed project: by name, CWE, advisory, file:line, package or rule. */
  search: (sessionId: string, q: string) =>
    api<{ search: SearchResponse }>(`/remediation/sessions/${id(sessionId)}/search?q=${encodeURIComponent(q)}`).then((r) => r.search),

  catalogueEntry: (entryId: string) =>
    api<{ entry: CatalogueEntry }>(`/remediation/catalogue/${id(entryId)}`).then((r) => r.entry),

  /** Ask for one vulnerability to be fixed and proven. Answers at once with a job to follow. */
  startFix: (sessionId: string, target: { kind: 'remediation' | 'scan'; id: string }) =>
    post<{ job: FixJob }>(`/remediation/sessions/${id(sessionId)}/fix`, { target, confirm: true }).then((r) => r.job),

  getFixJob: (jobId: string) => api<{ job: FixJob }>(`/remediation/fix-jobs/${id(jobId)}`).then((r) => r.job),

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

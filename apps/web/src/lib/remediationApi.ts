import { api, apiUpload } from './api';

export type Stage = 'analyzed' | 'approved' | 'proposed' | 'delivered';
export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type Language = 'js' | 'jsx' | 'ts' | 'tsx' | 'cs' | 'html' | 'cshtml' | 'json' | 'other';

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
  /** Connected from GitHub, so a delivery can be opened as a pull request. */
  isGithubProject?: boolean;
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

/** An issue reported from outside the scan, such as an audit's finding, with the tester's evidence. */
export type ReportSource = 'burp' | 'postman' | 'browser' | 'other';
export type ReportStatus = 'open' | 'located' | 'not_in_code' | 'fixing' | 'fixed_retested' | 'fixed_not_retested' | 'fix_failed' | 'not_reproduced';

export interface ReportedIssue {
  id: string;
  projectId: string;
  sessionId: string | null;
  title: string;
  source: ReportSource;
  url: string | null;
  method: string | null;
  cwe: number[];
  severity: Severity | 'info' | null;
  cvss: number | null;
  owaspCategory: string | null;
  description: string;
  /** Raw HTTP with every credential value replaced by <redacted>. */
  request: string | null;
  status: ReportStatus;
  linkedFindings: string[];
  located: LocateResult | null;
  createdAt: string;
  updatedAt: string;
}

export interface ReportAttachment {
  id: string;
  issueId: string;
  kind: 'screenshot' | 'har' | 'postman' | 'request';
  fileName: string;
  mime: string;
  bytes: number;
  ocrText: string | null;
  ocrConfidence: number | null;
  createdAt: string;
}

export interface OcrReading {
  text: string;
  confidence: number;
  /** An enlarged copy was read, because the screenshot was small. */
  enlarged?: boolean;
  request: { method: string; path: string } | null;
  host: string | null;
  requestHeaders: Array<{ name: string; value: string }>;
  response: { status: number; reason: string } | null;
  responseHeaders: Array<{ name: string; value: string }>;
  signs: string[];
  suggestedRequest: string | null;
}

export interface LocateResult {
  status: 'located' | 'not_in_code' | 'open';
  findings: Array<{ ref: { kind: 'remediation' | 'scan'; id: string }; title: string; cwe: number[]; file: string | null; line: number | null; location: SearchResult['location']; reasons: string[] }>;
  reason: string;
  route: { address: string; host: string | null; declared: string | null; source: string | null; determinable: boolean } | null;
  query: string;
}

export interface ReportInput {
  title?: string;
  source?: ReportSource;
  url?: string;
  method?: string;
  cwe?: string;
  severity?: string;
  cvss?: number | null;
  owaspCategory?: string;
  description?: string;
  request?: string;
}

/** What clearing out a project would take with it (GET /projects/:id/removal). */
export interface RemovalSummary {
  projectId: string;
  name: string;
  createdAt: string;
  /** On disk now, and removed by either action. */
  files: { count: number; bytes: number };
  records: { findings: number; scans: number; sessions: number; deliveries: number; evidence?: number };
  hasSource: boolean;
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

  removalSummary: (projectId: string) => api<{ removal: RemovalSummary }>(`/projects/${id(projectId)}/removal`).then((r) => r.removal),

  /** Removes the uploaded files and keeps the findings. `confirm` is the project name, typed. */
  freeProjectSpace: (projectId: string, confirm: string) =>
    post<{ freed: { bytes: number; files: number }; findingsKept: number }>(`/projects/${id(projectId)}/free-space`, { confirm }),

  /** Removes the project and everything that belongs to it. `confirm` is the project name, typed. */
  deleteProject: (projectId: string, confirm: string) =>
    api<{ deleted: RemovalSummary }>(`/projects/${id(projectId)}`, { method: 'DELETE', body: JSON.stringify({ confirm }) }).then((r) => r.deleted),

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

  /** Issues reported from outside the scan for this analysis's project, oldest first. */
  listReports: (sessionId: string) => api<{ reports: ReportedIssue[] }>(`/remediation/sessions/${id(sessionId)}/reports`).then((r) => r.reports),

  createReport: (sessionId: string, input: ReportInput) => post<{ report: ReportedIssue }>(`/remediation/sessions/${id(sessionId)}/reports`, input).then((r) => r.report),

  getReport: (reportId: string) => api<{ report: ReportedIssue; attachments: ReportAttachment[] }>(`/remediation/reports/${id(reportId)}`),

  updateReport: (reportId: string, input: ReportInput) =>
    api<{ report: ReportedIssue }>(`/remediation/reports/${id(reportId)}`, { method: 'PATCH', body: JSON.stringify(input) }).then((r) => r.report),

  deleteReport: (reportId: string) => api(`/remediation/reports/${id(reportId)}`, { method: 'DELETE', body: JSON.stringify({ confirm: true }) }),

  /** Screenshots (PNG, JPEG, WebP) or request exports (raw HTTP, cURL, HAR, Postman collection). */
  attachEvidence: (reportId: string, files: File[]) => {
    const form = new FormData();
    for (const file of files) form.append('file', file, file.name);
    return apiUpload<{ attachments: ReportAttachment[]; report: ReportedIssue }>(`/remediation/reports/${id(reportId)}/attachments`, form);
  },

  /** An evidence file as a local object URL: an <img> cannot send the sign-in token itself. */
  evidenceUrl: async (reportId: string, attachmentId: string) => {
    const res = await api<Response>(`/remediation/reports/${id(reportId)}/attachments/${id(attachmentId)}`);
    return URL.createObjectURL(await res.blob());
  },

  /**
   * Read the text in a screenshot, on the server's own computer. `rendering` is an enlarged copy of a
   * small screenshot, read in place of the stored one (which stays as it was).
   */
  readScreenshot: (reportId: string, attachmentId: string, rendering?: Blob | null) => {
    const url = `/remediation/reports/${id(reportId)}/attachments/${id(attachmentId)}/ocr`;
    if (!rendering) return post<{ ocr: OcrReading }>(url).then((r) => r.ocr);
    const form = new FormData();
    form.append('rendering', rendering, 'rendering.png');
    return apiUpload<{ ocr: OcrReading }>(url, form).then((r) => r.ocr);
  },

  locateReport: (reportId: string) => post<{ report: ReportedIssue; located: LocateResult }>(`/remediation/reports/${id(reportId)}/locate`),

  /** Fix what the issue was found to be, and retest it with the tester's own request. A fix-all job. */
  fixReport: (reportId: string, options?: Record<string, string>) =>
    post<{ job: { id: string } }>(`/remediation/reports/${id(reportId)}/fix`, { confirm: true, ...(options ? { options } : {}) }).then((r) => r.job),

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

/** The choices some fixes need: CORS origins, the Content-Security-Policy and the like. */
export type FixOptions = Partial<Record<'corsOrigins' | 'csp' | 'hsts' | 'frameOptions' | 'referrerPolicy' | 'permissionsPolicy' | 'errorPage', string>>;

export type FixAllStatus = 'fixed_retested' | 'fixed_not_retested' | 'no_proven_fix' | 'skipped';

export interface RetestResult {
  id: string;
  title: string;
  kind: 'behaviour' | 'security';
  before: 'passed' | 'failed' | 'not_run';
  after: 'passed' | 'failed' | 'not_run';
  verdict: 'closed' | 'not_reproduced' | 'still_open' | 'broke' | 'kept' | 'not_run';
  detail: string;
}

export interface FixAllItem {
  ref: { kind: 'scan'; id: string };
  title: string;
  severity: Severity | 'info';
  ruleId: string;
  file: string | null;
  line: number | null;
  status: FixAllStatus;
  reason: string | null;
  strategy: string | null;
  summary: string | null;
  fixedIn: string | null;
  retest: RetestResult[];
}

export interface FixAllJob {
  id: string;
  sessionId: string;
  status: 'running' | 'done' | 'failed';
  progress: { step: 'plan' | 'fix' | 'retest' | 'deliver'; detail: string; done: number; total: number } | null;
  result: {
    items: FixAllItem[];
    counts: Record<FixAllStatus, number>;
    runtime: Array<{ check: string; status: 'passed' | 'failed' | 'not_run'; detail: string }>;
    fixSet: { id: string; files: Array<{ path: string; added: boolean }>; archive: string } | null;
  } | null;
  error: string | null;
  elapsedMs: number;
}

export type RetestVerdict = 'reproduced' | 'not_reproduced' | 'not_run';

/** A retest of the application as uploaded, without a fix: is the reported problem there on this copy? */
export interface RetestJob {
  id: string;
  sessionId: string;
  status: 'running' | 'done' | 'failed';
  progress: { detail: string } | null;
  result: {
    verdict: RetestVerdict;
    detail: string;
    results: Array<{ id: string; title: string; kind: 'behaviour' | 'security'; status: 'passed' | 'failed' | 'not_run'; detail: string }>;
  } | null;
  error: string | null;
  elapsedMs: number;
}

export interface HostRun {
  allowed: boolean;
  allowedBy: string | null;
  allowedAt: string | null;
  /** The project is a Windows (.NET Framework) application, so this applies to it. */
  applies: boolean;
  tools: { iisExpress: boolean; msbuild: boolean; missing: string[] } | null;
}

export const fixAllApi = {
  start: (sessionId: string, severities: string[], options?: FixOptions) =>
    post<{ job: FixAllJob }>(`/remediation/sessions/${id(sessionId)}/fix-all`, { severities, confirm: true, ...(options ? { options } : {}) }).then((r) => r.job),
  get: (jobId: string) => api<{ job: FixAllJob }>(`/remediation/fix-all/${id(jobId)}`).then((r) => r.job),
  /** Run the application as uploaded and replay a reported issue's checks, fixing nothing. */
  retestReport: (reportId: string) => post<{ job: RetestJob }>(`/remediation/reports/${id(reportId)}/retest`, {}).then((r) => r.job),
  getRetest: (jobId: string) => api<{ job: RetestJob }>(`/remediation/retests/${id(jobId)}`).then((r) => r.job),
  archivePath: (sessionId: string, setId: string) => `/remediation/sessions/${id(sessionId)}/fix-sets/${id(setId)}/archive`,
  hostRun: (projectId: string) => api<{ hostRun: HostRun }>(`/projects/${id(projectId)}/host-run`).then((r) => r.hostRun),
  setHostRun: (projectId: string, allow: boolean) =>
    api<{ hostRun: HostRun }>(`/projects/${id(projectId)}/host-run`, { method: 'PUT', body: JSON.stringify({ allow }) }).then((r) => r.hostRun),
};

export const remediationDownloads = {
  file: (deliveryId: string, path: string) => `/remediation/deliveries/${id(deliveryId)}/file?path=${encodeURIComponent(path)}`,
  archive: (deliveryId: string) => `/remediation/deliveries/${id(deliveryId)}/archive`,
  changelog: (deliveryId: string) => `/remediation/deliveries/${id(deliveryId)}/changelog`,
};

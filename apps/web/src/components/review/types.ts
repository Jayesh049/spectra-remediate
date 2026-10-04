export type ReviewPhase = 'A' | 'B';

export type ReviewTaskId =
  | 'inventory'
  | 'architecture'
  | 'phase_a_security'
  | 'phase_a_ai_triage'
  | 'phase_b_quality'
  | 'report';

export type ReviewTask = {
  id: ReviewTaskId;
  title: string;
  status: 'pending' | 'completed' | 'skipped';
  summary: string;
};

export type ReviewLine = {
  phase: ReviewPhase;
  severity: string;
  type: string;
  cweId?: string;
  stack: string;
  file: string;
  line: number;
  title: string;
  whatIsWrong: string;
  fixRequired: string;
  snippet: string;
  lineContent: string;
};

export type CodebaseReview = {
  projectId: string;
  stackLabels: string[];
  architecture: {
    summary: string;
    layers: string[];
    entryPoints: string[];
    dataStores: string[];
    nodes: Array<{ id: string; label: string; kind: string }>;
    edges: Array<{ from: string; to: string }>;
  };
  codebase: {
    fileCount: number;
    files: Array<{ path: string; lines: number; role: string }>;
  };
  lineReviews: ReviewLine[];
  suggestedOrder: string[];
  tasks?: ReviewTask[];
};

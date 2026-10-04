import type { StackProfile } from '@aisecurity/finding-schema';

/** Explicit workflow stages (skill checklist / SOLID orchestration units). */
export type ReviewTaskId =
  | 'inventory'
  | 'architecture'
  | 'phase_a_security'
  | 'phase_a_ai_triage'
  | 'phase_b_quality'
  | 'report';

export type ReviewTaskStatus = 'pending' | 'completed' | 'skipped';

export type ReviewTask = {
  id: ReviewTaskId;
  title: string;
  status: ReviewTaskStatus;
  summary: string;
};

export type FileInventoryItem = {
  path: string;
  lines: number;
  role: string;
};

export type ArchitectureMap = {
  summary: string;
  layers: string[];
  entryPoints: string[];
  dataStores: string[];
  nodes: Array<{ id: string; label: string; kind: string }>;
  edges: Array<{ from: string; to: string }>;
};

export type ReviewPhase = 'A' | 'B';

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

export type CodebaseInventory = {
  fileCount: number;
  files: FileInventoryItem[];
  stackProfile: StackProfile;
  stackLabels: string[];
};

/** Shared read-only context for phase reviewers (Dependency Inversion). */
export type ReviewContext = {
  projectId: string;
  files: Record<string, string>;
  inventory: CodebaseInventory;
  architecture: ArchitectureMap;
};

/** Open/Closed: new phases implement this without changing the orchestrator. */
export interface PhaseReviewer {
  readonly phase: ReviewPhase;
  readonly taskId: ReviewTaskId;
  readonly title: string;
  review(ctx: ReviewContext): ReviewLine[];
}

export type CodebaseReview = {
  projectId: string;
  stackProfile: StackProfile;
  stackLabels: string[];
  architecture: ArchitectureMap;
  codebase: {
    fileCount: number;
    files: FileInventoryItem[];
  };
  lineReviews: ReviewLine[];
  suggestedOrder: string[];
  /** Structured task checklist for UI / audit. */
  tasks: ReviewTask[];
};

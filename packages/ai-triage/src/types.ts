import type { Severity } from '@aisecurity/finding-schema';

export type AiTriageSource = 'heuristic' | 'llm' | 'llm+validator' | 'python-ml';

export type AiFindingMeta = {
  confidence: number;
  likelyFalsePositive: boolean;
  priorityRank: number;
  rationale: string;
  provider: AiTriageSource;
  model?: string;
  triagedAt: string;
};

export type TriageCandidate = {
  id: string;
  type: string;
  severity: Severity | string;
  title: string;
  description: string;
  file?: string | null;
  line?: number | null;
  source: string;
  snippet?: string;
};

export type ExplainChangeInput = {
  findingId: string;
  type: string;
  severity: string;
  cweId: string;
  file: string;
  whatWasWrong: string;
  whatWeChanged: string;
};

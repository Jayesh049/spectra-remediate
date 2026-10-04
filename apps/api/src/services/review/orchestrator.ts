import path from 'path';
import { getArtifactsDir } from '../../db/client';
import { detectStack, walkFiles } from '../stack';
import { buildArchitectureMap } from './architecture';
import { buildInventory } from './inventory';
import { DEFAULT_PHASE_REVIEWERS } from './phases';
import { buildSuggestedOrder } from './prioritize';
import type {
  CodebaseReview,
  PhaseReviewer,
  ReviewContext,
  ReviewLine,
  ReviewTask,
} from './types';

export type BuildCodebaseReviewOptions = {
  tenantId: string;
  projectId: string;
  /** Inject reviewers for tests / future phases (DIP). */
  phaseReviewers?: PhaseReviewer[];
};

/**
 * Orchestrator — composes tasks in skill order without owning phase logic.
 * Does not mutate remediate / download flow.
 */
export function buildCodebaseReview(opts: BuildCodebaseReviewOptions): CodebaseReview {
  const extractDir = path.join(getArtifactsDir(), opts.tenantId, opts.projectId, 'src');
  const files = walkFiles(extractDir);
  const stack = detectStack(files);

  // Task 1
  const inventory = buildInventory(files, stack);
  // Task 2
  const architecture = buildArchitectureMap(inventory);

  const ctx: ReviewContext = {
    projectId: opts.projectId,
    files,
    inventory,
    architecture,
  };

  const reviewers = opts.phaseReviewers ?? DEFAULT_PHASE_REVIEWERS;
  const lineReviews: ReviewLine[] = [];
  const phaseTasks: ReviewTask[] = [];

  for (const reviewer of reviewers) {
    const findings = reviewer.review(ctx);
    lineReviews.push(...findings);
    phaseTasks.push({
      id: reviewer.taskId,
      title: reviewer.title,
      status: 'completed',
      summary:
        findings.length === 0
          ? 'No findings in this phase.'
          : `${findings.length} finding(s) recorded.`,
    });
  }

  const suggestedOrder = buildSuggestedOrder(lineReviews);

  const tasks: ReviewTask[] = [
    {
      id: 'inventory',
      title: 'Inventory & stack detect',
      status: 'completed',
      summary: `${inventory.stackLabels.join(' / ')} · ${inventory.fileCount} files`,
    },
    {
      id: 'architecture',
      title: 'Architecture map',
      status: 'completed',
      summary: architecture.layers.join(' → '),
    },
    ...phaseTasks,
    {
      id: 'report',
      title: 'Deliver report',
      status: 'completed',
      summary: `${lineReviews.length} line review(s); ${suggestedOrder.length} prioritized step(s)`,
    },
  ];

  return {
    projectId: opts.projectId,
    stackProfile: inventory.stackProfile,
    stackLabels: inventory.stackLabels,
    architecture,
    codebase: {
      fileCount: inventory.fileCount,
      files: inventory.files,
    },
    lineReviews,
    suggestedOrder,
    tasks,
  };
}

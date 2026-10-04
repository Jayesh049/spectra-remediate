import { snippetAround } from '../snippet';
import type { PhaseReviewer, ReviewContext, ReviewLine } from '../types';

type QualityRule = {
  re: RegExp;
  title: string;
  severity: string;
  fix: string;
};

/** Rule table is data — Open/Closed: extend by adding rules, not rewriting the loop. */
const QUALITY_RULES: QualityRule[] = [
  {
    re: /console\.log\s*\(/,
    title: 'Debug console logging in source',
    severity: 'low',
    fix: 'Replace with structured logger; avoid logging secrets in production.',
  },
  {
    re: /\.find\(\s*\)|\.find\(\s*\{\s*\}\s*\)/,
    title: 'Unbounded collection read (possible performance issue)',
    severity: 'medium',
    fix: 'Add filters, projection, and pagination/limit.',
  },
  {
    re: /TODO|FIXME/,
    title: 'Outstanding TODO/FIXME in code path',
    severity: 'low',
    fix: 'Resolve or track before production release.',
  },
];

const PHASE_B_CAP = 8;

/** Task 4 — Phase B quality / reliability / maintainability. */
export const qualityPhaseReviewer: PhaseReviewer = {
  phase: 'B',
  taskId: 'phase_b_quality',
  title: 'Phase B — Broader findings + fixes',
  review(ctx: ReviewContext): ReviewLine[] {
    const stackTag =
      ctx.inventory.stackProfile.backend !== 'none'
        ? ctx.inventory.stackProfile.backend
        : 'source';
    const lines: ReviewLine[] = [];

    for (const [file, content] of Object.entries(ctx.files)) {
      for (const rule of QUALITY_RULES) {
        if (lines.length >= PHASE_B_CAP) return lines;
        const m = rule.re.exec(content);
        if (!m) continue;
        const line = content.slice(0, m.index).split(/\r?\n/).length;
        const { snippet, lineContent } = snippetAround(content, line);
        lines.push({
          phase: 'B',
          severity: rule.severity,
          type: 'quality',
          stack: stackTag,
          file,
          line,
          title: rule.title,
          whatIsWrong: `Pattern matched in ${file}:${line}.`,
          fixRequired: rule.fix,
          snippet,
          lineContent,
        });
      }
    }
    return lines;
  },
};

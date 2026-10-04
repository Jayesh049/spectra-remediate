import type { StackProfile } from '@aisecurity/finding-schema';
import { CWE_BY_TYPE } from '@aisecurity/finding-schema';
import type { RawFinding } from '../../scanner';
import { runSastScan } from '../../scanner';
import { snippetAround } from '../snippet';
import type { PhaseReviewer, ReviewContext, ReviewLine } from '../types';

function fixAdvice(f: RawFinding, stack: string): string {
  if (f.type === 'nosqli') {
    return 'Use parameterized Mongo filters / sanitize operators; never pass req.query into find(); remove $where.';
  }
  if (f.type === 'sqli') {
    return stack.includes('dotnet')
      ? 'Replace FromSqlRaw/ExecuteSqlRaw string concat with FromSqlInterpolated / LINQ.'
      : 'Use parameterized queries / prepared statements; never concatenate user input into SQL.';
  }
  if (f.type === 'xss') {
    if (stack.includes('angular')) {
      return 'Remove bypassSecurityTrustHtml; use DomSanitizer.sanitize or text binding.';
    }
    if (stack.includes('react')) {
      return 'Remove dangerouslySetInnerHTML; render as text or sanitize with a trusted library.';
    }
    return 'Encode output; avoid raw HTML sinks for untrusted data.';
  }
  return 'Apply the stack-standard secure pattern for this class.';
}

function stackLabelForFinding(f: RawFinding, profile: StackProfile): string {
  if (f.type === 'xss') {
    if (profile.frontend === 'angular') return 'angular';
    if (profile.frontend === 'react') return 'react';
    return 'frontend';
  }
  if (profile.backend === 'dotnet-ef') return 'dotnet-ef';
  if (profile.backend === 'node-mongo') return 'node-mongo';
  return profile.backend || 'unknown';
}

/** Task 3 — Phase A security (depends on scanner abstraction via function call). */
export const securityPhaseReviewer: PhaseReviewer = {
  phase: 'A',
  taskId: 'phase_a_security',
  title: 'Phase A — Security findings + fixes',
  review(ctx: ReviewContext): ReviewLine[] {
    const stack = ctx.inventory.stackProfile;
    const sast = runSastScan(ctx.files, stack);
    const lines: ReviewLine[] = [];

    for (const f of sast) {
      if (!f.file || !ctx.files[f.file]) continue;
      const { snippet, lineContent } = snippetAround(ctx.files[f.file], f.line || 1);
      const stackTag = stackLabelForFinding(f, stack);
      lines.push({
        phase: 'A',
        severity: f.severity,
        type: f.type,
        cweId: CWE_BY_TYPE[f.type],
        stack: stackTag,
        file: f.file,
        line: f.line || 1,
        title: f.title,
        whatIsWrong: f.description,
        fixRequired: fixAdvice(f, stackTag),
        snippet,
        lineContent,
      });
    }
    return lines;
  },
};

import { structuredPatch } from 'diff';

export interface PatchHunk {
  oldStart: number;
  oldLines: number;
  newStart: number;
  newLines: number;
  /** Each line starts with ' ', '-' or '+'. Trailing CRs are stripped for display. */
  lines: string[];
}

export interface FilePatch {
  hunks: PatchHunk[];
  additions: number;
  deletions: number;
  unified: string;
}

/** Structured and unified diff for one file, ready for a before/after viewer. */
export function filePatch(path: string, before: string, after: string, context = 3): FilePatch {
  const patch = structuredPatch(`a/${path}`, `b/${path}`, before, after, 'original', 'fixed', { context });
  let additions = 0;
  let deletions = 0;

  const hunks: PatchHunk[] = patch.hunks.map((h) => {
    const lines = h.lines.filter((l) => !l.startsWith('\\')).map((l) => l.replace(/\r$/, ''));
    for (const l of lines) {
      if (l[0] === '+') additions += 1;
      else if (l[0] === '-') deletions += 1;
    }
    return { oldStart: h.oldStart, oldLines: h.oldLines, newStart: h.newStart, newLines: h.newLines, lines };
  });

  const unified = [
    `--- a/${path}`,
    `+++ b/${path}`,
    ...hunks.flatMap((h) => [`@@ -${h.oldStart},${h.oldLines} +${h.newStart},${h.newLines} @@`, ...h.lines]),
  ].join('\n');

  return { hunks, additions, deletions, unified: `${unified}\n` };
}

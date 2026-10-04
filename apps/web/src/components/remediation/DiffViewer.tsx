'use client';

import { useMemo } from 'react';
import { countLines, highlightLines, type Segment } from '@/lib/highlight';
import type { FileChangeView, PatchHunk } from '@/lib/remediationApi';
import { Segments } from './Segments';

type Side = { line: number; kind: 'del' | 'add' | 'ctx' } | null;

export type DiffRow = { kind: 'line'; before: Side; after: Side } | { kind: 'gap'; count: number };

/**
 * Aligns a unified patch into before/after rows in one pass: each run of
 * removed lines is paired with the run of added lines that follows it, and
 * unchanged stretches between hunks collapse into a single gap row.
 */
export function alignHunks(hunks: readonly PatchHunk[], beforeLineCount: number): DiffRow[] {
  const rows: DiffRow[] = [];
  let nextOld = 1;

  for (const h of hunks) {
    let oldLine = h.oldLines === 0 ? h.oldStart + 1 : h.oldStart;
    let newLine = h.newLines === 0 ? h.newStart + 1 : h.newStart;
    if (oldLine > nextOld) rows.push({ kind: 'gap', count: oldLine - nextOld });

    let i = 0;
    while (i < h.lines.length) {
      const mark = h.lines[i][0];
      if (mark !== '-' && mark !== '+') {
        rows.push({ kind: 'line', before: { line: oldLine++, kind: 'ctx' }, after: { line: newLine++, kind: 'ctx' } });
        i += 1;
        continue;
      }
      const removed: number[] = [];
      const added: number[] = [];
      while (i < h.lines.length && h.lines[i][0] === '-') {
        removed.push(oldLine++);
        i += 1;
      }
      while (i < h.lines.length && h.lines[i][0] === '+') {
        added.push(newLine++);
        i += 1;
      }
      for (let k = 0; k < Math.max(removed.length, added.length); k++) {
        rows.push({
          kind: 'line',
          before: k < removed.length ? { line: removed[k], kind: 'del' } : null,
          after: k < added.length ? { line: added[k], kind: 'add' } : null,
        });
      }
    }
    nextOld = oldLine;
  }

  if (beforeLineCount >= nextOld) rows.push({ kind: 'gap', count: beforeLineCount - nextOld + 1 });
  return rows;
}

const MARKER = { del: '-', add: '+', ctx: ' ' } as const;
const SPOKEN = { del: 'Removed: ', add: 'Added: ', ctx: '' } as const;

/** Stage 4: before → after for one file, red deletions and green additions. */
export function DiffViewer({ file }: { file: FileChangeView }) {
  const before = useMemo(() => highlightLines(file.before, file.language), [file.before, file.language]);
  const after = useMemo(() => highlightLines(file.after, file.language), [file.after, file.language]);
  const rows = useMemo(() => alignHunks(file.hunks, countLines(file.before)), [file.hunks, file.before]);

  return (
    <div className="diff-file">
      <div className="diff-file-head">
        <span className="file-path">{file.path}</span>
        <span className="diff-stat" aria-label={`${file.additions} lines added, ${file.deletions} lines removed`}>
          <span className="diff-stat-add">+{file.additions}</span> <span className="diff-stat-del">-{file.deletions}</span>
        </span>
        {file.helpersAdded.length > 0 && (
          <span className="badge badge-ai">Adds {file.helpersAdded.map((h) => h.name).join(', ')}</span>
        )}
      </div>
      <div className="diff-scroll" role="region" aria-label={`Before and after for ${file.path}`} tabIndex={0}>
        <table className="diff-table">
          <colgroup>
            <col className="diff-col-num" />
            <col />
            <col className="diff-col-num" />
            <col />
          </colgroup>
          <thead>
            <tr>
              <th scope="colgroup" colSpan={2}>
                Before
              </th>
              <th scope="colgroup" colSpan={2}>
                After
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row, i) =>
              row.kind === 'gap' ? (
                <tr key={`gap-${i}`} className="diff-gap">
                  <td colSpan={4}>
                    ⋯ {row.count} unchanged line{row.count === 1 ? '' : 's'}
                  </td>
                </tr>
              ) : (
                <tr key={`line-${i}`}>
                  <Cell side={row.before} lines={before} />
                  <Cell side={row.after} lines={after} />
                </tr>
              )
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Cell({ side, lines }: { side: Side; lines: Segment[][] }) {
  if (!side) {
    return (
      <>
        <td className="diff-num diff-empty" />
        <td className="diff-code diff-empty" />
      </>
    );
  }
  const kindClass = `diff-${side.kind}`;
  return (
    <>
      <td className={`diff-num ${kindClass}`}>{side.line}</td>
      <td className={`diff-code ${kindClass}`}>
        <span className="diff-marker" aria-hidden="true">
          {MARKER[side.kind]}
        </span>
        {SPOKEN[side.kind] && <span className="sr-only">{SPOKEN[side.kind]}</span>}
        <Segments segments={lines[side.line - 1] ?? []} />
      </td>
    </>
  );
}

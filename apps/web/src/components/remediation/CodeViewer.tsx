'use client';

import { useMemo } from 'react';
import { highlightLines } from '@/lib/highlight';
import type { CodeWindow, Language } from '@/lib/remediationApi';
import { Segments } from './Segments';

type Props = {
  codeWindow: CodeWindow;
  language: Language;
  label: string;
};

/** Read-only, line-numbered, syntax-highlighted code with the flagged range marked. */
export function CodeViewer({ codeWindow, language, label }: Props) {
  const lines = useMemo(() => highlightLines(codeWindow.lines.join('\n'), language), [codeWindow.lines, language]);

  return (
    <div className="code-view" role="region" aria-label={label} tabIndex={0}>
      <pre className="code-view-pre">
        <code>
          {lines.map((segments, i) => {
            const n = codeWindow.startLine + i;
            const flagged = n >= codeWindow.flaggedStart && n <= codeWindow.flaggedEnd;
            return (
              <span key={n} className={flagged ? 'code-line code-line-flagged' : 'code-line'}>
                <span className="code-gutter" aria-hidden="true">
                  {n}
                </span>
                <span className="code-text">
                  {flagged && <span className="sr-only">Flagged line {n}: </span>}
                  <Segments segments={segments} />
                </span>
              </span>
            );
          })}
        </code>
      </pre>
    </div>
  );
}

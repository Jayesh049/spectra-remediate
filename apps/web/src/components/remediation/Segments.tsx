'use client';

import { Fragment } from 'react';
import type { Segment } from '@/lib/highlight';

/** Renders one highlighted line. Empty lines keep their height. */
export function Segments({ segments }: { segments: Segment[] }) {
  if (!segments.length) return <>{' '}</>;
  return (
    <>
      {segments.map((s, i) =>
        s.className ? (
          <span key={i} className={s.className}>
            {s.text}
          </span>
        ) : (
          <Fragment key={i}>{s.text}</Fragment>
        )
      )}
    </>
  );
}

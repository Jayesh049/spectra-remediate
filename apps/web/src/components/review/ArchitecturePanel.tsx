'use client';

import type { CodebaseReview } from './types';

type Props = {
  review: CodebaseReview;
};

/** Task 2 UI — architecture topology (SRP). */
export function ArchitecturePanel({ review }: Props) {
  const nodes = review.architecture.nodes;
  const nodeW = 118;
  const gap = 56;
  const nodeX = (i: number) => 36 + i * (nodeW + gap);
  const nodeY = 42;
  const svgW = Math.max(480, nodes.length * (nodeW + gap) + 24);

  return (
    <section className="panel review-panel">
      <div className="review-section-head">
        <h2 className="h2 review-kicker">Task 2 · This is the architecture</h2>
      </div>
      <div className="arch-canvas">
        <svg className="arch-svg" viewBox={`0 0 ${svgW} 148`} role="img" aria-label="Architecture topology">
          {review.architecture.edges.map((e, i) => {
            const from = nodes.findIndex((n) => n.id === e.from);
            const to = nodes.findIndex((n) => n.id === e.to);
            if (from < 0 || to < 0) return null;
            const x1 = nodeX(from) + nodeW;
            const x2 = nodeX(to);
            const mid = (x1 + x2) / 2;
            return (
              <g key={`${e.from}-${e.to}-${i}`}>
                <line x1={x1} y1={nodeY + 28} x2={x2} y2={nodeY + 28} className="arch-edge" />
                <polygon
                  points={`${mid + 6},${nodeY + 28} ${mid - 4},${nodeY + 22} ${mid - 4},${nodeY + 34}`}
                  className="arch-arrow"
                />
              </g>
            );
          })}
          {nodes.map((n, i) => (
            <g key={n.id} transform={`translate(${nodeX(i)}, ${nodeY})`}>
              <rect width={nodeW} height={56} rx={3} className={`arch-node arch-node-${n.kind}`} />
              <text x={nodeW / 2} y={22} textAnchor="middle" className="arch-node-kind">
                {n.kind.toUpperCase()}
              </text>
              <text x={nodeW / 2} y={40} textAnchor="middle" className="arch-node-label">
                {n.label}
              </text>
            </g>
          ))}
        </svg>
      </div>
      <div className="arch-meta">
        <div>
          <div className="metric-label">Layers</div>
          <div className="chip-row">
            {review.architecture.layers.map((l) => (
              <span key={l} className="badge layer-chip">
                {l}
              </span>
            ))}
          </div>
        </div>
        <div>
          <div className="metric-label">Entry points</div>
          <ul className="entry-list">
            {(review.architecture.entryPoints.length
              ? review.architecture.entryPoints.slice(0, 6)
              : ['—']
            ).map((p) => (
              <li key={p}>
                <span className="entry-dot" />
                {p}
              </li>
            ))}
          </ul>
        </div>
        <div>
          <div className="metric-label">Data stores</div>
          <ul className="entry-list">
            {(review.architecture.dataStores.length ? review.architecture.dataStores : ['—']).map(
              (p) => (
                <li key={p}>
                  <span className="entry-dot" />
                  {p}
                </li>
              )
            )}
          </ul>
        </div>
      </div>
    </section>
  );
}

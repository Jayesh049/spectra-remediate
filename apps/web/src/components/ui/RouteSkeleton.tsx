'use client';

/** Layout-faithful loading chrome for console pages. */
export function RouteSkeleton({ rows = 4, title = true }: { rows?: number; title?: boolean }) {
  return (
    <div className="content" data-testid="route-skeleton" aria-busy="true" aria-live="polite">
      {title ? (
        <div style={{ marginBottom: 16 }}>
          <div className="skeleton" style={{ height: 28, width: '40%', marginBottom: 8 }} />
          <div className="skeleton" style={{ height: 14, width: '70%' }} />
        </div>
      ) : null}
      <div className="status-tiles" style={{ marginBottom: 16 }}>
        {[0, 1, 2].map((i) => (
          <div key={i} className="skeleton" style={{ height: 64, borderRadius: 8 }} />
        ))}
      </div>
      <div className="table-wrap">
        <table className="table">
          <tbody>
            {Array.from({ length: rows }).map((_, i) => (
              <tr key={i}>
                <td colSpan={4}>
                  <div className="skeleton" style={{ height: 14, width: `${70 - i * 8}%` }} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <span className="sr-only">Loading</span>
    </div>
  );
}

export function InlineBusy({ label = 'Working…' }: { label?: string }) {
  return (
    <span className="muted" data-testid="inline-busy" aria-live="polite">
      {label}
    </span>
  );
}

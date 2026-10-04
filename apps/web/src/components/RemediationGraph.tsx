'use client';

export type FileChange = {
  path: string;
  findingIds: string[];
  summary: string;
  unifiedDiff: string;
};

export type GraphFinding = {
  id: string;
  type: string;
  cweId: string;
  severity: string;
  status: string;
  title?: string;
  file?: string;
};

function statusLabel(status: string): string {
  if (status === 'verified_fixed' || status === 'bundle_ready') return 'FIXED';
  if (status === 'pr_opened') return 'PR OPENED';
  if (status === 'verification_failed') return 'VERIFY FAILED';
  if (status === 'dismissed') return 'DISMISSED';
  return 'OPEN';
}

function isFixed(status: string): boolean {
  return ['verified_fixed', 'bundle_ready', 'pr_opened'].includes(status);
}

function fileName(path: string): string {
  const parts = path.replace(/\\/g, '/').split('/');
  return parts[parts.length - 1] || path;
}

type Props = {
  finding: GraphFinding;
  fileChanges: FileChange[];
  selectedPath?: string | null;
  onSelectFile?: (path: string) => void;
  compact?: boolean;
};

/**
 * SPECTRA / theme2-style topology: vulnerability hub ↔ connected file nodes.
 */
export function RemediationGraph({
  finding,
  fileChanges,
  selectedPath,
  onSelectFile,
  compact,
}: Props) {
  const fixed = isFixed(finding.status);
  const files =
    fileChanges.length > 0
      ? fileChanges
      : finding.file
        ? [{ path: finding.file, findingIds: [finding.id], summary: 'Pending remediation', unifiedDiff: '' }]
        : [];

  const hubX = 120;
  const hubY = Math.max(140, 40 + files.length * 44);
  const fileX = 340;
  const startY = 40;
  const gap = Math.max(72, Math.min(100, 320 / Math.max(files.length, 1)));

  return (
    <div className={`rem-graph ${compact ? 'rem-graph-compact' : ''}`}>
      <div className="rem-graph-header">
        <span className="metric-label">Remediation map</span>
        <span className={`badge ${fixed ? 'badge-success' : 'badge-alert'}`}>
          {statusLabel(finding.status)}
        </span>
        {fixed && files.length > 0 && (
          <span className="muted">
            Vulnerability fixed in {files.length} file{files.length === 1 ? '' : 's'}
          </span>
        )}
      </div>

      <div className="rem-graph-canvas">
        <svg className="rem-graph-svg" viewBox={`0 0 520 ${Math.max(280, startY + files.length * gap + 40)}`} preserveAspectRatio="xMidYMid meet">
          {files.map((f, i) => {
            const fy = startY + i * gap + 28;
            const selected = selectedPath === f.path;
            return (
              <g key={f.path}>
                <line
                  x1={hubX + 70}
                  y1={hubY}
                  x2={fileX - 10}
                  y2={fy}
                  className={fixed ? 'rem-edge rem-edge-fixed' : 'rem-edge rem-edge-open'}
                />
                <circle cx={hubX + 70} cy={hubY} r={3.5} className="rem-join" />
                <circle cx={fileX - 10} cy={fy} r={3.5} className={selected ? 'rem-join rem-join-active' : 'rem-join'} />
              </g>
            );
          })}
        </svg>

        <div
          className={`rem-hub ${fixed ? 'rem-hub-fixed' : 'rem-hub-open'}`}
          style={{ top: hubY - 48, left: 24 }}
        >
          <div className="rem-hub-icon">{finding.type.slice(0, 4).toUpperCase()}</div>
          <div className="rem-hub-title">{finding.type.toUpperCase()}</div>
          <div className="muted">{finding.cweId}</div>
          <span className={`badge badge-${finding.severity === 'critical' ? 'critical' : 'high'}`}>
            {finding.severity}
          </span>
          <span className={`badge ${fixed ? 'badge-success' : 'badge-alert'}`}>
            {statusLabel(finding.status)}
          </span>
        </div>

        {files.map((f, i) => {
          const fy = startY + i * gap;
          const selected = selectedPath === f.path;
          return (
            <button
              key={f.path}
              type="button"
              className={`rem-file ${fixed ? 'rem-file-fixed' : 'rem-file-open'} ${selected ? 'rem-file-selected' : ''}`}
              style={{ top: fy, left: fileX }}
              onClick={() => onSelectFile?.(f.path)}
              title={f.path}
            >
              <div className="rem-file-name">{fileName(f.path)}</div>
              <div className="muted rem-file-path">{f.path}</div>
              {f.summary && <div className="rem-file-summary">{f.summary}</div>}
            </button>
          );
        })}
      </div>
    </div>
  );
}

type MultiProps = {
  hubs: Array<{
    finding: GraphFinding;
    fileChanges: FileChange[];
  }>;
  onSelectFindingFile?: (findingId: string, path: string) => void;
  selected?: { findingId: string; path: string } | null;
};

/** Project-scale map: multiple vulnerability hubs with file leaves */
export function ProjectRemediationMap({ hubs, onSelectFindingFile, selected }: MultiProps) {
  if (!hubs.length) {
    return <p className="muted">No findings to map yet — upload & scan a project.</p>;
  }

  return (
    <div className="stack-gap">
      {hubs.map(({ finding, fileChanges }) => (
        <div key={finding.id} className="panel rem-multi-hub">
          <RemediationGraph
            finding={finding}
            fileChanges={fileChanges}
            selectedPath={selected?.findingId === finding.id ? selected.path : null}
            onSelectFile={(path) => onSelectFindingFile?.(finding.id, path)}
            compact
          />
        </div>
      ))}
    </div>
  );
}

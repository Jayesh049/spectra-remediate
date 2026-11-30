'use client';

import { useLayoutEffect, useRef, useState } from 'react';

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
  if (status === 'verified_fixed') return 'FIXED';
  if (status === 'bundle_ready') return 'FIX READY';
  if (status === 'pr_opened') return 'PR OPENED';
  if (status === 'verification_failed') return 'VERIFY FAILED';
  if (status === 'dismissed') return 'NOT A PROBLEM';
  return 'OPEN';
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

/** Box sizes are fixed here and in the styles, so the lines can be drawn to their edges. */
const PAD = 24;
const HUB_W = 168;
const HUB_H = 172;
const FILE_H = 92;
const FILE_GAP = 16;
const STACK_BELOW = 560;

/**
 * SPECTRA / theme2-style topology: vulnerability hub ↔ connected file nodes. Boxes and lines are laid out
 * in the same pixel space, measured from the canvas, so a line always ends on the box it belongs to.
 */
export function RemediationGraph({ finding, fileChanges, selectedPath, onSelectFile, compact }: Props) {
  const canvas = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(640);

  useLayoutEffect(() => {
    const el = canvas.current;
    if (!el) return;
    const measure = () => setWidth(Math.round(el.clientWidth) || 640);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // A file node is "changed" only when a fix bundle really changed it; otherwise it is the finding's own file.
  const changed = fileChanges.length > 0;
  const files = changed
    ? fileChanges
    : finding.file
      ? [{ path: finding.file, findingIds: [finding.id], summary: 'Pending remediation', unifiedDiff: '' }]
      : [];

  const stacked = width < STACK_BELOW;
  const fileW = Math.min(280, Math.max(180, Math.round(width * 0.38)));
  const filesH = files.length * FILE_H + Math.max(0, files.length - 1) * FILE_GAP;
  const height = Math.max(compact ? 200 : 240, Math.max(HUB_H, filesH) + PAD * 2);
  const hubTop = Math.round((height - HUB_H) / 2);
  const hubRight = PAD + HUB_W;
  const hubMid = hubTop + HUB_H / 2;
  const fileLeft = width - PAD - fileW;
  const filesTop = Math.round((height - filesH) / 2);
  const fileTop = (i: number) => filesTop + i * (FILE_H + FILE_GAP);
  const edgeClass = changed ? 'rem-edge rem-edge-fixed' : 'rem-edge rem-edge-open';
  const fixedState = ['verified_fixed', 'bundle_ready'].includes(finding.status);

  return (
    <div className={`rem-graph ${compact ? 'rem-graph-compact' : ''} ${stacked ? 'rem-graph-stacked' : ''}`}>
      <div className="rem-graph-header">
        <span className="metric-label">Remediation map</span>
        <span className={`badge ${fixedState ? 'badge-success' : 'badge-alert'}`}>{statusLabel(finding.status)}</span>
        {changed ? (
          <span className="muted">
            Fix changes {files.length} file{files.length === 1 ? '' : 's'}
          </span>
        ) : (
          <span className="muted">No fix generated yet: the line shows where the vulnerability is</span>
        )}
      </div>

      <div className="rem-graph-canvas" ref={canvas} style={stacked ? undefined : { height }} data-testid="rem-canvas">
        {!stacked && (
          <svg className="rem-graph-svg" width={width} height={height} aria-hidden="true">
            {files.map((f, i) => {
              const y = fileTop(i) + FILE_H / 2;
              const bend = Math.max(24, (fileLeft - hubRight) / 2);
              const selected = selectedPath === f.path;
              return (
                <g key={f.path} data-testid="rem-edge">
                  <path d={`M ${hubRight} ${hubMid} C ${hubRight + bend} ${hubMid}, ${fileLeft - bend} ${y}, ${fileLeft} ${y}`} className={edgeClass} />
                  <circle cx={hubRight} cy={hubMid} r={3.5} className="rem-join" />
                  <circle cx={fileLeft} cy={y} r={3.5} className={selected ? 'rem-join rem-join-active' : 'rem-join'} />
                </g>
              );
            })}
          </svg>
        )}

        <div
          className={`rem-hub ${fixedState ? 'rem-hub-fixed' : 'rem-hub-open'}`}
          style={stacked ? undefined : { top: hubTop, left: PAD, width: HUB_W, height: HUB_H }}
          data-testid="rem-hub"
        >
          <div className="rem-hub-icon">{finding.type.slice(0, 4).toUpperCase()}</div>
          <div className="rem-hub-title">{finding.type.toUpperCase()}</div>
          <div className="muted">{finding.cweId}</div>
          <span className={`badge badge-${finding.severity === 'critical' ? 'critical' : 'high'}`}>{finding.severity}</span>
          <span className={`badge ${fixedState ? 'badge-success' : 'badge-alert'}`}>{statusLabel(finding.status)}</span>
        </div>

        {files.map((f, i) => {
          const selected = selectedPath === f.path;
          return (
            <button
              key={f.path}
              type="button"
              className={`rem-file ${changed ? 'rem-file-fixed' : 'rem-file-open'} ${selected ? 'rem-file-selected' : ''}`}
              style={stacked ? undefined : { top: fileTop(i), left: fileLeft, width: fileW, height: FILE_H }}
              onClick={() => onSelectFile?.(f.path)}
              title={f.path}
              data-testid="rem-file"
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

'use client';

import { FormEvent, useId, useRef, useState } from 'react';
import { api } from '@/lib/api';
import type { UploadProgress } from '@/hooks/useRemediationWorkflow';
import type { AnalysisProgress, AnalyzeInput, ProjectOption } from '@/lib/remediationApi';
import { AnalysisProgressPanel } from './AnalysisProgress';
import { ProjectCleanup } from './ProjectCleanup';
import { capacityProblem, formatBytes, MAX_FOLDER_FILES, MAX_UPLOAD_BYTES, uploadProblem, withoutVendored, type UploadCapacity } from '@/lib/uploads';

type Mode = 'zip' | 'folder' | 'project';

const MODES: Array<{ key: Mode; label: string }> = [
  { key: 'zip', label: 'Upload ZIP' },
  { key: 'folder', label: 'Upload folder' },
  { key: 'project', label: 'Existing project' },
];

/** Non-standard but universally supported attributes for choosing a whole folder. */
const FOLDER_ATTRS = { webkitdirectory: '', directory: '' } as Record<string, string>;

type Props = {
  projects: ProjectOption[];
  busy: boolean;
  onAnalyze: (input: AnalyzeInput) => void;
  /** Set while an analysis runs, so the panel can show which step it is on. */
  analyzing?: { upload: UploadProgress | null; progress: AnalysisProgress | null } | null;
  /** Called after an uploaded project's files, or the project itself, were removed. */
  onProjectsChanged?: () => void;
};

/** Stage 1: pick a codebase. Reuses the Upload page's picker markup and styling. */
export function AnalyzePanel({ projects, busy, onAnalyze, analyzing = null, onProjectsChanged }: Props) {
  const [mode, setMode] = useState<Mode>('zip');
  const [zip, setZip] = useState<File | null>(null);
  const [folder, setFolder] = useState<File[]>([]);
  // Vendored and build folders are not sent: the API would only throw them away.
  const [leftOut, setLeftOut] = useState({ files: 0, bytes: 0 });
  const [projectId, setProjectId] = useState('');
  const [name, setName] = useState('');
  const [problem, setProblem] = useState('');
  const zipRef = useRef<HTMLInputElement>(null);
  const folderRef = useRef<HTMLInputElement>(null);
  const headingId = useId();

  const usable = projects.filter((p) => p.hasSource);
  const folderRoot = folder[0]?.webkitRelativePath?.split('/')[0];

  const [checking, setChecking] = useState(false);

  /** Asked before anything is sent: a full server disk is reported now, not after gigabytes. */
  async function serverCanTake(bytes: number): Promise<boolean> {
    setChecking(true);
    try {
      const refused = await capacityProblem(bytes, () => api<UploadCapacity>('/uploads/capacity'));
      if (refused) setProblem(refused);
      return !refused;
    } finally {
      setChecking(false);
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setProblem('');
    const label = name.trim() || undefined;
    if (mode === 'zip') {
      if (!zip) return setProblem('Choose a .zip file of your codebase.');
      const tooBig = uploadProblem(zip.size);
      if (tooBig) return setProblem(tooBig);
      if (!(await serverCanTake(zip.size))) return;
      onAnalyze({ kind: 'zip', file: zip, name: label });
    } else if (mode === 'folder') {
      if (!folder.length) return setProblem(leftOut.files ? 'Everything in this folder is vendored or build output; choose the project folder itself.' : 'Choose a folder to upload.');
      if (folder.length > MAX_FOLDER_FILES) {
        return setProblem(`This folder has ${folder.length.toLocaleString()} files; folders are limited to ${MAX_FOLDER_FILES.toLocaleString()}. Upload it as a ZIP instead.`);
      }
      const bytes = folder.reduce((sum, f) => sum + f.size, 0);
      const tooBig = uploadProblem(bytes);
      if (tooBig) return setProblem(tooBig);
      if (!(await serverCanTake(bytes))) return;
      onAnalyze({ kind: 'folder', files: folder, name: label });
    } else {
      if (!projectId) return setProblem('Choose a project.');
      onAnalyze({ kind: 'project', projectId });
    }
  }

  return (
    <form className="panel upload-panel" onSubmit={submit} aria-labelledby={headingId}>
      <h2 id={headingId} className="h2 review-kicker">
        1 · Analyze code
      </h2>
      <p className="muted">
        Upload a codebase or pick one you already uploaded. It is searched for the files and lines that are
        open to attack. Nothing is changed.
      </p>

      <div className="phase-tabs analyze-modes" role="group" aria-label="Where the code comes from">
        {MODES.map((m) => (
          <button
            key={m.key}
            type="button"
            className={`phase-tab ${mode === m.key ? 'phase-tab-active' : ''}`}
            aria-pressed={mode === m.key}
            onClick={() => {
              setMode(m.key);
              setProblem('');
            }}
          >
            {m.label}
          </button>
        ))}
      </div>

      {mode === 'zip' && (
        <div className="upload-field">
          <span className="upload-label">Project ZIP</span>
          <div className="file-picker">
            <span className="file-picker-icon" aria-hidden="true">
              ▤
            </span>
            <span className="file-picker-name">{zip ? `${zip.name} · ${formatBytes(zip.size)}` : 'No file chosen'}</span>
            <input
              ref={zipRef}
              className="file-picker-input"
              type="file"
              accept=".zip"
              aria-label="Project ZIP"
              onChange={(e) => setZip(e.target.files?.[0] ?? null)}
            />
            <button type="button" className="ghost-btn file-picker-btn" onClick={() => zipRef.current?.click()}>
              Choose file
            </button>
          </div>
        </div>
      )}

      {mode === 'folder' && (
        <div className="upload-field">
          <span className="upload-label">Project folder</span>
          <div className="file-picker">
            <span className="file-picker-icon" aria-hidden="true">
              ▤
            </span>
            <span className="file-picker-name">
              {folder.length || leftOut.files
                ? `${folderRoot || 'Folder'} · ${folder.length.toLocaleString()} files, ${formatBytes(folder.reduce((sum, f) => sum + f.size, 0))}`
                : 'No folder chosen'}
            </span>
            <input
              ref={folderRef}
              className="file-picker-input"
              type="file"
              multiple
              aria-label="Project folder"
              {...FOLDER_ATTRS}
              onChange={(e) => {
                const picked = withoutVendored(Array.from(e.target.files ?? []));
                setFolder(picked.files);
                setLeftOut({ files: picked.leftOut, bytes: picked.leftOutBytes });
              }}
            />
            <button type="button" className="ghost-btn file-picker-btn" onClick={() => folderRef.current?.click()}>
              Choose folder
            </button>
          </div>
        </div>
      )}

      {mode !== 'project' && (
        <p className="muted upload-hint" data-testid="upload-hint">
          Up to {formatBytes(MAX_UPLOAD_BYTES)}. node_modules, .git and build folders are skipped: they are not your code and the
          scan never reads them.
          {mode === 'folder' && leftOut.files > 0
            ? ` ${leftOut.files.toLocaleString()} vendored or build files (${formatBytes(leftOut.bytes)}) will not be sent.`
            : ''}
        </p>
      )}

      {mode === 'project' && (
        <label className="upload-field">
          <span className="upload-label">Uploaded project</span>
          <select className="select" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
            <option value="">{usable.length ? 'Choose a project' : 'No uploaded projects yet'}</option>
            {usable.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} · {new Date(p.createdAt).toLocaleDateString()}
              </option>
            ))}
          </select>
        </label>
      )}

      {mode === 'project' && onProjectsChanged && (
        <ProjectCleanup
          projects={projects}
          onChanged={() => {
            setProjectId('');
            onProjectsChanged();
          }}
        />
      )}

      {mode !== 'project' && (
        <label className="upload-field">
          <span className="upload-label">Display name (optional)</span>
          <input
            className="input"
            value={name}
            maxLength={120}
            placeholder="e.g. payments-api"
            onChange={(e) => setName(e.target.value)}
          />
        </label>
      )}

      {problem && (
        <div className="error" role="alert">
          {problem}
        </div>
      )}

      <div className="upload-actions">
        <button className="btn btn-upload" type="submit" disabled={busy || checking}>
          {busy ? 'Analyzing…' : checking ? 'Checking the server…' : 'Analyze code'}
        </button>
      </div>

      {busy && analyzing && <AnalysisProgressPanel upload={analyzing.upload} progress={analyzing.progress} />}
    </form>
  );
}

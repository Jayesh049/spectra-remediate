'use client';

import { FormEvent, useRef } from 'react';
import { CodebaseReviewPanel } from '@/components/review';
import { VariantSolutionsPanel } from '@/components/VariantSolutionsPanel';
import { useProjectUploadReview } from '@/hooks/useProjectUploadReview';

/** Presentational upload page — workflow lives in the hook (SRP). */
export default function UploadPage() {
  const fileRef = useRef<HTMLInputElement>(null);
  const {
    file,
    setFile,
    name,
    setName,
    stagingUrl,
    setStagingUrl,
    status,
    error,
    project,
    review,
    reviewLoading,
    findingCount,
    busy,
    scanDone,
    uploadAndScan,
    generateBundle,
  } = useProjectUploadReview();

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    await uploadAndScan();
  }

  return (
    <div className="page-shell stack-gap upload-page">
      <div className="upload-hero-head">
        <h1 className="h1">Upload Project</h1>
        <p className="muted">
          Structured pipeline: inventory → architecture → security → quality → fixed ZIP (same
          remediate flow)
        </p>
      </div>

      <form className="panel upload-panel" onSubmit={onSubmit}>
        <label className="upload-field">
          <span className="upload-label">Project ZIP</span>
          <div className="file-picker">
            <span className="file-picker-icon" aria-hidden>
              ▤
            </span>
            <span className="file-picker-name">{file ? file.name : 'No file chosen'}</span>
            <input
              ref={fileRef}
              className="file-picker-input"
              type="file"
              accept=".zip"
              onChange={(e) => setFile(e.target.files?.[0] || null)}
            />
            <button
              type="button"
              className="ghost-btn file-picker-btn"
              onClick={() => fileRef.current?.click()}
            >
              Choose file
            </button>
          </div>
        </label>

        <label className="upload-field">
          <span className="upload-label">Display name</span>
          <input
            className="input"
            placeholder="e.g. my-app-v1"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </label>

        <label className="upload-field">
          <span className="upload-label">Staging URL</span>
          <input
            className="input"
            placeholder="e.g. https://staging.example.com"
            value={stagingUrl}
            onChange={(e) => setStagingUrl(e.target.value)}
          />
        </label>

        {error && <div className="error">{error}</div>}
        {status && (
          <div className={`upload-status ${scanDone ? 'upload-status-ok' : ''}`}>
            {scanDone && <span className="status-check">✓</span>}
            <span>{status}</span>
          </div>
        )}

        <div className="upload-actions">
          <button className="btn btn-upload" type="submit" disabled={busy}>
            Upload & scan
          </button>
          {project && (
            <button
              className="ghost-btn btn-bundle"
              type="button"
              onClick={generateBundle}
              disabled={busy}
            >
              Generate fixed ZIP + SECURITY_CHANGES
            </button>
          )}
        </div>
      </form>

      {reviewLoading && (
        <div className="panel review-loading">Loading structured codebase review tasks…</div>
      )}
      {review && (
        <CodebaseReviewPanel
          review={review}
          findingCount={findingCount}
          onGenerateBundle={project ? generateBundle : undefined}
        />
      )}
      {project && <VariantSolutionsPanel projectId={project.id} />}
    </div>
  );
}

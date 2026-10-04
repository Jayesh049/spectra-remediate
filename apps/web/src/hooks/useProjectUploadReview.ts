'use client';

import { useCallback, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, apiUpload, getToken } from '@/lib/api';
import { capacityProblem, uploadLabel, uploadProblem, type UploadCapacity } from '@/lib/uploads';
import type { CodebaseReview } from '@/components/review';

export type UploadFormState = {
  file: File | null;
  name: string;
  stagingUrl: string;
};

/**
 * Application hook — upload / scan / review / bundle orchestration.
 * Keeps the page component presentational (SRP).
 */
export function useProjectUploadReview() {
  const router = useRouter();
  const [file, setFile] = useState<File | null>(null);
  const [name, setName] = useState('');
  const [stagingUrl, setStagingUrl] = useState('');
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');
  const [project, setProject] = useState<{ id: string } | null>(null);
  const [review, setReview] = useState<CodebaseReview | null>(null);
  const [reviewLoading, setReviewLoading] = useState(false);
  const [findingCount, setFindingCount] = useState(0);
  const [busy, setBusy] = useState(false);

  const scanDone = Boolean(review) || status.toLowerCase().includes('scan complete');

  const loadReview = useCallback(async (projectId: string) => {
    setReviewLoading(true);
    try {
      const data = await api<{ review: CodebaseReview }>(`/projects/${projectId}/codebase-review`);
      setReview(data.review);
    } catch (err: any) {
      setError(err.message || 'Review failed');
    } finally {
      setReviewLoading(false);
    }
  }, []);

  const uploadAndScan = useCallback(async () => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    if (!file) {
      setError('Choose a ZIP file');
      return;
    }
    const tooBig = uploadProblem(file.size) ?? (await capacityProblem(file.size, () => api<UploadCapacity>('/uploads/capacity')));
    if (tooBig) {
      setError(tooBig);
      return;
    }
    setError('');
    setReview(null);
    setBusy(true);
    setStatus('Uploading…');
    try {
      // Fields before the file: the API reads the upload as a stream, in order.
      const fd = new FormData();
      if (name) fd.append('name', name);
      if (stagingUrl) fd.append('stagingUrl', stagingUrl);
      fd.append('file', file);
      const data = await apiUpload<{ project: { id: string } }>('/projects/upload', fd, (sent, total) =>
        setStatus(uploadLabel(sent, total))
      );
      setProject(data.project);
      setStatus('Uploaded. Running scan…');
      const scan = await api(`/projects/${data.project.id}/scan`, { method: 'POST' });
      setFindingCount(scan.findings.length);
      setStatus(
        `Scan complete — ${scan.findings.length} finding(s). Building architecture + line review…`
      );
      await loadReview(data.project.id);
      setStatus(`Scan complete — ${scan.findings.length} finding(s). Review ready.`);
    } catch (err: any) {
      setError(err.message);
      setStatus('');
    } finally {
      setBusy(false);
    }
  }, [file, name, stagingUrl, loadReview, router]);

  const generateBundle = useCallback(async () => {
    if (!project) return;
    setBusy(true);
    setStatus('Generating fixed ZIP + SECURITY_CHANGES…');
    try {
      const r = await api(`/projects/${project.id}/remediate/bundle`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      setStatus(`Bundle ${r.bundle.id} ready — go to Downloads.`);
      router.push('/downloads');
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }, [project, router]);

  return {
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
  };
}

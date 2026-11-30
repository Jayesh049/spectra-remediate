/**
 * Worker runtime entrypoint exported by @aisecurity/api/worker so @aisecurity/worker executes the
 * same tenant-scoped job runner without duplicating scan logic.
 */
export { claimJob, runJob, drainScanJobs, startScanJobRunner } from './services/scan/jobRunner';
export type { ClaimedJob, RunJobResult, ScanJobPayload, RunnerHandle } from './services/scan/jobRunner';
export { closePools } from './db/pg';

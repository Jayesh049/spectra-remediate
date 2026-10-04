/**
 * Hard limits for anything that comes from a customer repository (Phase 1, WP-1.1).
 *
 * A repository is untrusted input. Every limit here exists because some archive, somewhere, is
 * built to break the thing that opens it: an archive that unpacks to terabytes, a million tiny
 * files, a path that points outside the folder, a single minified line that stalls a parser.
 * Limits are checked from the sizes declared in the archive before any bytes are written.
 */
export interface IngestLimits {
  /** Everything unpacked, together. */
  maxTotalBytes: number;
  /** One file. Larger files are skipped, not a reason to refuse the archive. */
  maxFileBytes: number;
  /** Entries in the archive, links and directories included. */
  maxMembers: number;
  /** Path segments below the archive root. */
  maxDepth: number;
  /** Bytes read from the compressed archive itself. */
  maxArchiveBytes: number;
  /** Wall clock for unpacking. */
  unpackDeadlineMs: number;
  /** A file bigger than this is not analysed, though it is still unpacked. */
  maxAnalysisFileBytes: number;
  /** Wall clock for the analysis of one repository. */
  analysisDeadlineMs: number;
  /** A config or other text file bigger than this is not searched for secrets. */
  maxTextFileBytes: number;
  /** Lockfiles are routinely megabytes; this is their own, larger ceiling. */
  maxLockfileBytes: number;
  /** Everything read from one repository into memory, together. Past this, files are skipped and counted. */
  maxRepositoryReadBytes: number;
}

export const DEFAULT_LIMITS: IngestLimits = {
  maxTotalBytes: 2 * 1024 ** 3,
  maxFileBytes: 50 * 1024 ** 2,
  maxMembers: 200_000,
  maxDepth: 64,
  maxArchiveBytes: 1024 ** 3,
  unpackDeadlineMs: 120_000,
  maxAnalysisFileBytes: 1024 ** 2,
  analysisDeadlineMs: 900_000,
  maxTextFileBytes: 5 * 1024 ** 2,
  maxLockfileBytes: 30 * 1024 ** 2,
  maxRepositoryReadBytes: 256 * 1024 ** 2,
};

/**
 * Uploads (a ZIP or a folder, from the console): up to 10 GB each (28 Sep 2026), streamed to disk as
 * they arrive and never held in memory. AISE_MAX_UPLOAD_BYTES changes it.
 */
export const DEFAULT_MAX_UPLOAD_BYTES = 10 * 1024 ** 3;

export function maxUploadBytes(): number {
  const value = Number(process.env.AISE_MAX_UPLOAD_BYTES);
  return Number.isFinite(value) && value > 0 ? value : DEFAULT_MAX_UPLOAD_BYTES;
}

/**
 * Unpacking an upload. The archive may be as large as an upload; what is written (vendored folders
 * and oversized files left out) may be up to twice that, over many more members than a GitHub
 * tarball, and within half an hour.
 */
export function uploadLimits(): IngestLimits {
  const upload = maxUploadBytes();
  return limitsFromEnv({
    maxArchiveBytes: upload,
    maxTotalBytes: Number(process.env.AISE_MAX_UPLOAD_UNPACKED_BYTES) || Math.max(upload * 2, DEFAULT_LIMITS.maxTotalBytes),
    maxMembers: Number(process.env.AISE_MAX_UPLOAD_MEMBERS) || 3_000_000,
    unpackDeadlineMs: Number(process.env.AISE_UPLOAD_UNPACK_DEADLINE_MS) || 30 * 60_000,
  });
}

/** Refusal of a whole archive. Skipping one member is not this: that is counted and reported. */
export class UnsafeArchiveError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'UnsafeArchiveError';
    this.code = code;
  }
}

export function limitsFromEnv(overrides: Partial<IngestLimits> = {}): IngestLimits {
  const num = (name: string, fallback: number) => {
    const raw = process.env[name];
    const value = raw ? Number(raw) : NaN;
    return Number.isFinite(value) && value > 0 ? value : fallback;
  };
  return {
    maxTotalBytes: num('AISE_MAX_TOTAL_BYTES', DEFAULT_LIMITS.maxTotalBytes),
    maxFileBytes: num('AISE_MAX_FILE_BYTES', DEFAULT_LIMITS.maxFileBytes),
    maxMembers: num('AISE_MAX_MEMBERS', DEFAULT_LIMITS.maxMembers),
    maxDepth: num('AISE_MAX_DEPTH', DEFAULT_LIMITS.maxDepth),
    maxArchiveBytes: num('AISE_MAX_ARCHIVE_BYTES', DEFAULT_LIMITS.maxArchiveBytes),
    unpackDeadlineMs: num('AISE_UNPACK_DEADLINE_MS', DEFAULT_LIMITS.unpackDeadlineMs),
    maxAnalysisFileBytes: num('AISE_MAX_ANALYSIS_FILE_BYTES', DEFAULT_LIMITS.maxAnalysisFileBytes),
    analysisDeadlineMs: num('AISE_ANALYSIS_DEADLINE_MS', DEFAULT_LIMITS.analysisDeadlineMs),
    maxTextFileBytes: num('AISE_MAX_TEXT_FILE_BYTES', DEFAULT_LIMITS.maxTextFileBytes),
    maxLockfileBytes: num('AISE_MAX_LOCKFILE_BYTES', DEFAULT_LIMITS.maxLockfileBytes),
    maxRepositoryReadBytes: num('AISE_MAX_REPOSITORY_READ_BYTES', DEFAULT_LIMITS.maxRepositoryReadBytes),
    ...overrides,
  };
}

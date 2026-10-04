export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type FindingType = 'sqli' | 'nosqli' | 'xss';

export type FindingSource = 'sast' | 'dast' | 'sca';

export type DeliveryMode = 'git_pr' | 'folder_bundle';

export type FindingStatus =
  | 'open'
  | 'pr_opened'
  | 'bundle_ready'
  | 'verified_fixed'
  | 'verification_failed'
  | 'dismissed';

export type BackendStack = 'node-mongo' | 'dotnet-ef' | 'none';
export type FrontendStack = 'react' | 'angular' | 'none';

export interface StackProfile {
  backend: BackendStack;
  frontend: FrontendStack;
}

export interface Finding {
  id: string;
  tenantId: string;
  projectId: string;
  deliveryMode: DeliveryMode;
  type: FindingType;
  severity: Severity;
  cweId: string;
  title: string;
  description: string;
  file?: string;
  line?: number;
  endpoint?: string;
  payloadUsed?: string;
  stackProfile: StackProfile;
  source: FindingSource;
  status: FindingStatus;
  prUrl?: string;
  bundleId?: string;
  evidenceUrls: string[];
  needsExtraReview?: boolean;
  /** Soft AI triage metadata (never invents findings). */
  ai?: {
    confidence: number;
    likelyFalsePositive: boolean;
    priorityRank: number;
    rationale: string;
    provider: string;
    model?: string;
    triagedAt: string;
  };
  createdAt: string;
  updatedAt: string;
}

export interface FixBundleFileChange {
  path: string;
  findingIds: string[];
  summary: string;
  unifiedDiff: string;
}

export interface FixBundle {
  id: string;
  tenantId: string;
  projectId: string;
  originalArtifactKey: string;
  fixedArtifactKey: string;
  changelogKey: string;
  filesChanged: FixBundleFileChange[];
  expiresAt: string;
  createdAt: string;
}

export interface SecurityChangeEntry {
  findingId: string;
  type: FindingType;
  severity: Severity;
  cweId: string;
  file: string;
  line?: number;
  whatWasWrong: string;
  whatWeChanged: string;
}

export interface AttackSignal {
  tenantId: string;
  ip: string;
  score: number;
  signatures: string[];
  blockedAt?: string;
  blockMode?: 'temporary' | 'permanent';
}

export const CWE_BY_TYPE: Record<FindingType, string> = {
  sqli: 'CWE-89',
  nosqli: 'CWE-943',
  xss: 'CWE-79',
};

export function detectStackFromManifest(files: {
  hasPackageJson?: boolean;
  hasMongoose?: boolean;
  hasReact?: boolean;
  hasAngular?: boolean;
  hasCsproj?: boolean;
  hasEfCore?: boolean;
}): StackProfile {
  let backend: BackendStack = 'none';
  let frontend: FrontendStack = 'none';

  if (files.hasCsproj && files.hasEfCore) backend = 'dotnet-ef';
  else if (files.hasPackageJson && files.hasMongoose) backend = 'node-mongo';
  else if (files.hasPackageJson) backend = 'node-mongo';

  if (files.hasAngular) frontend = 'angular';
  else if (files.hasReact) frontend = 'react';

  return { backend, frontend };
}

/**
 * From a stored finding to risk engine inputs, and from the engine's answer to what SPECTRA stores
 * (Phase 2, WP-2.3).
 *
 * The engine (engine.ts) is the starter-kit original and stays that way. This file holds what SPECTRA
 * knows and the original does not: which signals a scan actually has for each kind of finding, the
 * malicious-package and hygiene overrides, and wording that stays true to where an input came from.
 * A reason line must never claim more than the evidence: a SPECTRA safe probe is not "being probed in
 * production", and a project that serves requests is not proof that this exact handler does.
 *
 * Everything here is pure: the service loads the facts, this decides.
 */
import { EXPOSED_PATH, NON_PRODUCTION_PATH } from '../scan/risk';
import { isRuntimeProbedForProject } from '../traffic/ingest';
import {
  assess,
  bucketName,
  Bucket,
  fixed2,
  type BucketName,
  type Confidence,
  type Criticality,
  type Exposure,
  type Reach,
  type RiskInputs,
  type Severity,
} from './engine';

export type FindingKind = 'sast' | 'secret' | 'dependency' | 'hygiene' | 'runtime';

/** What the store knows about one finding, as the scoring query returns it. */
export interface FindingFacts {
  id: string;
  projectId: string;
  kind: FindingKind;
  ruleId: string;
  severity: string;
  confidence: string;
  cwe: number[];
  /** Where it was last seen; for a dependency, the manifest. */
  path: string | null;
  extra: Record<string, unknown>;
  /** Secrets only: seen in the history but no longer in the files. */
  inHistoryOnly: boolean | null;
  /** A .NET route reaches this code, according to the correlation evidence. */
  declaredRoute: boolean;
  /** CVE ids the dependency analyzer attached as evidence (analyzer-only rows carry no `extra`). */
  evidenceCves: string[];
  /** A SPECTRA safe probe confirmed it against the running application. */
  probed: boolean;
  /**
   * Phase 3: live traffic / ROUTE-PULSE saw this endpoint. Prefer setting this in the risk service
   * via `isRuntimeProbedPath(tenantId, ...)`. When omitted, assessFinding does a cheap project-scoped
   * TelemetryStore lookup on `path` (normalized).
   */
  runtimeProbed?: boolean;
  /** The reachability answer from the finding's latest scan, when one was recorded. */
  reach?: ReachFact | null;
  criticality: number;
}

export interface AdvisoryIntel {
  cvssScore: number | null;
  aliases: string[];
  isMalicious: boolean;
  hasSymbols: boolean;
}

export interface EpssIntel {
  epss: number;
  percentile: number;
  scoreDate: string;
  modelVersion: string;
}

export interface KevIntel {
  dateAdded: string;
  dueDate: string | null;
  ransomware: boolean;
}

/** The exploit intelligence for the findings being scored, looked up once for all of them. */
export interface ThreatIntel {
  advisories: Map<string, AdvisoryIntel>;
  epss: Map<string, EpssIntel>;
  kev: Map<string, KevIntel>;
}

/** Whether the project as a whole serves requests, worked out from the files a scan saw. */
export interface ProjectExposure {
  exposure: 'internet' | 'unknown';
  /** Production files that look like request handlers. */
  handlerFiles: number;
  /** One of them, to name in the reason. */
  example: string | null;
  /** Routes .NET semantics declared. */
  declaredRoutes: number;
}

export interface Settings {
  readilyExploitableCwes: ReadonlySet<number>;
  /** ALG_REACH_ENABLED: whether the stored reachability answers count toward a finding's risk. Default off. */
  reachEnabled?: boolean;
}

/** What the reachability analysis said about a dependency finding, from the latest scan that asked. */
export interface ReachFact {
  status: Reach;
  path: string[];
  locations: Array<{ qualname: string; path: string | null; line: number | null }>;
  approximate: boolean;
  note: string;
}

/** The reason line for a stored answer. Each one says only what the analysis showed. */
export function reachNote(answer: ReachFact): string {
  if (answer.status === 'reachable') {
    return `Reachable: ${answer.path.join(' -> ')}${answer.approximate ? ' (approximate: a method was matched by its name)' : ''}.`;
  }
  if (answer.status === 'not_reachable') return 'Not reachable: no entry point found by the analysis calls the vulnerable functions.';
  return `Reach unknown: ${answer.note || 'the analysis could not decide'}.`;
}

/** Where each input came from, kept with the score so a person can check it. */
export interface InputSources {
  cves: string[];
  epss: (EpssIntel & { cve: string }) | null;
  kev: (KevIntel & { cve: string }) | null;
  cvssFrom: 'advisory' | 'finding' | null;
  exposureFrom: 'non-production' | 'route' | 'path' | 'project' | 'credential' | 'runtime' | 'none';
}

export interface StoredInputs extends RiskInputs {
  sources: InputSources;
}

export interface FindingRisk {
  bucket: BucketName;
  bucketRank: number;
  score: number;
  override: 'malicious' | 'hygiene' | null;
  inputs: StoredInputs;
  reasons: string[];
  /** Where the inputs came from, in plain words. */
  notes: string[];
}

const SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low', 'info']);
const CONFIDENCES = new Set<Confidence>(['high', 'medium', 'low']);
const CVE_ID = /^CVE-\d{4}-\d{4,}$/;
const INTERNET_REASON = 'handler is internet-facing';

export function isProductionPath(path: string | null | undefined): boolean {
  return !path || !NON_PRODUCTION_PATH.test(path);
}

/** A production file that looks like it handles requests: a route, a controller, a server entry point. */
export function isHandlerPath(path: string): boolean {
  return EXPOSED_PATH.test(path) && !NON_PRODUCTION_PATH.test(path);
}

/** Project-level exposure from the files one scan read and the routes .NET semantics declared. */
export function projectExposureOf(paths: readonly string[], declaredRoutes: number): ProjectExposure {
  const handlers = paths.filter(isHandlerPath).sort();
  return {
    exposure: handlers.length || declaredRoutes > 0 ? 'internet' : 'unknown',
    handlerFiles: handlers.length,
    example: handlers[0] ?? null,
    declaredRoutes,
  };
}

function severityOf(value: string, notes: string[]): Severity {
  if (SEVERITIES.has(value as Severity)) return value as Severity;
  notes.push(`Severity "${value}" is not one the engine knows; scored as medium.`);
  return 'medium';
}

function confidenceOf(value: string): Confidence {
  return CONFIDENCES.has(value as Confidence) ? (value as Confidence) : 'low';
}

function criticalityOf(value: number): Criticality {
  return value === 1 || value === 3 ? value : 2;
}

function cvssOf(value: unknown): number | null {
  const n = typeof value === 'number' ? value : typeof value === 'string' ? Number(value) : NaN;
  return Number.isFinite(n) && n >= 0 && n <= 10 ? n : null;
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
}

/** Every CVE id a dependency finding is known by, from the advisory, the finding and the analyzer evidence. */
export function cvesOf(facts: FindingFacts, advisory: AdvisoryIntel | undefined): string[] {
  const ids = new Set<string>();
  const advisoryId = typeof facts.extra.advisoryId === 'string' ? facts.extra.advisoryId : null;
  for (const id of [advisoryId, ...(advisory?.aliases ?? []), ...strings(facts.extra.aliases), ...facts.evidenceCves]) {
    if (id && CVE_ID.test(id)) ids.add(id);
  }
  return [...ids].sort();
}

/** The advisory ids a set of findings needs intelligence for. */
export function advisoryIdsOf(findings: readonly FindingFacts[]): string[] {
  const ids = new Set<string>();
  for (const f of findings) if (f.kind === 'dependency' && typeof f.extra.advisoryId === 'string') ids.add(f.extra.advisoryId);
  return [...ids];
}

/** The CVE ids a set of findings needs EPSS and KEV for, including the ones only the store knows as aliases. */
export function cveIdsOf(findings: readonly FindingFacts[], advisories: Map<string, AdvisoryIntel>): string[] {
  const ids = new Set<string>();
  for (const f of findings) {
    if (f.kind !== 'dependency') continue;
    const advisory = typeof f.extra.advisoryId === 'string' ? advisories.get(f.extra.advisoryId) : undefined;
    for (const cve of cvesOf(f, advisory)) ids.add(cve);
  }
  return [...ids];
}

function firstPartyExposure(facts: FindingFacts): { exposure: Exposure; from: InputSources['exposureFrom'] } {
  if (!isProductionPath(facts.path)) return { exposure: 'not_deployed', from: 'non-production' };
  if (facts.declaredRoute) return { exposure: 'internet', from: 'route' };
  if (facts.path && EXPOSED_PATH.test(facts.path)) return { exposure: 'internet', from: 'path' };
  return { exposure: 'unknown', from: 'none' };
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

/** The reason a project-level "internet-facing" gets, naming what showed it. */
function projectReason(project: ProjectExposure): string {
  if (project.example) {
    const more = project.handlerFiles - 1;
    return `this project serves requests (${project.example}${more > 0 ? ` and ${plural(more, 'more file')}` : ''})`;
  }
  return `this project serves requests (${plural(project.declaredRoutes, '.NET route')} declared)`;
}

/** Score one finding. Pure: the same facts and intelligence always give the same answer. */
export function assessFinding(facts: FindingFacts, intel: ThreatIntel, project: ProjectExposure, settings: Settings): FindingRisk {
  const notes: string[] = [];
  const severity = severityOf(facts.severity, notes);
  const confidence = confidenceOf(facts.confidence);
  const criticality = criticalityOf(facts.criticality);
  const sources: InputSources = { cves: [], epss: null, kev: null, cvssFrom: null, exposureFrom: 'none' };

  let cvss: number | null = null;
  let reach: Reach = 'n/a';
  let epssPercentile: number | null = null;
  let kev = false;
  let readilyExploitable = false;
  let exposure: Exposure = 'unknown';
  const firstPartyClass = facts.cwe.some((cwe) => settings.readilyExploitableCwes.has(cwe));

  switch (facts.kind) {
    case 'dependency': {
      const advisoryId = typeof facts.extra.advisoryId === 'string' ? facts.extra.advisoryId : null;
      const advisory = advisoryId ? intel.advisories.get(advisoryId) : undefined;
      if (advisory?.cvssScore != null) {
        cvss = cvssOf(advisory.cvssScore);
        sources.cvssFrom = 'advisory';
      } else {
        cvss = cvssOf(facts.extra.cvss);
        if (cvss !== null) sources.cvssFrom = 'finding';
      }

      // The stored answer counts only when ALG_REACH_ENABLED is on (settings.reachEnabled) and a scan recorded
      // one. Otherwise it is "unknown", never "not reachable" (the Phase 2 rule): no vulnerable-function data,
      // a failed analysis, and an analysis that has not run all leave the question open.
      const answer = settings.reachEnabled ? (facts.reach ?? null) : null;
      if (answer) {
        reach = answer.status;
        notes.push(reachNote(answer));
      } else {
        reach = 'unknown';
        if (settings.reachEnabled) {
          notes.push(advisory?.hasSymbols ? 'Reach unknown: the reachability analysis has not run for this finding yet.' : 'Reach unknown: no symbol data for this advisory yet.');
        } else {
          notes.push(
            advisory?.hasSymbols
              ? 'Reach unknown: the vulnerable functions are known, but reachability analysis is not built yet.'
              : 'Reach unknown: no symbol data for this advisory yet.'
          );
        }
      }

      sources.cves = cvesOf(facts, advisory);
      for (const cve of sources.cves) {
        const score = intel.epss.get(cve);
        if (score && (!sources.epss || score.percentile > sources.epss.percentile)) sources.epss = { cve, ...score };
        const entry = intel.kev.get(cve);
        if (entry && !sources.kev) sources.kev = { cve, ...entry };
      }
      if (sources.epss) {
        epssPercentile = sources.epss.percentile;
        notes.push(
          `EPSS ${sources.epss.epss} (percentile ${fixed2(sources.epss.percentile)}) for ${sources.epss.cve}, model ${sources.epss.modelVersion}, scored ${sources.epss.scoreDate}.`
        );
      } else if (sources.cves.length) {
        notes.push(`No EPSS score for ${sources.cves.join(', ')}.`);
      } else {
        notes.push('No CVE id is known for this advisory, so EPSS and KEV do not apply.');
      }
      if (sources.kev) {
        kev = true;
        notes.push(
          `${sources.kev.cve} is on the CISA Known Exploited Vulnerabilities list since ${sources.kev.dateAdded}${sources.kev.ransomware ? ', and is known to be used in ransomware campaigns' : ''}.`
        );
      }

      if (!isProductionPath(facts.path)) {
        exposure = 'not_deployed';
        sources.exposureFrom = 'non-production';
      } else {
        exposure = project.exposure;
        sources.exposureFrom = project.exposure === 'internet' ? 'project' : 'none';
      }
      break;
    }
    case 'secret': {
      // A recognised credential needs no exploit: whoever copies it can use it.
      readilyExploitable = confidence === 'high';
      if (!isProductionPath(facts.path)) {
        exposure = 'not_deployed';
        sources.exposureFrom = 'non-production';
      } else if (facts.inHistoryOnly) {
        exposure = 'unknown';
        notes.push('Only in the history: it still works until it is rotated.');
      } else {
        exposure = 'internet';
        sources.exposureFrom = 'credential';
      }
      break;
    }
    case 'runtime': {
      readilyExploitable = firstPartyClass && confidence === 'high';
      exposure = 'internet';
      sources.exposureFrom = 'runtime';
      break;
    }
    case 'hygiene': {
      const where = firstPartyExposure(facts);
      exposure = where.exposure;
      sources.exposureFrom = where.from;
      break;
    }
    default: {
      readilyExploitable = firstPartyClass && confidence === 'high';
      const where = firstPartyExposure(facts);
      exposure = where.exposure;
      sources.exposureFrom = where.from;
      break;
    }
  }

  const safeProbed = facts.kind !== 'secret' && facts.kind !== 'hygiene' && facts.probed;
  // Phase 3: prefer an explicit flag from the risk service; else cheap TelemetryStore project lookup.
  const runtimeProbed =
    facts.runtimeProbed === true ||
    (facts.runtimeProbed !== false &&
      facts.kind !== 'secret' &&
      facts.kind !== 'hygiene' &&
      isRuntimeProbedForProject(facts.projectId, facts.path));
  // Safe probes still set activelyProbed for score continuity (wording remapped below);
  // runtimeProbed also lifts exploitation to "active" per engine contract.
  const activelyProbed = safeProbed || runtimeProbed;

  const inputs: RiskInputs = {
    severity,
    cvss,
    confidence,
    reach,
    epssPercentile,
    kev,
    safeProbed,
    runtimeProbed,
    activelyProbed,
    readilyExploitable,
    exposure,
    criticality,
  };
  const risk = assess(inputs);

  // Wording that says where the signal came from, so no reason claims more than the evidence.
  const reasons = risk.reasons.map((reason) => {
    if (reason === 'being probed in production') {
      // Keep production wording for live traffic; rename only SPECTRA safe probes.
      return runtimeProbed ? reason : 'confirmed exploitable by a SPECTRA safe probe';
    }
    if (reason !== INTERNET_REASON) return reason;
    switch (sources.exposureFrom) {
      case 'project':
        return projectReason(project);
      case 'credential':
        return 'a live credential in the current files';
      case 'runtime':
        return 'found in traffic to the running application';
      case 'route':
        return 'a declared route reaches this code';
      default:
        return reason;
    }
  });

  if (sources.exposureFrom === 'non-production') notes.push('Not deployed: it sits in a test, sample, script or documentation path.');
  if (sources.exposureFrom === 'path') notes.push(`Internet-facing estimated from the file path (${facts.path}).`);
  if (sources.exposureFrom === 'route') notes.push('Internet-facing: a .NET route declared in this project reaches this code.');
  if (criticality !== 2) notes.push(`Criticality: ${criticality === 3 ? 'crown jewel' : 'low'} (project setting).`);

  const stored: StoredInputs = { ...risk.inputs, sources };
  const malicious =
    facts.kind === 'dependency' &&
    (facts.extra.malicious === true ||
      facts.ruleId === 'aise.dependency.malicious-package' ||
      Boolean(typeof facts.extra.advisoryId === 'string' && intel.advisories.get(facts.extra.advisoryId)?.isMalicious));

  // A package built to steal is not a ranking question: it skips the engine and goes first.
  if (malicious) {
    return {
      bucket: 'act',
      bucketRank: Bucket.ACT,
      score: 100,
      override: 'malicious',
      inputs: stored,
      reasons: ['Malicious package: act now'],
      notes,
    };
  }

  // A missing lockfile or a committed .env is worth fixing, but it is not a way in.
  if (facts.kind === 'hygiene') {
    return {
      bucket: 'track',
      bucketRank: Bucket.TRACK,
      score: risk.score,
      override: 'hygiene',
      inputs: stored,
      reasons: ['a hygiene issue rather than a way in'],
      notes,
    };
  }

  return {
    bucket: bucketName(risk.bucket),
    bucketRank: risk.bucket,
    score: risk.score,
    override: null,
    inputs: stored,
    reasons,
    notes,
  };
}

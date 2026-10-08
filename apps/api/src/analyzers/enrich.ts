/**
 * Static enrichment (Phase 9 meets Phase 1).
 *
 * After a scan has recorded its findings, the analyzers that apply run over the same files and
 * rule hits and attach what they worked out: WHERE with class and method, the evidence and the
 * confidence it adds up to, WHY as a root-cause chain, WHAT CAN HAPPEN, and the origin. A finding
 * with evidence moves from `analyzed` to `evidence_collected`. Analyzers that discover a weakness
 * the rule catalog does not yet name (missing [Authorize], TargetFramework EOL, web.config) insert
 * a row against the current scan when `scanId` is provided.
 */
import { nanoid } from 'nanoid';
import { exec, q1 } from '../db/client';
import { attachIntelligence, calculateConfidence, classifyOrigin, getLifecycle, transitionFinding } from '../security-core';
import type { Detection, Endpoint, EvidenceKind } from '../security-core';
import { loadEndpoints } from '../traffic/eventStore';
import { existingEngine } from '../traffic/engine';
import { buildSourceGraph, correlateLocation, correlationEvidence, type SourceGraph } from './dotnet/correlation';
import { extractSemantics, type SemanticsSource } from './dotnet/semantics';
import { getDefaultRegistry, type AnalyzerRegistry } from './registry';
import type { AnalyzerError, FingerprintedRawFinding } from './types';

export interface EnrichmentReport {
  /** Analyzers that ran, in order. */
  ran: string[];
  skipped: string[];
  detections: number;
  /** Findings that received intelligence. */
  attached: number;
  /** Findings moved to evidence_collected. */
  advanced: number;
  /** Analyzer-only detections inserted because no rule hit existed yet. */
  created: number;
  errors: AnalyzerError[];
  durationMs: number;
  /** Section 7: how many detections were joined to a route, and which extractor read the code. */
  correlated: number;
  semantics?: { source: SemanticsSource; fallbackReason?: string; controllers: number; endpoints: number; sinks: number; observedEndpoints: number };
}

const CS_FILE = /\.cs$/i;

/**
 * Observed exposure means real traffic reached the endpoint. One reached only by SPECTRA's own test
 * traffic (the API client, a person using the running copy), or declared in code and never hit at all
 * (the map holds declared routes once any engine attached the source graph), is not: correlation must
 * not call it reachable from outside, or report "observed 0 time(s)" (8 Oct 2026).
 */
export function seenFromOutside(endpoint: Endpoint): boolean {
  return endpoint.hitCount > 0;
}

export async function enrichFindings(input: {
  tenantId: string;
  projectId: string;
  applicationId?: string;
  files: Readonly<Record<string, string>>;
  rawFindings: readonly FingerprintedRawFinding[];
  registry?: AnalyzerRegistry;
  /** Endpoints seen in traffic. Loaded from the store when absent. */
  observedEndpoints?: readonly Endpoint[];
  /** Skip the .NET correlation step (tests of other stages). */
  correlate?: boolean;
  /** When set, detections that have no matching scan_findings row are inserted against this scan. */
  scanId?: string;
  /** Told after each detection is attached, so a long run can say how far it has got. */
  onProgress?: (done: number, total: number) => void;
}): Promise<EnrichmentReport> {
  const registry = input.registry ?? getDefaultRegistry();
  const empty: EnrichmentReport = { ran: [], skipped: [], detections: 0, attached: 0, advanced: 0, created: 0, errors: [], durationMs: 0, correlated: 0 };
  if (!registry.list().length) return empty;

  const run = await registry.run({ tenantId: input.tenantId, projectId: input.projectId, files: input.files, rawFindings: input.rawFindings });
  const report: EnrichmentReport = { ...empty, ran: run.ran, skipped: run.skipped, detections: run.detections.length, errors: [...run.errors] };

  // Section 7: join .NET detections to the routes that reach them and to the traffic seen on those routes.
  let graph: SourceGraph | undefined;
  let observed: readonly Endpoint[] = input.observedEndpoints ?? [];
  if (input.correlate !== false && Object.keys(input.files).some((f) => CS_FILE.test(f)) && run.detections.some((d) => d.where.file && CS_FILE.test(d.where.file))) {
    try {
      const semantics = await extractSemantics({ files: input.files as Record<string, string> });
      graph = buildSourceGraph(semantics, input.files);
      if (!input.observedEndpoints) observed = (await loadEndpoints(input.tenantId, input.projectId).catch(() => [])).filter(seenFromOutside);
      report.semantics = { source: semantics.source, fallbackReason: semantics.fallbackReason, controllers: semantics.controllers.length, endpoints: graph.endpoints.length, sinks: semantics.sinks.length, observedEndpoints: observed.length };
      // The live map learns the declared routes too, when an engine is running for the project.
      const engine = existingEngine(input.tenantId, input.projectId);
      if (engine) await engine.attachSource(graph, input.applicationId).catch(() => undefined);
    } catch (error) {
      report.errors.push({ analyzer: 'dotnet-correlation', step: 'collectEvidence', message: error instanceof Error ? error.message : String(error) });
      graph = undefined;
    }
  }

  input.onProgress?.(0, run.detections.length);
  for (const [index, detection] of run.detections.entries()) {
    if (index > 0) input.onProgress?.(index, run.detections.length);
    try {
      let row = await q1<{ id: string }>(
        `SELECT id FROM scan_findings WHERE tenant_id = $1 AND project_id = $2 AND fingerprint = $3`,
        [input.tenantId, input.projectId, detection.fingerprint]
      );
      if (!row && input.scanId) {
        const inserted = await insertAnalyzerFinding(input.tenantId, input.projectId, input.scanId, detection);
        if (inserted) {
          row = inserted;
          report.created += 1;
        }
      }
      if (!row) continue;

      let origin = classifyOrigin({ kind: 'sast', ruleId: detection.ruleId, path: detection.where.file, evidenceKinds: [...new Set<EvidenceKind>(detection.evidence.map((e) => e.kind))] });
      if (graph && detection.where.file && CS_FILE.test(detection.where.file)) {
        const correlated = correlateDetection(graph, detection, observed);
        if (correlated) {
          report.correlated += 1;
          if (correlated.origin !== 'CODE') origin = correlated.origin;
        }
      }

      const detectionSources = [...new Set<EvidenceKind>(detection.evidence.map((e) => e.kind))];
      await attachIntelligence(input.tenantId, row.id, {
        where: detection.where,
        rootCause: detection.rootCause,
        impact: detection.impact,
        origin,
        detectionSources,
        evidence: detection.evidence,
        confidence: calculateConfidence({ ruleConfidence: detection.ruleConfidence, evidence: detection.evidence }),
      });
      report.attached += 1;

      if (detection.evidence.length) {
        const lifecycle = await getLifecycle(input.tenantId, row.id);
        if (lifecycle && (lifecycle.state === 'analyzed' || lifecycle.state === 'reopened')) {
          await transitionFinding({
            tenantId: input.tenantId,
            findingId: row.id,
            to: 'evidence_collected',
            actor: 'engine',
            metadata: { analyzer: detection.analyzer, evidence: detectionSources },
          });
          report.advanced += 1;
        }
      }
    } catch (error) {
      report.errors.push({
        analyzer: detection.analyzer,
        step: 'generateFinding',
        message: `attach failed: ${error instanceof Error ? error.message : String(error)}`,
        fingerprint: detection.fingerprint,
      });
    }
  }

  input.onProgress?.(run.detections.length, run.detections.length);
  report.durationMs = run.durationMs;
  return report;
}

/**
 * Attach what correlation knows to one detection: class, method, route and parameter when the
 * analyzer did not already say, plus the reachability evidence that moves confidence. Returns the
 * origin correlation proposes, or null when the location is unknown to the semantics.
 */
export function correlateDetection(graph: SourceGraph, detection: Detection, observed: readonly Endpoint[]): { origin: ReturnType<typeof correlateLocation>['origin']; exposure: ReturnType<typeof correlateLocation>['exposure'] } | null {
  if (!detection.where.file) return null;
  const correlation = correlateLocation(graph, { file: detection.where.file, line: detection.where.startLine }, observed, detection.ruleId);
  if (!correlation.method && !correlation.sink) return null;

  const where = detection.where;
  if (!where.className && correlation.where.className) where.className = correlation.where.className;
  if (!where.methodName && correlation.where.methodName) where.methodName = correlation.where.methodName;
  if (!where.endpoint && correlation.where.endpoint) where.endpoint = correlation.where.endpoint;
  if (!where.parameter && correlation.where.parameter) where.parameter = correlation.where.parameter;

  const existing = new Set(detection.evidence.map((e) => `${e.kind}:${e.summary}`));
  for (const evidence of correlationEvidence(correlation)) {
    if (existing.has(`${evidence.kind}:${evidence.summary}`)) continue;
    detection.evidence.push(evidence);
  }
  if (correlation.chain.length && detection.rootCause && !detection.rootCause.chain.some((s) => s.stage === 'input' && s.text.includes(correlation.chain[0].name))) {
    const endpoint = correlation.chain.find((s) => s.kind === 'endpoint');
    if (endpoint) detection.rootCause.chain.unshift({ stage: 'input', text: `Request to ${endpoint.name} (${endpoint.detail ?? 'route declared in code'})`, location: endpoint.location ? { path: endpoint.location.file, line: endpoint.location.line } : undefined });
  }
  return { origin: correlation.origin, exposure: correlation.exposure };
}

async function insertAnalyzerFinding(
  tenantId: string,
  projectId: string,
  scanId: string,
  detection: Detection,
): Promise<{ id: string } | null> {
  const id = nanoid();
  const now = new Date().toISOString();
  const kind = detection.ruleId.includes('dependency') || detection.ruleId.includes('.dep.') ? 'dependency' : 'sast';
  const origin = classifyOrigin({
    kind,
    ruleId: detection.ruleId,
    path: detection.where.file ?? detection.where.configuration?.file,
    evidenceKinds: [...new Set<EvidenceKind>(detection.evidence.map((e) => e.kind))],
  });
  try {
    await exec(
      `INSERT INTO scan_findings (
         id, tenant_id, project_id, fingerprint, kind, rule_id, title, message, remediation,
         cwe, owasp, severity, confidence, status, first_seen_scan, last_seen_scan,
         first_seen_at, last_seen_at, extra, lifecycle_state, origin, where_facts)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'open',$14,$14,$15,$15,'{}'::jsonb,'analyzed',$16,$17::jsonb)`,
      [
        id,
        tenantId,
        projectId,
        detection.fingerprint,
        kind,
        detection.ruleId,
        detection.title,
        detection.title,
        '',
        detection.cwe,
        [],
        detection.severity,
        detection.ruleConfidence,
        scanId,
        now,
        origin,
        JSON.stringify(detection.where),
      ],
    );
    await exec(
      `INSERT INTO scan_finding_occurrences (tenant_id, finding_id, scan_id, path, start_line, end_line, snippet, trace)
       VALUES ($1,$2,$3,$4,$5,$6,$7,'[]'::jsonb)
       ON CONFLICT (tenant_id, finding_id, scan_id) DO NOTHING`,
      [
        tenantId,
        id,
        scanId,
        detection.where.file ?? detection.where.configuration?.file ?? detection.where.endpoint?.routeTemplate ?? '',
        detection.where.startLine ?? 0,
        detection.where.endLine ?? detection.where.startLine ?? 0,
        detection.title,
      ],
    );
    return { id };
  } catch {
    return null;
  }
}

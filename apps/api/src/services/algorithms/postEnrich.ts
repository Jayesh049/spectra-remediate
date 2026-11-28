/**
 * The one place the scan pipeline hands to the algorithm programme, after the analyzers have
 * explained the findings and before risk is scored (P2, 22 October 2026).
 *
 * It runs 01 CLEANSE-INFER: confirmed sanitizers lower the findings that pass only through
 * them, one confidence band, with the reason written as evidence that argues against the finding.
 * Then 04 VERDICT-MEMORY: every taint finding gets its signature, and the project's remembered
 * decisions become suggestions, before risk is scored (verdicts/propagate.ts).
 * The stored score stays reproducible: the weight of the evidence item is solved per finding so that
 * calculateConfidence over the row's evidence lands in the band the row shows. Findings cleansed by
 * an earlier scan and no longer cleansed are put back as they were.
 *
 * Both flags off: this function returns at once and the scan is what it always was.
 */
import { attachIntelligence } from '../../security-core/findingState';
import { calculateConfidence, bandOf } from '../../security-core/confidence';
import { makeEvidence, traceEvidence } from '../../security-core/evidence';
import type { Confidence, Evidence, EvidenceKind } from '../../security-core/models';
import type { FingerprintedRawFinding } from '../../analyzers/types';
import { exec, q } from '../../db/pg';
import { writeAudit } from '../audit';
import { scoreNormalised } from '../scan/risk';
import type { NormalisedFinding } from '../scan/store';
import type { IngestLimits } from '../scan/limits';
import { cleanseFindings, type CleanseStats } from './cleanse';
import type { ConfirmedSanitizer } from './ledger';
import { algorithmEnabled, loadCleanseInferSettings } from './settings';
import { propagateVerdicts, type PropagateStats } from './verdicts/propagate';

export interface PostEnrichInput {
  tenantId: string;
  projectId: string;
  scanId: string;
  actorUserId?: string | null;
  rawSast: readonly FingerprintedRawFinding[];
  /** The normalised findings, matched to rawSast by fingerprint (the list is sorted by risk, so not by position); cleansed ones are lowered in place. */
  findings: NormalisedFinding[];
  files: Record<string, string>;
  limits?: IngestLimits;
  /** The confirmed sanitizers, computed before the scan. Absent means none. */
  ledger?: readonly ConfirmedSanitizer[];
}

export interface PostEnrichStats {
  cleanse?: CleanseStats & { lowered: number; restored: number; settings: string };
  verdict?: PropagateStats;
}

type Row = { id: string; fingerprint: string; confidence: 'high' | 'medium' | 'low'; evidence: Evidence[]; confidence_detail: Partial<Confidence>; detection_sources: EvidenceKind[] };

const BAND_BELOW: Record<'high' | 'medium' | 'low', 'high' | 'medium' | 'low'> = { high: 'medium', medium: 'low', low: 'low' };
const BAND_MIDDLE = { high: 0.87, medium: 0.6, low: 0.25 } as const;
const DATA_FLOW_WEAKENS = 0.25 * 1.5; // what a data-flow item that weakens takes away at weight 1 (confidence.ts)

const CLASS_LABEL: Record<string, string> = {
  sqli: 'SQL', nosqli: 'NoSQL queries', xss: 'HTML', path: 'file paths', cmdi: 'commands', ssrf: 'outbound URLs', redirect: 'redirects',
  ldapi: 'LDAP', xpathi: 'XPath', ssti: 'templates', codei: 'code', deserialize: 'deserialisation', logi: 'logs', redos: 'patterns',
};

function isCleanseItem(e: Evidence): boolean {
  return Boolean((e.detail as { cleanse?: boolean } | undefined)?.cleanse);
}

function isBuiltByUs(e: Evidence): boolean {
  return Boolean((e.detail as { cleanseBuilt?: boolean } | undefined)?.cleanseBuilt);
}

/** The evidence a finding of a rule no analyzer claims would have had: the rule hit and its trace, marked as ours. */
function standardEvidence(raw: FingerprintedRawFinding): Evidence[] {
  const evidence: Evidence[] = [
    makeEvidence({
      kind: 'static-analysis',
      summary: `${raw.title} at ${raw.location.path}:${raw.location.startLine}`,
      detail: { ruleId: raw.ruleId, snippet: raw.snippet, tool: raw.tool, cleanseBuilt: true },
      location: { path: raw.location.path, line: raw.location.startLine, endLine: raw.location.endLine },
    }),
  ];
  if (raw.trace.length) {
    const sink = raw.trace.find((t) => t.label.startsWith('sink:'))?.label.replace(/^sink:\s*/, '') ?? 'the sink';
    const item = traceEvidence(raw.trace, sink);
    evidence.push({ ...item, detail: { ...item.detail, cleanseBuilt: true } });
  }
  return evidence;
}

/** The weight that lands calculateConfidence one band under `shown`, given the score without the item. */
function weightFor(scoreWithout: number, shown: 'high' | 'medium' | 'low'): number {
  const target = BAND_BELOW[shown];
  const wanted = Math.min(scoreWithout, BAND_MIDDLE[target]);
  return Math.max(0.05, Math.min(1, (scoreWithout - wanted) / DATA_FLOW_WEAKENS));
}

export async function runPostEnrichAlgorithms(input: PostEnrichInput): Promise<PostEnrichStats> {
  const stats: PostEnrichStats = {};
  if (algorithmEnabled('cleanse-infer')) stats.cleanse = await runCleanse(input);
  if (algorithmEnabled('verdict-memory')) {
    stats.verdict = await propagateVerdicts({ tenantId: input.tenantId, projectId: input.projectId, scanId: input.scanId, actorUserId: input.actorUserId, rawSast: input.rawSast, files: input.files });
  }
  return stats;
}

async function runCleanse(input: PostEnrichInput): Promise<NonNullable<PostEnrichStats['cleanse']>> {
  const settings = loadCleanseInferSettings();
  const confirmed = input.ledger ?? [];
  const { cleansed, stats: cleanseStats } = cleanseFindings({ rawSast: input.rawSast, files: input.files, confirmed, limits: input.limits });

  const cleansedByFingerprint = new Map(cleansed.map((c) => [input.rawSast[c.index].fingerprint, c]));
  const rows = await q<Row>(
    `SELECT id, fingerprint, confidence, evidence, confidence_detail, detection_sources FROM scan_findings
      WHERE tenant_id = $1 AND project_id = $2
        AND (fingerprint = ANY($3::text[]) OR jsonb_path_exists(evidence, '$[*] ? (@.detail.cleanse == true)'))`,
    [input.tenantId, input.projectId, [...cleansedByFingerprint.keys()]]
  );

  let lowered = 0;
  let restored = 0;
  const loweredIds: string[] = [];
  // The same objects as input.findings, looked up by fingerprint: the list is sorted by risk, so a
  // position in rawSast does not point at the same finding in it.
  const inMemory = new Map(input.findings.map((f) => [f.fingerprint, f]));
  for (const row of rows) {
    const hit = cleansedByFingerprint.get(row.fingerprint);
    const kept = (row.evidence ?? []).filter((e) => !isCleanseItem(e));
    if (!hit) {
      // Cleansed by an earlier scan, not any more. An analyzer-claimed rule was rewritten by enrichment
      // already; a rule no analyzer claims still carries what the pass built, which goes back to nothing.
      const ours = kept.every(isBuiltByUs);
      await exec(
        `UPDATE scan_findings SET evidence = $3::jsonb, confidence_detail = $4::jsonb, detection_sources = $5::text[] WHERE tenant_id = $1 AND id = $2`,
        [input.tenantId, row.id, JSON.stringify(ours ? [] : kept), JSON.stringify(ours ? {} : row.confidence_detail), ours ? [] : (row.detection_sources ?? []).filter((s) => s !== 'data-flow' || kept.some((e) => e.kind === 'data-flow'))]
      );
      restored += 1;
      continue;
    }

    const raw = input.rawSast[hit.index];
    const base = kept.length ? kept : standardEvidence(raw);
    const shown = row.confidence;
    const without = calculateConfidence({ ruleConfidence: raw.confidence, evidence: base });
    const fn = hit.functions[0];
    const score = fn.classes[hit.sinkClass] ?? 0;
    const label = CLASS_LABEL[hit.sinkClass] ?? hit.sinkClass;
    const item = makeEvidence({
      kind: 'data-flow',
      direction: 'weakens',
      weight: shown === 'low' ? 0.3 : weightFor(without.score, shown),
      summary: `argues against: passes through ${fn.name}, a confirmed sanitizer for ${label} (score ${score.toFixed(2)})`,
      detail: {
        cleanse: true,
        sinkClass: hit.sinkClass,
        fn: fn.name,
        fnHash: fn.fnHash,
        definedAt: `${fn.path}:${fn.lineStart}`,
        score,
        others: hit.functions.slice(1).map((f) => f.name),
        ledgerEntryId: fn.id,
        settingsVersion: settings.version,
      },
      location: { path: raw.location.path, line: raw.location.startLine },
    });
    const evidence = [...base, item];
    const confidence = calculateConfidence({ ruleConfidence: raw.confidence, evidence });
    // Never above what the row showed: the item exists to lower, and a low finding stays low.
    const band = shown === 'low' ? 'low' : bandOf(Math.min(confidence.score, BAND_MIDDLE[BAND_BELOW[shown]] + 0.14));
    const detail: Confidence = { ...confidence, band };
    const sources = [...new Set<EvidenceKind>([...(row.detection_sources ?? []), 'data-flow', ...(kept.length ? [] : (['static-analysis'] as EvidenceKind[]))])];
    await attachIntelligence(input.tenantId, row.id, { evidence, confidence: detail, detectionSources: sources });

    // The in-memory finding agrees with the row: the v1 score, the summary and any pull-request comment follow.
    const finding = inMemory.get(row.fingerprint);
    if (finding) {
      finding.confidence = band;
      finding.extra = { ...(finding.extra ?? {}), risk: scoreNormalised({ ...finding, confidence: band }), cleansedBy: fn.name, cleansedFor: hit.sinkClass };
    }
    lowered += 1;
    loweredIds.push(row.id);
  }

  if (lowered || restored) {
    await writeAudit({
      tenantId: input.tenantId,
      actorType: 'system',
      actorUserId: input.actorUserId ?? null,
      action: 'cleanse.applied',
      resourceType: 'scan',
      resourceId: input.scanId,
      metadata: { projectId: input.projectId, lowered, restored, findingIds: loweredIds.slice(0, 200), confirmed: confirmed.length, settings: settings.version },
    });
  }
  return { ...cleanseStats, lowered, restored, settings: settings.version };
}

/**
 * Narrative validator: every sentence must cite evidence_ids present on alerts.
 */

export interface NarrativeEvidence {
  id: string;
  fields?: Record<string, string>;
}

export interface NarrativeSentence {
  text: string;
  evidence_ids: string[];
}

export interface NarrativeDoc {
  summary?: string;
  sentences?: NarrativeSentence[];
  next_steps?: Array<{ text: string; evidence_ids: string[] }>;
}

const IPV4 = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g;
const CVE = /\bCVE-\d{4}-\d{4,}\b/gi;
const ROUTE = /(?:GET|POST|PUT|PATCH|DELETE)\s+(\/[^\s]+)/gi;

export function validateNarrative(
  doc: NarrativeDoc,
  evidence: readonly NarrativeEvidence[],
): string[] {
  const problems: string[] = [];
  const byId = new Map(evidence.map((e) => [e.id, e]));
  const check = (label: string, text: string, ids: string[]) => {
    if (!ids.length) {
      problems.push(`${label}: missing evidence_ids`);
      return;
    }
    for (const id of ids) {
      if (!byId.has(id)) problems.push(`${label}: unknown evidence id ${id}`);
    }
    const citedFields = ids
      .map((id) => byId.get(id)?.fields ?? {})
      .reduce<Record<string, string>>((acc, f) => ({ ...acc, ...f }), {});
    const blob = Object.values(citedFields).join(' ').toLowerCase();
    for (const m of text.match(IPV4) ?? []) {
      if (!blob.includes(m.toLowerCase())) problems.push(`${label}: IP ${m} not in cited evidence`);
    }
    for (const m of text.match(CVE) ?? []) {
      if (!blob.includes(m.toLowerCase())) problems.push(`${label}: ${m} not in cited evidence`);
    }
    ROUTE.lastIndex = 0;
    let route: RegExpExecArray | null;
    while ((route = ROUTE.exec(text))) {
      if (!blob.includes(route[1].toLowerCase())) {
        problems.push(`${label}: route ${route[1]} not in cited evidence`);
      }
    }
  };

  for (const [i, s] of (doc.sentences ?? []).entries()) {
    check(`sentence[${i}]`, s.text, s.evidence_ids);
  }
  for (const [i, s] of (doc.next_steps ?? []).entries()) {
    check(`next_step[${i}]`, s.text, s.evidence_ids);
  }
  return problems;
}

/** Template fallback when validation fails (ADR-404). */
export function templateNarrative(alertIds: readonly string[]): string {
  if (!alertIds.length) return 'Incident opened with no linked alerts.';
  const sample = alertIds.slice(0, 5).join(', ');
  return `Correlated ${alertIds.length} alert(s) into one incident. Evidence: ${sample}.`;
}

export function buildNarrative(
  alertIds: readonly string[],
  evidence: readonly NarrativeEvidence[],
  proposed?: NarrativeDoc,
): { narrative: string; problems: string[] } {
  if (proposed) {
    const problems = validateNarrative(proposed, evidence);
    if (!problems.length) {
      const text =
        proposed.summary ??
        (proposed.sentences ?? []).map((s) => s.text).join(' ') ??
        templateNarrative(alertIds);
      return { narrative: text, problems: [] };
    }
    return { narrative: templateNarrative(alertIds), problems };
  }
  return { narrative: templateNarrative(alertIds), problems: [] };
}

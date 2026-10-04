/**
 * What a pull request is told (Phase 1, WP-1.8).
 *
 * Only about what the change introduced. A developer opening a pull request did not write the
 * backlog, and a tool that says otherwise gets muted within a week. So:
 *
 *   annotations   every new finding, on the line it is on. They do not notify anyone.
 *   comments      only new high and critical findings. These do notify, so they are rationed.
 *   summary       the counts, including how many existing findings this change fixes.
 *
 * Nothing here calls GitHub: it builds exactly what would be sent, which is what makes it testable.
 */
import type { NormalisedFinding } from '../scan/store';

export type CheckConclusion = 'success' | 'neutral' | 'failure' | 'action_required';

export interface Annotation {
  path: string;
  start_line: number;
  end_line: number;
  annotation_level: 'notice' | 'warning' | 'failure';
  title: string;
  message: string;
  raw_details?: string;
}

export interface ReviewComment {
  path: string;
  line: number;
  side: 'RIGHT';
  body: string;
  fingerprint: string;
}

export interface CheckRun {
  name: string;
  head_sha: string;
  status: 'completed';
  conclusion: CheckConclusion;
  output: {
    title: string;
    summary: string;
    text?: string;
    annotations: Annotation[];
  };
}

export interface PullRequestFeedback {
  checkRun: CheckRun;
  comments: ReviewComment[];
  /** Fingerprints this pull request introduces. */
  newFingerprints: string[];
  fixedCount: number;
}

const LEVEL: Record<string, Annotation['annotation_level']> = {
  critical: 'failure',
  high: 'failure',
  medium: 'warning',
  low: 'notice',
  info: 'notice',
};

/** GitHub accepts fifty annotations per request; more than that is noise anyway. */
const MAX_ANNOTATIONS = 50;
const MAX_COMMENTS = 10;

function severityRank(severity: string): number {
  return { critical: 0, high: 1, medium: 2, low: 3, info: 4 }[severity] ?? 5;
}

function annotationOf(finding: NormalisedFinding): Annotation {
  const line = Math.max(1, finding.occurrence.startLine);
  return {
    path: finding.occurrence.path,
    start_line: line,
    end_line: Math.max(line, finding.occurrence.endLine || line),
    annotation_level: LEVEL[finding.severity] ?? 'notice',
    title: `${finding.severity}: ${finding.title}`,
    message: `${finding.message}\n\n${finding.remediation}`,
    raw_details: finding.ruleId,
  };
}

function commentBody(finding: NormalisedFinding): string {
  const cwe = finding.cwe.length ? ` (CWE-${finding.cwe.join(', CWE-')})` : '';
  const trace = (finding.occurrence.trace ?? [])
    .map((step) => `- \`${step.path}:${step.line}\` ${step.label}`)
    .join('\n');

  return [
    `**${finding.title}**${cwe}`,
    '',
    finding.message,
    '',
    trace ? `How the value gets here:\n${trace}` : '',
    '',
    `**What to do:** ${finding.remediation}`,
    '',
    `<sub>${finding.ruleId} · severity ${finding.severity} · confidence ${finding.confidence} · fingerprint \`${finding.fingerprint.slice(0, 12)}\`</sub>`,
  ]
    .filter((part) => part !== '')
    .join('\n');
}

export interface FeedbackInput {
  headSha: string;
  findings: readonly NormalisedFinding[];
  /** Fingerprints already present on the base branch. */
  baseline: ReadonlySet<string>;
  /** Fingerprints that were open on the base branch and are gone in this change. */
  fixedFingerprints?: readonly string[];
  checkName?: string;
  /** Comments already on the pull request, so a second push does not repeat them. */
  alreadyCommented?: ReadonlySet<string>;
}

/** Build the check run, the annotations and the comments for one pull request scan. */
export function buildPullRequestFeedback(input: FeedbackInput): PullRequestFeedback {
  const newFindings = input.findings
    .filter((f) => !input.baseline.has(f.fingerprint))
    .sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.occurrence.path.localeCompare(b.occurrence.path));

  const fixedCount = input.fixedFingerprints?.length ?? 0;
  const blocking = newFindings.filter((f) => f.severity === 'critical' || f.severity === 'high');

  const counts = newFindings.reduce<Record<string, number>>((acc, f) => {
    acc[f.severity] = (acc[f.severity] ?? 0) + 1;
    return acc;
  }, {});

  const summaryParts: string[] = [];
  if (!newFindings.length) {
    summaryParts.push('This change introduces no new security findings.');
  } else {
    const described = ['critical', 'high', 'medium', 'low', 'info']
      .filter((s) => counts[s])
      .map((s) => `${counts[s]} ${s}`)
      .join(', ');
    summaryParts.push(`This change introduces ${newFindings.length} new finding${newFindings.length === 1 ? '' : 's'}: ${described}.`);
  }
  if (fixedCount) {
    summaryParts.push(`It fixes ${fixedCount} existing issue${fixedCount === 1 ? '' : 's'}.`);
  }
  summaryParts.push('Findings already on the base branch are not repeated here.');

  const comments = blocking
    .filter((f) => !input.alreadyCommented?.has(f.fingerprint))
    .slice(0, MAX_COMMENTS)
    .filter((f) => f.occurrence.startLine > 0)
    .map<ReviewComment>((f) => ({
      path: f.occurrence.path,
      line: f.occurrence.startLine,
      side: 'RIGHT',
      body: commentBody(f),
      fingerprint: f.fingerprint,
    }));

  return {
    checkRun: {
      name: input.checkName ?? 'SPECTRA security',
      head_sha: input.headSha,
      status: 'completed',
      conclusion: blocking.length ? 'failure' : newFindings.length ? 'neutral' : 'success',
      output: {
        title: blocking.length
          ? `${blocking.length} new finding${blocking.length === 1 ? '' : 's'} to look at`
          : newFindings.length
            ? `${newFindings.length} new finding${newFindings.length === 1 ? '' : 's'}, none blocking`
            : 'No new security findings',
        summary: summaryParts.join(' '),
        annotations: newFindings.filter((f) => f.occurrence.startLine > 0).slice(0, MAX_ANNOTATIONS).map(annotationOf),
      },
    },
    comments,
    newFingerprints: newFindings.map((f) => f.fingerprint),
    fixedCount,
  };
}

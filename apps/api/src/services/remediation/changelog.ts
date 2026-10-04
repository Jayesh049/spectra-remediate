import type { ChangeSet } from './changeSetService';

export interface ChangelogInput {
  projectName: string;
  projectId: string;
  deliveryId: string;
  generatedAt: string;
  approvedBy: string | null;
  approvedAt: string | null;
  changeSet: ChangeSet;
}

const lines = (start: number, end: number) => (start === end ? `${start}` : `${start}-${end}`);
const cell = (text: string) => text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');

/** A human-readable record of every modification in a delivery. */
export function renderChangelogMarkdown(input: ChangelogInput): string {
  const { changeSet } = input;
  const out: string[] = [
    '# Security change-log',
    '',
    `- **Project:** ${input.projectName}`,
    `- **Delivery:** \`${input.deliveryId}\``,
    `- **Generated:** ${input.generatedAt}`,
    `- **Approved for fixing by:** ${input.approvedBy ?? 'unknown'}${input.approvedAt ? ` on ${input.approvedAt}` : ''}`,
    '',
    `Original files were not modified. This set contains copies of only the ${changeSet.totals.files} file(s) that ` +
      `changed (${changeSet.totals.fixed} fix(es), +${changeSet.totals.additions} / -${changeSet.totals.deletions} lines).`,
    '',
    '## Summary',
    '',
    '| # | File | Lines | Vulnerability | Severity | Fix applied |',
    '|---|---|---|---|---|---|',
  ];

  let n = 0;
  for (const file of changeSet.files) {
    for (const c of file.changes) {
      n += 1;
      out.push(
        `| ${n} | \`${cell(file.path)}\` | ${lines(c.lineStart, c.lineEnd)} | ${cell(c.name)} (${c.cweId}) | ${c.severity} | ${cell(c.strategyTitle)} |`
      );
    }
  }

  out.push('', '## Changes by file', '');
  n = 0;
  for (const file of changeSet.files) {
    out.push(`### \`${file.path}\` (+${file.additions} / -${file.deletions})`, '');
    for (const c of file.changes) {
      n += 1;
      out.push(
        `#### ${n}. Lines ${lines(c.lineStart, c.lineEnd)}: ${c.name}`,
        '',
        `- **Severity:** ${c.severity} · ${c.cweId} · ${c.attackType}`,
        `- **Fix applied:** ${c.strategyTitle} (\`${c.strategyId}\`), attempt ${c.attempt}`,
        `- **What changed:** ${c.summary}`,
        `- **Why it is safer:** ${c.whySafer}`
      );
      if (c.feedback) out.push(`- **Reviewer feedback considered:** "${c.feedback.replace(/"/g, "'")}"`);
      out.push('');
    }
    if (file.helpersAdded.length) {
      const where = file.helperBlock ? ` at lines ${lines(file.helperBlock.startLine, file.helperBlock.endLine)} of the fixed file` : '';
      out.push(
        `**Added:** ${file.helpersAdded.map((h) => `\`${h.name}\``).join(', ')}${where}. ` +
          'It is new code only; no existing line outside the flagged statements was modified.',
        ''
      );
    }
    out.push('```diff', file.unifiedDiff.trimEnd(), '```', '');
  }

  if (changeSet.unfixed.length) {
    out.push('## Not fixed automatically', '', 'These findings need a person. Nothing was changed for them.', '');
    for (const u of changeSet.unfixed) {
      out.push(`- \`${u.file}\` lines ${lines(u.lineStart, u.lineEnd)}, ${u.name} (${u.severity}): ${u.reason}`);
    }
    out.push('');
  }

  return out.join('\n');
}

/** The same record, machine-readable. */
export function renderChangelogJson(input: ChangelogInput): string {
  const { changeSet } = input;
  return JSON.stringify(
    {
      deliveryId: input.deliveryId,
      projectId: input.projectId,
      projectName: input.projectName,
      generatedAt: input.generatedAt,
      approvedBy: input.approvedBy,
      approvedAt: input.approvedAt,
      originalsModified: false,
      totals: changeSet.totals,
      files: changeSet.files.map((f) => ({
        path: f.path,
        additions: f.additions,
        deletions: f.deletions,
        helpersAdded: f.helpersAdded,
        helperBlock: f.helperBlock,
        changes: f.changes,
        unifiedDiff: f.unifiedDiff,
      })),
      unfixed: changeSet.unfixed,
    },
    null,
    2
  );
}

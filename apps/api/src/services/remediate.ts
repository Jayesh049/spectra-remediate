import fs from 'fs';
import path from 'path';
import AdmZip from 'adm-zip';
import { nanoid } from 'nanoid';
import { applyFixes } from '@aisecurity/fix-adapters';
import type { Finding, SecurityChangeEntry } from '@aisecurity/finding-schema';
import { maybeExplainChanges } from '@aisecurity/ai-triage';
import { gatedAi } from './ai/gateway';
import { exec, q, q1, getArtifactsDir } from '../db/client';
import { walkFiles } from './stack';
import { writeAudit } from './audit';
import type { Fetcher } from './github/fetch';
import { WorkflowError } from './remediation/errors';
import { asWorkflowError, client, pullRequestForDelivery, type FixPullRequestView } from './remediation/pullRequests';

function mapFinding(row: any): Pick<Finding, 'id' | 'type' | 'file' | 'stackProfile' | 'description' | 'title' | 'severity' | 'cweId'> {
  return {
    id: row.id,
    type: row.type,
    file: row.file ?? undefined,
    title: row.title,
    description: row.description,
    severity: row.severity,
    cweId: row.cwe_id,
    stackProfile: { backend: row.stack_backend, frontend: row.stack_frontend },
  };
}

const NOT_FIXABLE = ['dismissed', 'verified_fixed'];

const REASON_TEXT: Record<string, string> = {
  file_not_found: 'the file is not in the uploaded source',
  pattern_not_matched: 'no automatic fix pattern matches this code',
};

/**
 * The findings to fix. Asked for by id, a finding already handled (a bundle ready, a pull request open, a
 * failed verification) can be fixed again; only one that is dismissed or verified fixed cannot. Asked for
 * nothing in particular, the open ones, as before.
 */
async function findingsToFix(tenantId: string, projectId: string, findingIds: string[] | undefined, openStatuses: string[]): Promise<any[]> {
  if (findingIds?.length) {
    const rows = (await q(`SELECT * FROM findings WHERE project_id = $1 AND tenant_id = $2 AND id = ANY($3::text[])`, [projectId, tenantId, findingIds])) as any[];
    if (!rows.length) throw new WorkflowError(404, 'FINDING_NOT_FOUND', 'Finding not found in this project');
    const fixable = rows.filter((f) => !NOT_FIXABLE.includes(f.status));
    if (!fixable.length) {
      throw rows[0].status === 'dismissed'
        ? new WorkflowError(409, 'FINDING_DISMISSED', 'This finding was marked not a problem; reopen it to fix it')
        : new WorkflowError(409, 'FINDING_VERIFIED', 'This finding is already verified fixed');
    }
    return fixable;
  }
  return (await q(`SELECT * FROM findings WHERE project_id = $1 AND tenant_id = $2 AND status = ANY($3::text[])`, [projectId, tenantId, openStatuses])) as any[];
}

function nothingApplied(results: Array<{ applied: boolean; reason?: string; filePath: string }>): WorkflowError {
  const why = [...new Set(results.map((r) => REASON_TEXT[r.reason ?? ''] ?? 'the fix could not be applied'))].join('; ');
  return results.length
    ? new WorkflowError(422, 'NO_FIX', `No fix was generated: ${why}.`)
    : new WorkflowError(422, 'NOTHING_TO_FIX', 'There is no open finding to fix in this project.');
}

function sourceDir(tenantId: string, projectId: string): string {
  const dir = path.join(getArtifactsDir(), tenantId, projectId, 'src');
  if (!fs.existsSync(dir)) {
    throw new WorkflowError(410, 'SOURCE_GONE', "This project's files are no longer on the server (freed or never fetched). Upload it again, or sync it from GitHub.");
  }
  return dir;
}

export async function createFixBundle(opts: {
  tenantId: string;
  projectId: string;
  findingIds?: string[];
  /** Who asked for the bundle; the gate records its model calls against them. */
  actorUserId?: string | null;
}): Promise<{ bundleId: string; fixedArtifactKey: string; changelogKey: string; filesChanged: unknown[] }> {
  const project = await q1(`SELECT * FROM projects WHERE id = $1 AND tenant_id = $2`, [opts.projectId, opts.tenantId]) as any;
  if (!project) throw new WorkflowError(404, 'PROJECT_NOT_FOUND', 'Project not found');

  const artifacts = getArtifactsDir();
  const extractDir = sourceDir(opts.tenantId, opts.projectId);

  const findingRows = await findingsToFix(opts.tenantId, opts.projectId, opts.findingIds, ['open', 'verification_failed']);

  const files = walkFiles(extractDir);
  const { results, files: fixedFiles } = applyFixes(findingRows.map(mapFinding), files);
  if (!results.some((r) => r.applied)) throw nothingApplied(results);

  const outDir = path.join(artifacts, opts.tenantId, opts.projectId, `fixed-${nanoid(8)}`);
  fs.mkdirSync(outDir, { recursive: true });

  // Write all original then overlay fixed
  for (const [rel, content] of Object.entries(files)) {
    const dest = path.join(outDir, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, fixedFiles[rel] ?? content, 'utf8');
  }
  for (const [rel, content] of Object.entries(fixedFiles)) {
    if (!(rel in files)) {
      const dest = path.join(outDir, rel);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, content, 'utf8');
    }
  }

  const changes: SecurityChangeEntry[] = results
    .filter((r) => r.applied)
    .map((r) => {
      const fr = findingRows.find((f) => f.id === r.findingId)!;
      return {
        findingId: r.findingId,
        type: fr.type,
        severity: fr.severity,
        cweId: fr.cwe_id,
        file: r.filePath,
        line: fr.line ?? undefined,
        whatWasWrong: r.whatWasWrong,
        whatWeChanged: r.whatWeChanged,
      };
    });

  const mdParts = [
    '# SECURITY_CHANGES',
    '',
    `Generated: ${new Date().toISOString()}`,
    '',
    'This package contains automated security remediations. Review every change before deploying.',
    '',
    ...changes.flatMap((c, i) => [
      `## ${i + 1}. ${c.type.toUpperCase()} (${c.severity}) — ${c.cweId}`,
      '',
      `- **File:** \`${c.file}\`${c.line ? `:${c.line}` : ''}`,
      `- **Finding ID:** \`${c.findingId}\``,
      `- **What was wrong:** ${c.whatWasWrong}`,
      `- **What we changed:** ${c.whatWeChanged}`,
      '',
    ]),
  ];

  // Layer A2 — optional LLM narrative (templates remain patch authority)
  const aiNarrative = await maybeExplainChanges(
    changes.map((c) => ({
      findingId: c.findingId,
      type: c.type,
      severity: c.severity,
      cweId: c.cweId,
      file: c.file,
      whatWasWrong: c.whatWasWrong,
      whatWeChanged: c.whatWeChanged,
    })),
    await gatedAi({ tenantId: opts.tenantId, projectId: opts.projectId, userId: opts.actorUserId ?? null })
  );
  if (aiNarrative) {
    mdParts.push('## AI executive summary (advisory)', '', aiNarrative, '');
  }

  const md = mdParts.join('\n');

  fs.writeFileSync(path.join(outDir, 'SECURITY_CHANGES.md'), md, 'utf8');
  fs.writeFileSync(path.join(outDir, 'security-changes.json'), JSON.stringify(changes, null, 2), 'utf8');

  const zip = new AdmZip();
  zip.addLocalFolder(outDir);
  const bundleId = nanoid();
  const fixedKey = path.join(opts.tenantId, opts.projectId, `${bundleId}-fixed.zip`);
  const changelogKey = path.join(opts.tenantId, opts.projectId, `${bundleId}-SECURITY_CHANGES.md`);
  const fixedPath = path.join(artifacts, fixedKey);
  const changelogPath = path.join(artifacts, changelogKey);
  fs.mkdirSync(path.dirname(fixedPath), { recursive: true });
  zip.writeZip(fixedPath);
  fs.writeFileSync(changelogPath, md, 'utf8');

  const filesChanged = results
    .filter((r) => r.applied)
    .map((r) => ({
      path: r.filePath,
      findingIds: [r.findingId],
      summary: r.summary,
      unifiedDiff: r.unifiedDiff,
    }));

  const expires = new Date(Date.now() + 14 * 24 * 3600 * 1000).toISOString();
  const now = new Date().toISOString();

  await exec(`INSERT INTO fix_bundles (id, tenant_id, project_id, original_artifact_key, fixed_artifact_key, changelog_key, files_changed_json, expires_at, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, [bundleId, opts.tenantId, opts.projectId, project.original_artifact_key ?? path.join(opts.tenantId, opts.projectId, 'src'), fixedKey, changelogKey, JSON.stringify(filesChanged), expires, now]);

  for (const r of results.filter((x) => x.applied)) {
    await exec(`UPDATE findings SET status = 'bundle_ready', bundle_id = $1, updated_at = $2 WHERE id = $3 AND tenant_id = $4`, [bundleId, now, r.findingId, opts.tenantId]);
  }

  return { bundleId, fixedArtifactKey: fixedKey, changelogKey, filesChanged };
}

export interface PrDescriptor {
  findingId: string;
  branch: string;
  title: string;
  body: string;
  diff: string;
  file: string;
}

type AppliedFix = ReturnType<typeof applyFixes>['results'][number];

function describeFix(row: any, fix: AppliedFix): PrDescriptor {
  const branch = `aise/fix/f-${String(row.id).replace(/[^A-Za-z0-9_-]/g, '').slice(0, 16)}`;
  const title = `fix(${row.type}): ${row.title}`;
  const body = [
    `## Security remediation`,
    '',
    `**Class:** ${row.type} (${row.cwe_id})`,
    `**Severity:** ${row.severity}`,
    `**Finding:** \`${row.id}\``,
    '',
    `### What was wrong`,
    fix.whatWasWrong,
    '',
    `### What we changed`,
    [...new Set(fix.whatWeChanged.split('; '))].join('; '),
    '',
    `### File`,
    `\`${fix.filePath}\`${row.line ? `:${row.line}` : ''}`,
    '',
    `_Human review required. SPECTRA never merges._`,
  ].join('\n');
  return { findingId: row.id, branch, title, body, diff: fix.unifiedDiff, file: fix.filePath };
}

/**
 * The pull request each open finding would be: its branch, title, description and diff. It describes the
 * change only; nothing is opened on GitHub and no finding changes state here.
 */
export async function createPrDescriptors(opts: { tenantId: string; projectId: string; findingIds?: string[] }): Promise<PrDescriptor[]> {
  const project = await q1(`SELECT id FROM projects WHERE id = $1 AND tenant_id = $2`, [opts.projectId, opts.tenantId]);
  if (!project) throw new WorkflowError(404, 'PROJECT_NOT_FOUND', 'Project not found');
  const files = walkFiles(sourceDir(opts.tenantId, opts.projectId));
  const rows = await findingsToFix(opts.tenantId, opts.projectId, opts.findingIds, ['open']);
  const out: PrDescriptor[] = [];
  for (const row of rows) {
    const fix = applyFixes([mapFinding(row)], files).results[0];
    if (fix?.applied) out.push(describeFix(row, fix));
  }
  return out;
}

export type FindingPullRequestResult =
  | { mode: 'descriptor'; descriptor: PrDescriptor; reason: string }
  | { mode: 'pull_request'; descriptor: PrDescriptor; pullRequest: FixPullRequestView; reused: boolean };

/**
 * One finding as a pull request. A project connected from GitHub gets a real one: the fix as one commit on
 * an aise/fix/ branch made on the commit the project was downloaded at, opened for review, never merged.
 * An uploaded project has no repository, so it gets the descriptor to copy, and its finding stays as it was.
 */
export async function openFindingPullRequest(tenantId: string, userId: string, findingId: string, fetcher?: Fetcher): Promise<FindingPullRequestResult> {
  const finding = await q1<any>(`SELECT * FROM findings WHERE id = $1 AND tenant_id = $2`, [findingId, tenantId]);
  if (!finding) throw new WorkflowError(404, 'FINDING_NOT_FOUND', 'Finding not found');
  const project = await q1<{
    id: string;
    github_repo_full_name: string | null;
    github_installation_id: string | null;
    default_branch: string | null;
    github_synced_commit: string | null;
  }>('SELECT id, github_repo_full_name, github_installation_id, default_branch, github_synced_commit FROM projects WHERE id = $1 AND tenant_id = $2', [
    finding.project_id,
    tenantId,
  ]);
  if (!project) throw new WorkflowError(404, 'PROJECT_NOT_FOUND', 'Project not found');

  const [row] = await findingsToFix(tenantId, project.id, [findingId], []);
  const files = walkFiles(sourceDir(tenantId, project.id));
  const { results, files: fixed } = applyFixes([mapFinding(row)], files);
  const fix = results[0];
  if (!fix?.applied) throw nothingApplied(results);
  const descriptor = describeFix(row, fix);

  if (!project.github_repo_full_name || !project.github_installation_id) {
    return {
      mode: 'descriptor',
      descriptor,
      reason: 'This project was uploaded, not connected from GitHub, so there is no repository to open a pull request in. Copy the description and diff, or download the fix bundle.',
    };
  }
  if (!project.github_synced_commit) {
    throw new WorkflowError(409, 'NOT_SYNCED', 'Download the repository from GitHub (GitHub page) first, so the fix is made against a known commit.');
  }

  const deliveryKey = `finding:${findingId}`;
  const existing = await pullRequestForDelivery(tenantId, deliveryKey);
  if (existing) return { mode: 'pull_request', descriptor, pullRequest: existing, reused: true };

  const github = await client(fetcher);
  let opened;
  try {
    opened = await github.open({
      repoFullName: project.github_repo_full_name,
      installationId: project.github_installation_id,
      baseSha: project.github_synced_commit,
      baseBranch: project.default_branch,
      branch: descriptor.branch,
      title: descriptor.title,
      body: `Opened by SPECTRA Remediate from one finding. Review it like any other change; SPECTRA never merges.\n\n${descriptor.body}`,
      commitMessage: `${descriptor.title}\n\nFinding ${findingId}.`,
      files: [{ path: fix.filePath, content: fixed[fix.filePath] ?? fix.fixedContent }],
    });
  } catch (error) {
    asWorkflowError(error);
  }

  const now = new Date().toISOString();
  await exec(
    `INSERT INTO fix_pull_requests (id, tenant_id, project_id, session_id, delivery_id, finding_id, repo_full_name, number, url, branch, head_sha, base_sha, state, opened_by, opened_at, merged_at, closed_at)
     VALUES ($1, $2, $3, NULL, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
    [
      nanoid(),
      tenantId,
      project.id,
      deliveryKey,
      findingId,
      project.github_repo_full_name,
      opened!.number,
      opened!.url,
      opened!.branch,
      opened!.headSha,
      project.github_synced_commit,
      opened!.state,
      userId,
      now,
      opened!.mergedAt,
      opened!.closedAt,
    ]
  );
  await exec(`UPDATE findings SET status = 'pr_opened', pr_url = $1, updated_at = $2 WHERE id = $3 AND tenant_id = $4`, [opened!.url, now, findingId, tenantId]);
  await writeAudit({
    tenantId,
    actorUserId: userId,
    action: 'finding.pr_opened',
    resourceType: 'finding',
    resourceId: findingId,
    metadata: { repo: project.github_repo_full_name, number: opened!.number, branch: opened!.branch, reused: opened!.reused },
  });
  return { mode: 'pull_request', descriptor, pullRequest: (await pullRequestForDelivery(tenantId, deliveryKey))!, reused: opened!.reused };
}

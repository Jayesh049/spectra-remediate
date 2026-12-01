import fs from 'fs';
import path from 'path';
import { createHash } from 'node:crypto';
import AdmZip from 'adm-zip';
import { nanoid } from 'nanoid';
import { applyFixes, type FixResult } from '@aisecurity/fix-adapters';
import type { Finding, SecurityChangeEntry } from '@aisecurity/finding-schema';
import { maybeExplainChanges } from '@aisecurity/ai-triage';
import { gatedAi } from './ai/gateway';
import { exec, q, q1, getArtifactsDir } from '../db/client';
import { detectStack, walkFiles } from './stack';
import { writeAudit } from './audit';
import type { Fetcher } from './github/fetch';
import { WorkflowError } from './remediation/errors';
import { detectVulnerabilities, type DetectedFinding } from './remediation/detector';
import { asWorkflowError, client, pullRequestByUrl, pullRequestForDelivery, type FixPullRequestView } from './remediation/pullRequests';
import { toFindingRow } from './scanner';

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
/**
 * In file and line order. When several findings in one file are fixed by one change, the first one
 * fixed is the one the change is credited to; read without an ORDER BY, that was whichever row the
 * database returned first, so the same scan could credit a different line from one run to the next
 * (1 Dec 2026).
 */
const FIX_ORDER = `ORDER BY file NULLS LAST, line NULLS LAST, type, id`;

async function findingsToFix(tenantId: string, projectId: string, findingIds: string[] | undefined, openStatuses: string[]): Promise<any[]> {
  if (findingIds?.length) {
    const rows = (await q(`SELECT * FROM findings WHERE project_id = $1 AND tenant_id = $2 AND id = ANY($3::text[]) ${FIX_ORDER}`, [projectId, tenantId, findingIds])) as any[];
    if (!rows.length) throw new WorkflowError(404, 'FINDING_NOT_FOUND', 'Finding not found in this project');
    const fixable = rows.filter((f) => !NOT_FIXABLE.includes(f.status));
    if (!fixable.length) {
      throw rows[0].status === 'dismissed'
        ? new WorkflowError(409, 'FINDING_DISMISSED', 'This finding was marked not a problem; reopen it to fix it')
        : new WorkflowError(409, 'FINDING_VERIFIED', 'This finding is already verified fixed');
    }
    return fixable;
  }
  return (await q(`SELECT * FROM findings WHERE project_id = $1 AND tenant_id = $2 AND status = ANY($3::text[]) ${FIX_ORDER}`, [projectId, tenantId, openStatuses])) as any[];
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

  // A finding a scan already opened a pull request for (see openAutomaticPullRequests) is not opened again.
  if (row.pr_url) {
    const linked = await pullRequestByUrl(tenantId, row.pr_url);
    if (linked) return { mode: 'pull_request', descriptor, pullRequest: linked, reused: true };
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

export interface AutomaticPullRequest {
  file: string;
  branch: string;
  url: string | null;
  number: number | null;
  findingIds: string[];
  reused: boolean;
  /** Why this file's pull request was not opened; the findings stay open for a person. */
  error?: string;
}

export interface AutomaticRemediation {
  findingsAdded: number;
  /** New findings no fixer could change; they stay open on the Findings page. */
  unfixable: number;
  pullRequests: AutomaticPullRequest[];
}

/** Findings from a manual scan and from this one word their titles differently, so they match on file and type. */
const findingKey = (file: string, type: string): string => `${file}\n${type}`;

/**
 * What a scan of the default branch does by itself. Every vulnerability in this commit that no finding tracks
 * yet becomes a finding, and the ones that can be fixed are opened as one pull request per file: all of that
 * file's fixes in one commit on an aise/fix/ branch made on this commit. Nothing is merged.
 *
 * A vulnerability already tracked (open, with a pull request, or dismissed) is not added again. One whose
 * pull request was merged is no longer tracked, so if it comes back it gets a new finding.
 */
export async function openAutomaticPullRequests(opts: {
  tenantId: string;
  projectId: string;
  files: Readonly<Record<string, string>>;
  repoFullName: string;
  installationId: string;
  /** The commit the files were read at; the fixes are made on it. */
  baseSha: string;
  baseBranch: string | null;
  fetcher?: Fetcher;
}): Promise<AutomaticRemediation> {
  const { tenantId, projectId } = opts;
  const detected = detectVulnerabilities(opts.files);

  const existing = await q<{ file: string | null; type: string; status: string; pr_url: string | null }>(
    'SELECT file, type, status, pr_url FROM findings WHERE tenant_id = $1 AND project_id = $2',
    [tenantId, projectId]
  );
  const merged = new Set(
    (await q<{ url: string }>(`SELECT url FROM fix_pull_requests WHERE tenant_id = $1 AND project_id = $2 AND state = 'merged'`, [tenantId, projectId])).map((r) => r.url)
  );
  const tracked = new Map<string, number>();
  for (const f of existing) {
    if (f.status === 'verified_fixed' || (f.pr_url && merged.has(f.pr_url))) continue;
    const key = findingKey(f.file ?? '', f.type);
    tracked.set(key, (tracked.get(key) ?? 0) + 1);
  }

  const seen = new Map<string, number>();
  const fresh: DetectedFinding[] = [];
  for (const d of detected) {
    const key = findingKey(d.file, d.findingType);
    const n = (seen.get(key) ?? 0) + 1;
    seen.set(key, n);
    if (n > (tracked.get(key) ?? 0)) fresh.push(d);
  }

  const project = await q1<{ delivery_mode: 'git_pr' | 'folder_bundle' }>('SELECT delivery_mode FROM projects WHERE id = $1 AND tenant_id = $2', [projectId, tenantId]);
  const stack = detectStack(opts.files as Record<string, string>);
  const rows: any[] = [];
  for (const d of fresh) {
    const row = toFindingRow(
      {
        type: d.findingType,
        severity: d.severity,
        title: d.name,
        description: d.explanation,
        file: d.file,
        line: d.scope.startLine,
        source: 'sast',
        needsExtraReview: /auth|password|payment|checkout/i.test(d.file),
      },
      { tenantId, projectId, deliveryMode: project?.delivery_mode ?? 'git_pr', stack }
    );
    await exec(
      `INSERT INTO findings (
        id, tenant_id, project_id, delivery_mode, type, severity, cwe_id, title, description,
        file, line, endpoint, payload_used, stack_backend, stack_frontend, source, status,
        pr_url, bundle_id, evidence_urls, needs_extra_review, ai_meta_json, created_at, updated_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24)`,
      [
        row.id, row.tenant_id, row.project_id, row.delivery_mode, row.type, row.severity, row.cwe_id,
        row.title, row.description, row.file, row.line, row.endpoint, row.payload_used, row.stack_backend,
        row.stack_frontend, row.source, row.status, row.pr_url, row.bundle_id, row.evidence_urls,
        row.needs_extra_review, row.ai_meta_json, row.created_at, row.updated_at,
      ]
    );
    rows.push(row);
  }
  if (!rows.length) return { findingsAdded: 0, unfixable: 0, pullRequests: [] };

  const { results, files: fixed } = applyFixes(rows.map(mapFinding), opts.files as Record<string, string>);
  const byFile = new Map<string, Array<{ fix: FixResult; row: any }>>();
  for (const fix of results) {
    if (!fix.applied) continue;
    const row = rows.find((r) => r.id === fix.findingId);
    if (!row) continue;
    byFile.set(fix.filePath, [...(byFile.get(fix.filePath) ?? []), { fix, row }]);
  }
  const unfixable = results.filter((r) => !r.applied).length;

  const openPrs = await q<{
    delivery_id: string;
    number: number;
    url: string;
    branch: string;
  }>(
    `SELECT delivery_id, number, url, branch
       FROM fix_pull_requests
      WHERE tenant_id = $1 AND project_id = $2 AND state = 'open'
      ORDER BY opened_at DESC`,
    [tenantId, projectId]
  );
  const openPrByUrl = new Map(openPrs.map((p) => [p.url, p]));
  const openPrByFile = new Map<string, { delivery_id: string; number: number; url: string; branch: string }>();
  for (const f of existing) {
    if (f.file && f.pr_url && openPrByUrl.has(f.pr_url) && !openPrByFile.has(f.file)) {
      openPrByFile.set(f.file, openPrByUrl.get(f.pr_url)!);
    }
  }
  const bundleDeliveryIds = openPrs
    .map((p) => p.delivery_id)
    .filter((d) => d && !d.startsWith('auto:') && !d.startsWith('finding:'));
  if (bundleDeliveryIds.length) {
    const bundles = await q<{ id: string; files_changed_json: string }>(
      `SELECT id, files_changed_json FROM fix_bundles WHERE tenant_id = $1 AND project_id = $2 AND id = ANY($3::text[])`,
      [tenantId, projectId, bundleDeliveryIds]
    );
    const openPrByDelivery = new Map(openPrs.map((p) => [p.delivery_id, p]));
    for (const b of bundles) {
      const pr = openPrByDelivery.get(b.id);
      if (!pr) continue;
      try {
        const changed = JSON.parse(b.files_changed_json) as Array<{ path?: string }>;
        for (const item of changed) {
          if (item.path && !openPrByFile.has(item.path)) openPrByFile.set(item.path, pr);
        }
      } catch {
        // ignore malformed json
      }
    }
  }
  const fileOpenPr = (file: string) => {
    const mapped = openPrByFile.get(file);
    if (mapped) return mapped;
    const prefix = `aise/fix/${createHash('sha1').update(`${projectId}:${file}`).digest('hex').slice(0, 12)}-`;
    return openPrs.find((p) => p.branch.startsWith(prefix)) ?? null;
  };

  const github = await client(opts.fetcher);
  const pullRequests: AutomaticPullRequest[] = [];
  for (const [file, items] of byFile) {
    const ids = items.map((i) => i.row.id as string);
    const existingOpen = fileOpenPr(file);
    if (existingOpen) {
      pullRequests.push({
        file,
        branch: existingOpen.branch,
        url: existingOpen.url,
        number: Number(existingOpen.number),
        findingIds: ids,
        reused: true,
      });
      continue;
    }

    // The random part keeps a later regression from landing on the branch (and pull request) of an earlier one.
    const branch = `aise/fix/${createHash('sha1').update(`${projectId}:${file}`).digest('hex').slice(0, 12)}-${opts.baseSha.slice(0, 8)}-${nanoid(6)}`;
    const deliveryId = `auto:${branch}`;
    const title = `SPECTRA: fix ${ids.length} security finding${ids.length === 1 ? '' : 's'} in ${file}`;
    const body = [
      'Opened by SPECTRA Remediate after a scan of the default branch. Review it like any other change; SPECTRA never merges.',
      '',
      ...items.map(({ fix, row }) => `- **${row.title}** (${row.type}, ${row.severity}, ${row.cwe_id})${row.line ? ` line ${row.line}` : ''}: ${fix.whatWasWrong} Changed: ${fix.whatWeChanged}`),
    ].join('\n');

    let opened;
    try {
      opened = await github.open({
        repoFullName: opts.repoFullName,
        installationId: opts.installationId,
        baseSha: opts.baseSha,
        baseBranch: opts.baseBranch,
        branch,
        title,
        body,
        commitMessage: `${title}\n\nFindings ${ids.join(', ')}.`,
        files: [{ path: file, content: fixed[file] ?? items[0].fix.fixedContent }],
      });
    } catch (error) {
      pullRequests.push({ file, branch, url: null, number: null, findingIds: ids, reused: false, error: error instanceof Error ? error.message : String(error) });
      continue;
    }

    if (!(await pullRequestForDelivery(tenantId, deliveryId))) {
      const id = nanoid();
      const now = new Date().toISOString();
      await exec(
        `INSERT INTO fix_pull_requests (id, tenant_id, project_id, session_id, delivery_id, finding_id, repo_full_name, number, url, branch, head_sha, base_sha, state, opened_by, opened_at, merged_at, closed_at)
         VALUES ($1, $2, $3, NULL, $4, NULL, $5, $6, $7, $8, $9, $10, $11, NULL, $12, $13, $14)`,
        [id, tenantId, projectId, deliveryId, opts.repoFullName, opened.number, opened.url, opened.branch, opened.headSha, opts.baseSha, opened.state, now, opened.mergedAt, opened.closedAt]
      );
      await writeAudit({
        tenantId,
        actorType: 'system',
        action: 'remediate.auto_pr_opened',
        resourceType: 'fix_pull_request',
        resourceId: id,
        metadata: { projectId, repo: opts.repoFullName, number: opened.number, file, branch: opened.branch, findingIds: ids },
      });
    }
    await exec(`UPDATE findings SET status = 'pr_opened', pr_url = $1, updated_at = $2 WHERE tenant_id = $3 AND id = ANY($4::text[])`, [
      opened.url,
      new Date().toISOString(),
      tenantId,
      ids,
    ]);
    pullRequests.push({ file, branch: opened.branch, url: opened.url, number: opened.number, findingIds: ids, reused: opened.reused });
  }

  return { findingsAdded: rows.length, unfixable, pullRequests };
}

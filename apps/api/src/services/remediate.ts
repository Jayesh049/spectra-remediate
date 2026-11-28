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

export async function createFixBundle(opts: {
  tenantId: string;
  projectId: string;
  findingIds?: string[];
  /** Who asked for the bundle; the gate records its model calls against them. */
  actorUserId?: string | null;
}): Promise<{ bundleId: string; fixedArtifactKey: string; changelogKey: string; filesChanged: unknown[] }> {
  const project = await q1(`SELECT * FROM projects WHERE id = $1 AND tenant_id = $2`, [opts.projectId, opts.tenantId]) as any;
  if (!project) throw new Error('Project not found');
  if (!project.original_artifact_key) throw new Error('Project has no uploaded artifact');

  const artifacts = getArtifactsDir();
  const extractDir = path.join(artifacts, opts.tenantId, opts.projectId, 'src');
  if (!fs.existsSync(extractDir)) {
    throw new Error('Source extract missing — re-upload project');
  }

  let findingRows = await q(`SELECT * FROM findings WHERE project_id = $1 AND tenant_id = $2 AND status IN ('open','verification_failed')`, [opts.projectId, opts.tenantId]) as any[];

  if (opts.findingIds?.length) {
    const set = new Set(opts.findingIds);
    findingRows = findingRows.filter((f) => set.has(f.id));
  }

  const files = walkFiles(extractDir);
  const { results, files: fixedFiles } = applyFixes(findingRows.map(mapFinding), files);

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
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, [bundleId, opts.tenantId, opts.projectId, project.original_artifact_key, fixedKey, changelogKey, JSON.stringify(filesChanged), expires, now]);

  for (const r of results.filter((x) => x.applied)) {
    await exec(`UPDATE findings SET status = 'bundle_ready', bundle_id = $1, updated_at = $2 WHERE id = $3 AND tenant_id = $4`, [bundleId, now, r.findingId, opts.tenantId]);
  }

  return { bundleId, fixedArtifactKey: fixedKey, changelogKey, filesChanged };
}

/** Produce PR-style payload for Git mode (no real GitHub call unless configured) */
export async function createPrDescriptors(opts: {
  tenantId: string;
  projectId: string;
  findingIds?: string[];
}): Promise<Array<{ findingId: string; branch: string; title: string; body: string; diff: string; prUrl: string }>> {
  const project = await q1(`SELECT * FROM projects WHERE id = $1 AND tenant_id = $2`, [opts.projectId, opts.tenantId]) as any;
  if (!project) throw new Error('Project not found');

  const extractDir = path.join(getArtifactsDir(), opts.tenantId, opts.projectId, 'src');
  let findingRows = await q(`SELECT * FROM findings WHERE project_id = $1 AND tenant_id = $2 AND status = 'open'`, [opts.projectId, opts.tenantId]) as any[];
  if (opts.findingIds?.length) {
    const set = new Set(opts.findingIds);
    findingRows = findingRows.filter((f) => set.has(f.id));
  }

  const files = walkFiles(extractDir);
  const out: Array<{ findingId: string; branch: string; title: string; body: string; diff: string; prUrl: string }> = [];

  for (const row of findingRows) {
    const { results } = applyFixes([mapFinding(row)], files);
    const fix = results[0];
    if (!fix?.applied) continue;
    const branch = `aisecurity/fix-${row.type}-${row.id.slice(0, 8)}`;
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
      fix.whatWeChanged,
      '',
      `### File`,
      `\`${fix.filePath}\`${row.line ? `:${row.line}` : ''}`,
      '',
      `_Human review required — AI Security never auto-merges._`,
    ].join('\n');

    const prUrl = project.github_repo_full_name
      ? `https://github.com/${project.github_repo_full_name}/compare/${branch}?expand=1`
      : `local://pr/${branch}`;

    await exec(`UPDATE findings SET status = 'pr_opened', pr_url = $1, updated_at = $2 WHERE id = $3 AND tenant_id = $4`, [prUrl, new Date().toISOString(), row.id, opts.tenantId]);

    out.push({ findingId: row.id, branch, title, body, diff: fix.unifiedDiff, prUrl });
  }

  return out;
}

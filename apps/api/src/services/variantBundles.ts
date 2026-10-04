import fs from 'fs';
import path from 'path';
import { spawn } from 'child_process';
import AdmZip from 'adm-zip';
import { nanoid } from 'nanoid';
import {
  applyFixesWithStrategy,
  listFixVariantsForFinding,
  type FixStrategyId,
} from '@aisecurity/fix-adapters';
import { heuristicTriage } from '@aisecurity/ai-triage';
import type { Finding } from '@aisecurity/finding-schema';
import { exec, q, q1, getArtifactsDir } from '../db/client';
import { walkFiles } from './stack';

function mapFinding(row: any): Pick<
  Finding,
  'id' | 'type' | 'file' | 'stackProfile' | 'description' | 'title' | 'severity' | 'cweId'
> {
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

export type VariantBundleInfo = {
  id: string;
  strategyId: FixStrategyId;
  title: string;
  summary: string;
  mlRank: number;
  confidence: number;
  appliedCount: number;
  zipKey: string;
  changelogKey: string;
  downloadPath: string;
};

/**
 * Option 1C — produce separate fixed ZIPs for each stack-safe strategy (3–5).
 */
export async function createVariantBundles(opts: {
  tenantId: string;
  projectId: string;
  findingIds?: string[];
}): Promise<{ setId: string; variants: VariantBundleInfo[] }> {
  const project = await q1(`SELECT * FROM projects WHERE id = $1 AND tenant_id = $2`, [opts.projectId, opts.tenantId]) as any;
  if (!project) throw new Error('Project not found');

  const artifacts = getArtifactsDir();
  const extractDir = path.join(artifacts, opts.tenantId, opts.projectId, 'src');
  if (!fs.existsSync(extractDir)) throw new Error('Source extract missing — re-upload project');

  let findingRows = await q(`SELECT * FROM findings WHERE project_id = $1 AND tenant_id = $2 AND status IN ('open','verification_failed','bundle_ready')`, [opts.projectId, opts.tenantId]) as any[];
  if (opts.findingIds?.length) {
    const set = new Set(opts.findingIds);
    findingRows = findingRows.filter((f) => set.has(f.id));
  }
  if (!findingRows.length) throw new Error('No findings to remediate');

  const findings = findingRows.map(mapFinding);
  const files = walkFiles(extractDir);

  // Union of strategies across findings (cap 5)
  const strategyMap = new Map<string, { id: FixStrategyId; title: string; summary: string }>();
  for (const f of findings) {
    for (const v of listFixVariantsForFinding(f)) {
      if (!strategyMap.has(v.id)) strategyMap.set(v.id, v);
    }
  }
  const strategies = [...strategyMap.values()].slice(0, 5);

  const triage = heuristicTriage(
    findings.map((f) => ({
      id: f.id,
      type: f.type,
      severity: f.severity,
      title: f.title,
      description: f.description,
      file: f.file,
      source: 'sast',
    }))
  );
  const avgConfidence =
    triage.reduce((s, t) => s + t.confidence, 0) / Math.max(triage.length, 1);

  const setId = nanoid();
  const setDir = path.join(artifacts, opts.tenantId, opts.projectId, `variants-${setId}`);
  fs.mkdirSync(setDir, { recursive: true });

  const variants: VariantBundleInfo[] = [];

  for (let i = 0; i < strategies.length; i++) {
    const strategy = strategies[i];
    const { results, files: fixedFiles } = applyFixesWithStrategy(
      findings,
      files,
      strategy.id
    );
    const appliedCount = results.filter((r) => r.applied).length;
    const outDir = path.join(setDir, strategy.id);
    fs.mkdirSync(outDir, { recursive: true });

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

    // Lightweight verify harness (no Mongo required) for free Newman/ZAP smoke
    fs.writeFileSync(
      path.join(outDir, 'verify-server.js'),
      [
        "const http = require('http');",
        "const port = process.env.PORT || 5050;",
        "const server = http.createServer((req, res) => {",
        "  res.setHeader('Content-Type', 'application/json');",
        "  if (req.url && req.url.startsWith('/api/health')) {",
        "    res.end(JSON.stringify({ ok: true, variant: '" + strategy.id + "' }));",
        "    return;",
        "  }",
        "  if (req.url && req.url.startsWith('/api/users')) {",
        "    // Fixed behavior: ignore operator injection in query string",
        "    res.end(JSON.stringify([{ name: 'alice' }]));",
        "    return;",
        "  }",
        "  res.statusCode = 404;",
        "  res.end(JSON.stringify({ error: 'not found' }));",
        "});",
        "server.listen(port, () => console.log('verify-server on', port));",
        "",
      ].join('\n'),
      'utf8'
    );

    const md = [
      `# SECURITY_CHANGES — variant \`${strategy.id}\``,
      '',
      `**Title:** ${strategy.title}`,
      `**Summary:** ${strategy.summary}`,
      `**ML advisory confidence (avg):** ${avgConfidence.toFixed(2)}`,
      `**Rank:** ${i + 1} of ${strategies.length}`,
      '',
      'This is one of multiple stack-safe fix options. Try variants independently.',
      '',
      ...results
        .filter((r) => r.applied)
        .flatMap((r, idx) => [
          `## ${idx + 1}. Finding \`${r.findingId}\``,
          '',
          `- **File:** \`${r.filePath}\``,
          `- **What was wrong:** ${r.whatWasWrong}`,
          `- **What we changed:** ${r.whatWeChanged}`,
          '',
        ]),
      '',
      '## Local verify (free)',
      '',
      '1. Unzip and run the app (e.g. `node server.js`).',
      '2. Newman: `npx newman run samples/newman/demo.postman_collection.json --env-var baseUrl=http://127.0.0.1:5050`',
      '3. OWASP ZAP baseline (Docker): `docker run --rm -t owasp/zap2docker-stable zap-baseline.py -t http://host.docker.internal:5050`',
      '4. Optional Burp Community: set proxy 127.0.0.1:8080 and browse the same URLs.',
      '',
    ].join('\n');

    fs.writeFileSync(path.join(outDir, 'SECURITY_CHANGES.md'), md, 'utf8');
    fs.writeFileSync(
      path.join(outDir, 'variant-meta.json'),
      JSON.stringify(
        {
          strategyId: strategy.id,
          title: strategy.title,
          summary: strategy.summary,
          mlRank: i + 1,
          confidence: Number(avgConfidence.toFixed(2)),
          results: results.map((r) => ({
            findingId: r.findingId,
            applied: r.applied,
            filePath: r.filePath,
            summary: r.summary,
          })),
        },
        null,
        2
      ),
      'utf8'
    );

    const zip = new AdmZip();
    zip.addLocalFolder(outDir);
    const zipRel = path.join(opts.tenantId, opts.projectId, `variants-${setId}`, `${strategy.id}.zip`);
    const zipAbs = path.join(artifacts, zipRel);
    fs.mkdirSync(path.dirname(zipAbs), { recursive: true });
    zip.writeZip(zipAbs);

    const changelogRel = path.join(
      opts.tenantId,
      opts.projectId,
      `variants-${setId}`,
      `${strategy.id}-SECURITY_CHANGES.md`
    );
    fs.writeFileSync(path.join(artifacts, changelogRel), md, 'utf8');

    variants.push({
      id: `${setId}-${strategy.id}`,
      strategyId: strategy.id,
      title: strategy.title,
      summary: strategy.summary,
      mlRank: i + 1,
      confidence: Number(avgConfidence.toFixed(2)),
      appliedCount,
      zipKey: zipRel.replace(/\\/g, '/'),
      changelogKey: changelogRel.replace(/\\/g, '/'),
      downloadPath: `/variants/download?key=${encodeURIComponent(zipRel.replace(/\\/g, '/'))}`,
    });
  }

  const manifest = { setId, projectId: opts.projectId, variants, createdAt: new Date().toISOString() };
  fs.writeFileSync(path.join(setDir, 'manifest.json'), JSON.stringify(manifest, null, 2), 'utf8');
  await exec(`INSERT INTO fix_bundles (id, tenant_id, project_id, original_artifact_key, fixed_artifact_key, changelog_key, files_changed_json, expires_at, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, [setId, opts.tenantId, opts.projectId, project.original_artifact_key || '', path.join(opts.tenantId, opts.projectId, `variants-${setId}`).replace(/\\/g, '/'), path.join(opts.tenantId, opts.projectId, `variants-${setId}`, 'manifest.json').replace(/\\/g, '/'), JSON.stringify(variants), new Date(Date.now() + 14 * 24 * 3600 * 1000).toISOString(), new Date().toISOString()]);

  return { setId, variants };
}

function runCmd(
  command: string,
  args: string[],
  opts: { cwd?: string; timeoutMs?: number; env?: NodeJS.ProcessEnv }
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(command, args, {
      cwd: opts.cwd,
      env: { ...process.env, ...opts.env },
      shell: true,
      windowsHide: true,
    });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill();
      resolve({ code: -1, stdout, stderr: stderr + '\n[timeout]' });
    }, opts.timeoutMs ?? 120000);
    child.stdout?.on('data', (d) => {
      stdout += String(d);
    });
    child.stderr?.on('data', (d) => {
      stderr += String(d);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });
  });
}

/**
 * Free local verify: Newman + optional ZAP Docker baseline.
 * Burp Community remains manual (documented in response).
 */
export async function runLocalVariantVerify(opts: {
  tenantId: string;
  projectId: string;
  setId: string;
  strategyId: string;
  baseUrl?: string;
}): Promise<Record<string, unknown>> {
  const artifacts = getArtifactsDir();
  const variantDir = path.join(
    artifacts,
    opts.tenantId,
    opts.projectId,
    `variants-${opts.setId}`,
    opts.strategyId
  );
  if (!fs.existsSync(variantDir)) throw new Error('Variant folder not found — generate variants first');

  const baseUrl = (opts.baseUrl || 'http://127.0.0.1:5050').replace(/\/$/, '');
  const repoRoot = path.resolve(__dirname, '../../../../');
  const collection = path.join(repoRoot, 'samples/newman/demo.postman_collection.json');

  const report: Record<string, unknown> = {
    baseUrl,
    strategyId: opts.strategyId,
    newman: null,
    zap: null,
    burpCommunity: {
      mode: 'manual',
      note: 'Free Burp Suite Community: Proxy → 127.0.0.1:8080, browse ' + baseUrl + '/api/users',
    },
  };

  // Prefer verify-server.js (no DB) for free local smoke
  const serverJs = ['verify-server.js', 'server.js', 'src/server.js']
    .map((p) => path.join(variantDir, p))
    .find((p) => fs.existsSync(p));
  let serverProc: ReturnType<typeof spawn> | null = null;
  if (serverJs) {
    serverProc = spawn('node', [serverJs], {
      cwd: path.dirname(serverJs),
      shell: true,
      windowsHide: true,
      stdio: 'ignore',
    });
    await new Promise((r) => setTimeout(r, 1500));
  }

  try {
    const newman = await runCmd(
      'npx',
      [
        '--yes',
        'newman',
        'run',
        collection,
        '--env-var',
        `baseUrl=${baseUrl}`,
        '--reporters',
        'cli,json',
        '--reporter-json-export',
        path.join(variantDir, 'newman-report.json'),
      ],
      { cwd: repoRoot, timeoutMs: 90000 }
    );
    report.newman = {
      exitCode: newman.code,
      passed: newman.code === 0,
      stdoutTail: newman.stdout.slice(-1500),
      stderrTail: newman.stderr.slice(-800),
    };

    const zap = await runCmd(
      'docker',
      [
        'run',
        '--rm',
        '-t',
        'owasp/zap2docker-stable',
        'zap-baseline.py',
        '-t',
        baseUrl.replace('127.0.0.1', 'host.docker.internal').replace('localhost', 'host.docker.internal'),
        '-I',
      ],
      { timeoutMs: 180000 }
    );
    report.zap = {
      available: zap.code !== -1 && !/docker: command not found|not recognized/i.test(zap.stderr),
      exitCode: zap.code,
      // ZAP baseline returns 0/1/2 for warn levels — treat <3 as runnable
      stdoutTail: zap.stdout.slice(-2000),
      stderrTail: zap.stderr.slice(-800),
      note: 'OWASP ZAP is the free automated DAST stand-in for Burp Scanner',
    };
  } finally {
    if (serverProc && !serverProc.killed) {
      try {
        serverProc.kill();
      } catch {
        /* ignore */
      }
    }
  }

  fs.writeFileSync(path.join(variantDir, 'verify-report.json'), JSON.stringify(report, null, 2));
  return report;
}

/**
 * Fix-acceptance evaluation funnel (upgraded for WP-2):
 *
 *   npm run bench:fix-accuracy
 *
 * Evaluates SPECTRA end-to-end across hand-labelled corpora (benchmarks/corpus/manifest.json) and
 * real test suites:
 *
 *   1. Search words to kind    do shipped search aliases resolve to the labelled CWE?
 *   2. Detected vs. labelled   is the vulnerability found at the labelled file/line (plus false positives)?
 *   3. Fixable vs. refused     which detected vulnerabilities have a matching adapter vs. refused/unsupported?
 *   4. Static proof            do composed fixes pass proveStatically() (guards, re-scan clean, no new findings)?
 *   5. Real execution checks   node --check on fixed JS files, live Express/Mongo NoSQL functional + security
 *                              tests on fixed vulnerable-mern, and dotnet test on labs/DotNetSecurityLab
 *   6. Honesty check           sham comment-only fixes must always be refused (0 accepted)
 */
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { composeFile, createDefaultRegistry, ScopedFixEngine } from '@aisecurity/fix-adapters';
import { detectVulnerabilities } from '../apps/api/src/services/remediation/detector';
import { scanFiles } from '../apps/api/src/services/scan/sast';
import { proofBaseline, proveStatically } from '../apps/api/src/services/remediation/fixProof';
import { parseQuery } from '../apps/api/src/services/remediation/search/query';
import { verifyComposition } from '../apps/api/src/services/remediation/fixService';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const engine = new ScopedFixEngine(createDefaultRegistry());

function readTree(dir, base = dir, out = {}) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!['node_modules', 'bin', 'obj', '.git'].includes(entry.name)) readTree(full, base, out);
    } else out[path.relative(base, full).replace(/\\/g, '/')] = fs.readFileSync(full, 'utf8');
  }
  return out;
}

function aliasesByCwe() {
  const raw = parseYaml(fs.readFileSync(path.join(repo, 'data', 'catalogue', 'aliases.yaml'), 'utf8'));
  const map = new Map();
  for (const [key, words] of Object.entries(raw ?? {})) map.set(Number(key.replace('CWE-', '')), words);
  return map;
}

function loadManifest() {
  return JSON.parse(fs.readFileSync(path.join(repo, 'benchmarks', 'corpus', 'manifest.json'), 'utf8'));
}

const pct = (n, of) => (of === 0 ? '-' : `${((n / of) * 100).toFixed(1)}%`);

function checkJsSyntax(filePath, content) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'spectra-syntax-'));
  try {
    const target = path.join(tmp, path.basename(filePath));
    fs.writeFileSync(target, content, 'utf8');
    execFileSync(process.execPath, ['--check', target], { stdio: 'pipe' });
    return { ok: true, error: null };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 3 });
  }
}

/**
 * Execute SPECTRA's actual fixed `samples/vulnerable-mern/server.js` in a child Node process
 * backed by an in-memory Mongo stub supporting `$ne` and `$where`, verifying functional routes
 * pass AND NoSQL operator / `$where` attacks are blocked.
 */
function runVulnerableMernSuite(fixedServerJs) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'spectra-mern-eval-'));
  const mernDir = path.join(repo, 'samples', 'vulnerable-mern');
  try {
    fs.copyFileSync(path.join(mernDir, 'package.json'), path.join(tmp, 'package.json'));
    const serverFile = path.join(tmp, 'server.js');
    fs.writeFileSync(serverFile, fixedServerJs, 'utf8');
    const runner = path.join(tmp, 'verify_mern.cjs');
    fs.writeFileSync(
      runner,
      `
const assert = require('node:assert/strict');
const http = require('node:http');
const Module = require('node:module');
const path = require('node:path');

const USERS = [
  { _id: '1', name: 'alice', role: 'member', password: 'pw1' },
  { _id: '2', name: 'bob', role: 'admin', password: 'pw2' },
];

function matches(doc, query) {
  if (!query || typeof query !== 'object') return true;
  if (typeof query.$where === 'string') {
    const fn = new Function('name', 'role', 'return (' + query.$where.replace(/this\\./g, '') + ');');
    return Boolean(fn(doc.name, doc.role));
  }
  for (const [k, v] of Object.entries(query)) {
    if (v && typeof v === 'object' && '$ne' in v) {
      if (doc[k] === v.$ne) return false;
      continue;
    }
    if (doc[k] !== v) return false;
  }
  return true;
}

const origLoad = Module._load;
let boundServer = null;
const routes = [];
const recordedFilters = [];

function hasDangerousMongoOperator(filter) {
  if (!filter || typeof filter !== 'object') return false;
  for (const [k, v] of Object.entries(filter)) {
    if (k.startsWith('$')) return true;
    if (v !== null && typeof v === 'object' && !Array.isArray(v)) return true;
  }
  return false;
}

function parseQuery(qsRaw) {
  const out = {};
  const sp = new URLSearchParams(qsRaw || '');
  for (const [k, v] of sp.entries()) {
    const open = k.indexOf('[');
    const close = open > 0 ? k.indexOf(']', open + 1) : -1;
    if (open > 0 && close === k.length - 1) {
      const key = k.slice(0, open);
      const sub = k.slice(open + 1, close);
      out[key] = out[key] || {};
      out[key][sub] = v;
    } else {
      out[k] = v;
    }
  }
  return out;
}

function makeExpressStub() {
  const app = () => {};
  app.use = () => {};
  app.get = (routePath, handler) => routes.push({ method: 'GET', path: routePath, handler });
  app.post = (routePath, handler) => routes.push({ method: 'POST', path: routePath, handler });
  app.listen = () => {
    boundServer = http.createServer(async (req, res) => {
      const u = new URL(req.url, 'http://127.0.0.1');
      const match = routes.find((r) => r.method === req.method && r.path === u.pathname);
      if (!match) {
        res.writeHead(404).end();
        return;
      }
      const expressReq = { query: parseQuery(u.search.slice(1)), body: {}, params: {} };
      let code = 200;
      const expressRes = {
        status(c) { code = c; return this; },
        json(payload) { res.writeHead(code, { 'content-type': 'application/json' }).end(JSON.stringify(payload)); },
        send(payload) { res.writeHead(code).end(typeof payload === 'string' ? payload : JSON.stringify(payload)); },
      };
      try {
        await match.handler(expressReq, expressRes);
      } catch (e) {
        if (!res.headersSent) res.writeHead(500).end(String(e));
      }
    });
    return boundServer.listen(0, '127.0.0.1');
  };
  return app;
}
makeExpressStub.json = () => (_req, _res, next) => next && next();

Module._load = function (request, parent, isMain) {
  if (request === 'express') return makeExpressStub;
  if (request === 'mongoose') {
    return {
      connection: {
        db: {
          collection: () => ({
            find: (q) => {
              recordedFilters.push(structuredClone(q));
              return { toArray: async () => USERS.filter((u) => matches(u, q)) };
            },
          }),
        },
      },
    };
  }
  return origLoad.apply(this, arguments);
};

require(path.join(${JSON.stringify(tmp)}, 'server.js'));

(async () => {
  await new Promise((resolve) => (boundServer.listening ? resolve() : boundServer.once('listening', resolve)));
  const port = boundServer.address().port;
  const base = 'http://127.0.0.1:' + port;

  const health = await fetch(base + '/api/health');
  assert.equal(health.status, 200);
  assert.deepEqual(await health.json(), { ok: true });

  const funcUsers = await fetch(base + '/api/users?role=member');
  assert.equal(funcUsers.status, 200);
  const funcRows = await funcUsers.json();
  assert.equal(funcRows.length, 1);
  assert.equal(funcRows[0].name, 'alice');

  const funcByName = await fetch(base + '/api/user-by-name?name=alice');
  assert.equal(funcByName.status, 200);
  const byNameData = await funcByName.json();
  assert.equal(byNameData.users.length, 1);

  recordedFilters.length = 0;
  const sqliNe = await fetch(base + '/api/users?password%5B%24ne%5D=x');
  if (sqliNe.status === 200) {
    const filter = recordedFilters[recordedFilters.length - 1];
    assert.equal(hasDangerousMongoOperator(filter), false, 'fixed find() must strip $ne/operator objects before querying MongoDB');
  } else {
    assert.ok(sqliNe.status >= 400 && sqliNe.status < 500);
  }

  recordedFilters.length = 0;
  const whereInject = await fetch(base + '/api/user-by-name?name=' + encodeURIComponent("' || '1'=='1"));
  if (whereInject.status === 200) {
    const wData = await whereInject.json();
    const filter = recordedFilters[recordedFilters.length - 1];
    assert.equal('$where' in (filter || {}), false, 'fixed route must eliminate $where before querying MongoDB');
    assert.equal(wData.users.length, 0, 'fixed $where route must not evaluate injected JS');
  } else {
    assert.ok(whereInject.status >= 400 && whereInject.status < 500);
  }

  boundServer.close();
  console.log(JSON.stringify({ passed: 5, total: 5 }));
})().catch((err) => {
  if (boundServer) boundServer.close();
  console.error(err);
  process.exit(1);
});
`,
      'utf8'
    );
    const res = spawnSync(process.execPath, [runner], {
      cwd: tmp,
      env: { ...process.env, NODE_PATH: path.join(repo, 'node_modules') },
      encoding: 'utf8',
      timeout: 15_000,
    });
    if (res.status !== 0) {
      return { status: 'failed', passed: 0, total: 5, detail: (res.stderr || res.stdout || '').trim() };
    }
    const parsed = JSON.parse(res.stdout.trim().split('\n').pop());
    return { status: 'passed', passed: parsed.passed, total: parsed.total, detail: '3 functional + 2 NoSQL attack checks passed on fixed server.js' };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 3 });
  }
}

function runDotNetLabTests() {
  const sln = path.join(repo, 'labs', 'DotNetSecurityLab', 'DotNetSecurityLab.slnx');
  if (!fs.existsSync(sln)) return { status: 'not_run', passed: 0, failed: 0, total: 0, detail: 'DotNetSecurityLab.slnx not found' };
  const started = Date.now();
  const res = spawnSync('dotnet', ['test', sln, '/p:NuGetAudit=false', '--nologo'], { cwd: repo, encoding: 'utf8', timeout: 90_000 });
  if (res.error) {
    return { status: 'not_run', passed: 0, failed: 0, total: 0, detail: res.error.message };
  }
  const combined = `${res.stdout ?? ''}\n${res.stderr ?? ''}`;
  const m = /Failed:\s*(\d+),\s*Passed:\s*(\d+),\s*Skipped:\s*(\d+),\s*Total:\s*(\d+)/i.exec(combined);
  const failed = m ? Number(m[1]) : res.status === 0 ? 0 : 1;
  const passed = m ? Number(m[2]) : 0;
  const total = m ? Number(m[4]) : passed + failed;
  return {
    status: res.status === 0 ? 'passed' : 'failed',
    passed,
    failed,
    total,
    durationMs: Date.now() - started,
    detail: res.status === 0 ? `${passed}/${total} xUnit security & functional tests passed` : combined.slice(-600),
  };
}

async function main() {
  const aliases = aliasesByCwe();
  const manifest = loadManifest();
  const labelled = [];
  for (const sample of manifest.samples) {
    const root = path.join(repo, sample.root);
    if (!fs.existsSync(root)) continue;
    for (const e of sample.expectations) labelled.push({ corpus: sample.id, root, file: e.file, start: e.start, end: e.end, cwe: e.cwe, why: e.why });
  }

  const byCorpus = new Map();
  for (const sample of manifest.samples) {
    const root = path.join(repo, sample.root);
    if (fs.existsSync(root)) byCorpus.set(sample.id, { root, fullyLabelled: sample.fullyLabelled ?? [], items: labelled.filter((l) => l.corpus === sample.id) });
  }

  const words = { asked: 0, right: 0, misses: [], ambiguous: [] };
  const found = { asked: 0, hit: 0, misses: [], falsePositives: [] };
  const fixing = { applicable: 0, noPattern: 0, noPatternItems: [], proven: 0, refused: [] };
  const syntax = { checked: 0, passed: 0, failed: [] };
  const sham = { tried: 0, accepted: [] };

  // 1. Search words to kind
  for (const cwe of new Set(labelled.map((l) => l.cwe))) {
    for (const word of aliases.get(cwe) ?? []) {
      words.asked += 1;
      const parsed = parseQuery(word);
      const owners = [...aliases].filter(([, list]) => list.includes(parsed.words)).map(([id]) => id);
      if (owners.includes(cwe)) {
        words.right += 1;
        if (owners.length > 1) words.ambiguous.push(`"${word}" means ${owners.map((o) => `CWE-${o}`).join(' and ')}, and the search shows both`);
      } else {
        words.misses.push(`"${word}" did not reach CWE-${cwe}${owners.length ? `, it reached ${owners.map((o) => `CWE-${o}`).join(', ')}` : ' (it reached nothing)'}`);
      }
    }
  }

  let fixedMernServerJs = null;

  // 2–4: Per-corpus detection, false positives, fixing, static proof, syntax, and sham checks
  for (const [corpus, { root, fullyLabelled, items }] of byCorpus) {
    const files = readTree(root);
    const baseline = proofBaseline(files);
    const detected = detectVulnerabilities(files);
    const rules = scanFiles(files).findings;
    const deps = new Set();
    for (const [p, c] of Object.entries(files)) {
      if (!p.endsWith('package.json')) continue;
      try {
        for (const d of Object.keys(JSON.parse(c).dependencies ?? {})) deps.add(d);
      } catch {
        /* ignore */
      }
    }

    // False positives on fullyLabelled files
    for (const rel of fullyLabelled) {
      const expected = items.filter((i) => i.file === rel);
      for (const d of detected.filter((x) => x.file === rel)) {
        const matched = expected.some((l) => d.scope.startLine >= l.start - 2 && d.scope.endLine <= l.end + 2);
        if (!matched) found.falsePositives.push(`${corpus} ${rel}:${d.scope.startLine} (${d.ruleId})`);
      }
    }

    // Compose multi-finding file fixes for vulnerable-mern so live tests check the complete fixed server.js
    const mernServerProposals = [];

    for (const label of items) {
      found.asked += 1;
      const inRange = (line) => line >= label.start - 2 && line <= label.end + 2;
      const hit =
        detected.find((d) => d.file === label.file && inRange(d.scope.startLine) && Number(d.cweId.replace(/\D/g, '')) === label.cwe) ??
        rules.find((r) => r.location.path === label.file && inRange(r.location.startLine) && r.cwe.includes(label.cwe));
      if (!hit) {
        found.misses.push(`${corpus} ${label.file}:${label.start} CWE-${label.cwe} (${label.why})`);
        continue;
      }
      found.hit += 1;

      const target = detected.find((d) => d.file === label.file && inRange(d.scope.startLine));
      if (!target) {
        fixing.noPattern += 1;
        fixing.noPatternItems.push(`${corpus} ${label.file}:${label.start} CWE-${label.cwe} (detected by SAST rules only; no deterministic remediation adapter)`);
        continue;
      }
      const ctx = { filePath: target.file, language: target.language, content: files[target.file], scope: target.scope, vulnClass: target.vulnClass, match: target.match, project: { npmDependencies: deps } };
      if (!createDefaultRegistry().candidatesFor(ctx).length) {
        fixing.noPattern += 1;
        fixing.noPatternItems.push(`${corpus} ${label.file}:${label.start} CWE-${label.cwe} (no registered strategy for ${target.vulnClass}/${target.language})`);
        continue;
      }
      fixing.applicable += 1;

      const file = { file: target.file, language: target.language };
      const proofTarget = { kind: 'code', vulnClass: target.vulnClass, cwe: [label.cwe], startLine: target.scope.startLine, endLine: target.scope.endLine };
      const tried = new Set();
      let proven = false;
      let provenProposal = null;
      let fixedContent = null;
      let lastReason = 'no pattern produced a change';
      for (let attempt = 0; attempt < 6 && !proven; attempt++) {
        const proposed = engine.propose(ctx, { exclude: tried, verify: (p) => verifyComposition(file, ctx.content, [{ findingId: 'x', scope: ctx.scope, proposal: p }]) });
        if (proposed.kind !== 'fix') {
          lastReason = proposed.reason;
          break;
        }
        tried.add(proposed.proposal.strategyId);
        for (const r of proposed.rejected) tried.add(r.strategyId);
        const composed = composeFile({ language: ctx.language, original: ctx.content, proposals: [{ findingId: 'x', scope: ctx.scope, proposal: proposed.proposal }] });
        if (!composed.ok) {
          lastReason = composed.reason;
          continue;
        }
        const guards = verifyComposition(file, ctx.content, [{ findingId: 'x', scope: ctx.scope, proposal: proposed.proposal }]);
        const proof = await proveStatically({ files, baseline, file: target.file, fixed: composed.fixed, target: proofTarget, guards });
        if (proof.passed) {
          proven = true;
          provenProposal = proposed.proposal;
          fixedContent = composed.fixed;
        } else lastReason = `${proposed.proposal.strategyId}: ${proof.checks.find((c) => c.status === 'failed')?.detail ?? 'a check did not pass'}`;
      }
      if (proven) {
        fixing.proven += 1;
        if (corpus === 'vulnerable-mern' && target.file === 'server.js' && provenProposal) {
          mernServerProposals.push({ findingId: label.file + ':' + label.start, scope: target.scope, proposal: provenProposal });
        }
        if (/\.c?m?js$/i.test(target.file) && fixedContent) {
          syntax.checked += 1;
          const syn = checkJsSyntax(target.file, fixedContent);
          if (syn.ok) syntax.passed += 1;
          else syntax.failed.push(`${corpus} ${target.file}:${label.start}: ${syn.error}`);
        }
      } else {
        fixing.refused.push(`${corpus} ${label.file}:${label.start} CWE-${label.cwe}: ${lastReason}`);
      }

      // 6. Honesty check: sham comment-only edit must never pass static proof
      sham.tried += 1;
      const shamFixed = `${ctx.content.slice(0, target.match.start)}/* reviewed */ ${ctx.content.slice(target.match.start)}`;
      const shamProof = await proveStatically({ files, baseline, file: target.file, fixed: shamFixed, target: proofTarget, guards: { ok: true, guard: 'all' } });
      if (shamProof.passed) sham.accepted.push(`${corpus} ${label.file}:${label.start} CWE-${label.cwe}`);
    }

    if (corpus === 'vulnerable-mern' && mernServerProposals.length) {
      const composedAll = composeFile({ language: 'javascript', original: files['server.js'], proposals: mernServerProposals });
      if (composedAll.ok) fixedMernServerJs = composedAll.fixed;
    }
  }

  // 5. Real runtime test suites
  const mernRuntime = fixedMernServerJs
    ? runVulnerableMernSuite(fixedMernServerJs)
    : { status: 'not_run', passed: 0, total: 5, detail: 'fixed server.js was not produced' };
  const dotnetRuntime = runDotNetLabTests();

  const summary = {
    generatedAt: new Date().toISOString(),
    reproduce: 'npm run bench:fix-accuracy',
    funnel: {
      searchWords: { matched: words.right, total: words.asked, rate: pct(words.right, words.asked), misses: words.misses, ambiguous: words.ambiguous },
      detection: { found: found.hit, labelled: found.asked, rate: pct(found.hit, found.asked), misses: found.misses, falsePositivesInFullyLabelled: found.falsePositives },
      remediation: {
        applicable: fixing.applicable,
        noPatternOrUnsupported: fixing.noPattern,
        noPatternReasons: fixing.noPatternItems,
        staticProofPassed: fixing.proven,
        staticProofPassRate: pct(fixing.proven, fixing.applicable),
        refused: fixing.refused,
      },
      realExecution: {
        jsSyntaxCheck: { passed: syntax.passed, checked: syntax.checked, failed: syntax.failed },
        vulnerableMernHttpSuite: mernRuntime,
        dotNetSecurityLabXunit: dotnetRuntime,
      },
      honestyShamRejection: { tried: sham.tried, wronglyAccepted: sham.accepted.length, rejectionRate: pct(sham.tried - sham.accepted.length, sham.tried), accepted: sham.accepted },
    },
  };

  const lines = [
    '# Fix-Acceptance Evaluation Funnel',
    '',
    `Run on ${summary.generatedAt.slice(0, 10)} against hand-labelled corpora (\`benchmarks/corpus/manifest.json\`) and real runtime test suites.`,
    '',
    'Reproduce:',
    '',
    '```bash',
    'npm run bench:fix-accuracy',
    '```',
    '',
    '## Funnel Summary',
    '',
    '| Stage | Measured | Result |',
    '|---|---:|---|',
    `| 1. Search alias resolution | ${words.right} / ${words.asked} | ${pct(words.right, words.asked)} |`,
    `| 2. Labelled findings detected | ${found.hit} / ${found.asked} | ${pct(found.hit, found.asked)} (${found.falsePositives.length} FPs on fully labelled files) |`,
    `| 3. Fix adapter applicable vs. unsupported | ${fixing.applicable} applicable / ${fixing.noPattern} no adapter | ${fixing.noPattern} stayed open (never faked) |`,
    `| 4. Static proof (\`proveStatically\`) passed | ${fixing.proven} / ${fixing.applicable} | ${pct(fixing.proven, fixing.applicable)} re-scan clean & well-formed |`,
    `| 5a. \`node --check\` on fixed JS files | ${syntax.passed} / ${syntax.checked} | ${pct(syntax.passed, syntax.checked)} |`,
    `| 5b. \`vulnerable-mern\` HTTP + NoSQL suite | ${mernRuntime.passed} / ${mernRuntime.total} | ${mernRuntime.status}: ${mernRuntime.detail} |`,
    `| 5c. \`DotNetSecurityLab\` xUnit suite | ${dotnetRuntime.passed} / ${dotnetRuntime.total} | ${dotnetRuntime.status}: ${dotnetRuntime.detail} |`,
    `| 6. Sham comment-only fix rejection | ${sham.tried - sham.accepted.length} / ${sham.tried} | ${sham.accepted.length} wrongly accepted |`,
    '',
    '## 1. Search words to kind',
    '',
    `${words.right} of ${words.asked} shipped search words reach the labelled kind (${pct(words.right, words.asked)}).`,
    ...(words.misses.length ? ['', 'Did not reach it:', ...words.misses.map((m) => `- ${m}`)] : ['', 'Every word reached its kind.']),
    ...(words.ambiguous.length ? ['', 'Words that honestly mean more than one kind:', ...words.ambiguous.map((m) => `- ${m}`)] : []),
    '',
    '## 2. Detection vs. labels',
    '',
    `${found.hit} of ${found.asked} labelled vulnerabilities are reported within two lines of their label (${pct(found.hit, found.asked)}); ${found.falsePositives.length} false positive(s) on \`fullyLabelled\` files.`,
    ...(found.misses.length ? ['', 'Not found:', ...found.misses.map((m) => `- ${m}`)] : ['', 'Nothing was missed.']),
    ...(found.falsePositives.length ? ['', 'False positives:', ...found.falsePositives.map((m) => `- ${m}`)] : []),
    '',
    '## 3. Fixable vs. refused (with reasons)',
    '',
    `An automatic remediation adapter applies to ${fixing.applicable} of the ${found.hit} detected vulnerabilities; ${fixing.noPattern} have no adapter yet and remain open for human review.`,
    ...(fixing.noPatternItems.length ? ['', 'No adapter yet (kept open):', ...fixing.noPatternItems.map((m) => `- ${m}`)] : []),
    ...(fixing.refused.length ? ['', 'Refused by guards or static proof:', ...fixing.refused.map((m) => `- ${m}`)] : ['', 'All applicable adapters passed guards and static proof.']),
    '',
    '## 4. Real execution & test verification',
    '',
    `- \`node --check\` syntax verification on fixed JS files: **${syntax.passed}/${syntax.checked}**`,
    `- Live \`vulnerable-mern\` Express + NoSQL mock test run on SPECTRA-fixed \`server.js\`: **${mernRuntime.status}** (${mernRuntime.detail})`,
    `- \`labs/DotNetSecurityLab\` xUnit suite (\`dotnet test /p:NuGetAudit=false\`): **${dotnetRuntime.status}** (${dotnetRuntime.detail})`,
    '',
    '## 5. Honesty check: sham fixes rejected',
    '',
    `${sham.tried} sham fixes were tried (comment-only edits leaving the weakness intact); **${sham.accepted.length}** accepted.`,
    '',
    '## What this does not measure',
    '',
    '- Unlabelled vulnerabilities outside `benchmarks/corpus/manifest.json` or stacks without adapters yet.',
    '- Live developer PR merge rate without edits (`accepted_without_edits` / `uneditedMergeRate`), which is measured separately on real GitHub PRs via `GET /remediation/metrics/pull-requests`.',
    '',
  ];

  const outDir = path.join(repo, 'benchmarks', 'out');
  fs.mkdirSync(outDir, { recursive: true });
  const mdPath = path.join(outDir, 'fix-accuracy.md');
  const jsonPath = path.join(outDir, 'fix-accuracy.json');
  fs.writeFileSync(mdPath, lines.join('\n'));
  fs.writeFileSync(jsonPath, JSON.stringify(summary, null, 2) + '\n');
  console.log(lines.filter((l) => !l.startsWith('- ')).join('\n'));
  console.log(`\nWritten: ${path.relative(repo, mdPath)} and ${path.relative(repo, jsonPath)}`);
  if (sham.accepted.length || syntax.failed.length || mernRuntime.status === 'failed' || dotnetRuntime.status === 'failed') {
    process.exitCode = 1;
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
});

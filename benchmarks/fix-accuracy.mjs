/**
 * How accurate is "search for a vulnerability, fix it, prove it"? (Remediate search, 4 Oct 2026)
 *
 *   npm run bench:fix-accuracy
 *
 * Three questions, measured against labels written by reading the code, never by copying what a
 * scanner said (benchmarks/corpus/manifest.json and labs/labels.json):
 *
 *   1. Words to kind   does a plain-words search resolve to the CWE the label names? Read from the
 *                      shipped data/catalogue/aliases.yaml, so it needs no database.
 *   2. Found           is there a finding at the labelled file and line, so the search can point at
 *                      the exact place?
 *   3. Fixed and proven  for every labelled vulnerability a fix pattern applies to, does a pattern
 *                      pass the static proof? And, the honesty check, is a sham fix (one that only
 *                      adds a comment and leaves the weakness untouched) always refused?
 *
 * Containers are not used here: this measures the static part, which is what runs on every machine.
 * Every miss is named in the report, not just counted.
 */
import fs from 'node:fs';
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

/** The words people would type for a CWE, from the shipped alias list. */
function aliasesByCwe() {
  const raw = parseYaml(fs.readFileSync(path.join(repo, 'data', 'catalogue', 'aliases.yaml'), 'utf8'));
  const map = new Map();
  for (const [key, words] of Object.entries(raw ?? {})) map.set(Number(key.replace('CWE-', '')), words);
  return map;
}

/** Every labelled vulnerability: {corpus, file, start, end, cwe, why}. */
function labelledVulnerabilities() {
  const manifest = JSON.parse(fs.readFileSync(path.join(repo, 'benchmarks', 'corpus', 'manifest.json'), 'utf8'));
  const out = [];
  for (const sample of manifest.samples) {
    const root = path.join(repo, sample.root);
    if (!fs.existsSync(root)) continue;
    for (const e of sample.expectations) out.push({ corpus: sample.id, root, file: e.file, start: e.start, end: e.end, cwe: e.cwe, why: e.why });
  }
  return out;
}

const pct = (n, of) => (of === 0 ? '-' : `${((n / of) * 100).toFixed(1)}%`);

async function main() {
  const aliases = aliasesByCwe();
  const labelled = labelledVulnerabilities();
  const byCorpus = new Map();
  for (const l of labelled) {
    if (!byCorpus.has(l.corpus)) byCorpus.set(l.corpus, { root: l.root, items: [] });
    byCorpus.get(l.corpus).items.push(l);
  }

  const words = { asked: 0, right: 0, misses: [], ambiguous: [] };
  const found = { asked: 0, hit: 0, misses: [] };
  const fixing = { applicable: 0, proven: 0, refused: [] };
  const sham = { tried: 0, accepted: [] };

  // 1. Words to kind: the shipped aliases must take a plain-words search to the labelled CWE.
  for (const cwe of new Set(labelled.map((l) => l.cwe))) {
    for (const word of aliases.get(cwe) ?? []) {
      words.asked += 1;
      const parsed = parseQuery(word);
      // A search term resolves when the alias list maps it back to this CWE and nothing else first.
      const owners = [...aliases].filter(([, list]) => list.includes(parsed.words)).map(([id]) => id);
      // Right when the labelled kind is among what the word means. A word that honestly means two
      // kinds ("rce" is both OS command injection and code injection) shows both, which is correct;
      // it is listed below so the ambiguity is visible, not hidden.
      if (owners.includes(cwe)) {
        words.right += 1;
        if (owners.length > 1) words.ambiguous.push(`"${word}" means ${owners.map((o) => `CWE-${o}`).join(' and ')}, and the search shows both`);
      } else {
        words.misses.push(`"${word}" did not reach CWE-${cwe}${owners.length ? `, it reached ${owners.map((o) => `CWE-${o}`).join(', ')}` : ' (it reached nothing)'}`);
      }
    }
  }

  // 2 and 3: per corpus, with the files read once.
  for (const [corpus, { root, items }] of byCorpus) {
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
        /* an unreadable manifest contributes nothing */
      }
    }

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

      // 3. Fix it, if a pattern applies to this kind.
      const target = detected.find((d) => d.file === label.file && inRange(d.scope.startLine));
      if (!target) continue;
      const ctx = { filePath: target.file, language: target.language, content: files[target.file], scope: target.scope, vulnClass: target.vulnClass, match: target.match, project: { npmDependencies: deps } };
      if (!createDefaultRegistry().candidatesFor(ctx).length) continue;
      fixing.applicable += 1;

      const file = { file: target.file, language: target.language };
      const proofTarget = { kind: 'code', vulnClass: target.vulnClass, cwe: [label.cwe], startLine: target.scope.startLine, endLine: target.scope.endLine };
      const tried = new Set();
      let proven = false;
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
        if (proof.passed) proven = true;
        else lastReason = `${proposed.proposal.strategyId}: ${proof.checks.find((c) => c.status === 'failed')?.detail ?? 'a check did not pass'}`;
      }
      if (proven) fixing.proven += 1;
      else fixing.refused.push(`${corpus} ${label.file}:${label.start} CWE-${label.cwe}: ${lastReason}`);

      // The honesty check: a change that only adds a comment must never be accepted as a fix.
      sham.tried += 1;
      const shamFixed = `${ctx.content.slice(0, target.match.start)}/* reviewed */ ${ctx.content.slice(target.match.start)}`;
      const shamProof = await proveStatically({ files, baseline, file: target.file, fixed: shamFixed, target: proofTarget, guards: { ok: true, guard: 'all' } });
      if (shamProof.passed) sham.accepted.push(`${corpus} ${label.file}:${label.start} CWE-${label.cwe}`);
    }
  }

  const lines = [
    '# Search, fix and proof: measured accuracy',
    '',
    `Run on ${new Date().toISOString().slice(0, 10)} against labels written by reading the code (benchmarks/corpus/manifest.json).`,
    'Static proof only: containers are not used here, so this is what every machine can reproduce.',
    '',
    '## 1. Do the words people type reach the right kind?',
    '',
    `${words.right} of ${words.asked} shipped search words reach the labelled kind (${pct(words.right, words.asked)}).`,
    ...(words.misses.length ? ['', 'Did not reach it:', ...words.misses.map((m) => `- ${m}`)] : ['', 'Every word reached its kind.']),
    ...(words.ambiguous.length ? ['', 'Words that honestly mean more than one kind:', ...words.ambiguous.map((m) => `- ${m}`)] : []),
    '',
    '## 2. Is the vulnerability found at the labelled file and line?',
    '',
    `${found.hit} of ${found.asked} labelled vulnerabilities are reported within two lines of their label (${pct(found.hit, found.asked)}).`,
    ...(found.misses.length ? ['', 'Not found:', ...found.misses.map((m) => `- ${m}`)] : ['', 'Nothing was missed.']),
    '',
    '## 3. Is the fix proven?',
    '',
    `A fix pattern applies to ${fixing.applicable} of the ${found.hit} found. Of those, ${fixing.proven} passed the static proof (${pct(fixing.proven, fixing.applicable)}).`,
    ...(fixing.refused.length ? ['', 'Refused, with the reason (these are reported as "no proven fix", never as fixed):', ...fixing.refused.map((m) => `- ${m}`)] : ['', 'Every applicable pattern passed.']),
    '',
    '## 4. The honesty check: are sham fixes refused?',
    '',
    `${sham.tried} sham fixes were tried: a change that only adds a comment and leaves the weakness exactly as it was.`,
    sham.accepted.length
      ? `**${sham.accepted.length} were wrongly accepted. This must be 0.**\n${sham.accepted.map((m) => `- ${m}`).join('\n')}`
      : 'None was accepted. A fix that does not remove the weakness cannot be reported as fixed.',
    '',
    '## What this does not measure',
    '',
    '- Vulnerabilities nobody labelled, and kinds SPECTRA has no check for: this measures against the labels, not against everything that exists.',
    '- Whether a fix keeps the application behaving correctly. That needs the project built, its tests run and the application started, which needs a container engine.',
    '',
  ];

  const out = path.join(repo, 'benchmarks', 'out', 'fix-accuracy.md');
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, lines.join('\n'));
  console.log(lines.filter((l) => !l.startsWith('- ')).join('\n'));
  console.log(`\nFull report with every miss named: ${path.relative(repo, out)}`);
  if (sham.accepted.length) process.exitCode = 1;
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
});

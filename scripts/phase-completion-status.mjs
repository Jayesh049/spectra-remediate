/**
 * Partner/eng progress snapshot for phases 2–8.
 * Gate paths / nextPartnerAction come from phaseGates.ts (same as GET /platform/phase-gates).
 * Never flips badges. exitClaim always false at the program level.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function readJson(rel) {
  const p = path.join(root, rel);
  if (!fs.existsSync(p)) return null;
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}

function countPending(rows, statusKey = 'status') {
  if (!Array.isArray(rows)) return { total: 0, pending: 0, reviewed: 0 };
  const total = rows.length;
  const pending = rows.filter((r) => r[statusKey] === 'pending').length;
  return { total, pending, reviewed: total - pending };
}

function runEval(scriptRel) {
  const r = spawnSync(process.execPath, [path.join(root, scriptRel)], {
    cwd: root,
    encoding: 'utf8',
  });
  let parsed = null;
  const out = (r.stdout || '').trim();
  try {
    parsed = JSON.parse(out);
  } catch {
    try {
      parsed = JSON.parse(out.split('\n').filter(Boolean).at(-1) || '{}');
    } catch {
      parsed = null;
    }
  }
  return { status: r.status, exitClaim: parsed?.exitClaim === true, parsed };
}

function loadGates() {
  const r = spawnSync(process.execPath, [path.join(root, 'scripts/dump-phase-gates.mjs')], {
    cwd: root,
    encoding: 'utf8',
  });
  if (r.status !== 0) {
    throw new Error(r.stderr || r.stdout || 'dump-phase-gates failed');
  }
  return JSON.parse((r.stdout || '').trim());
}

const gates = loadGates();
const g = (id) => gates.phases?.[String(id)] ?? gates.phases?.[id] ?? {};

const blind = readJson('evals/blind-review/reviews.json');
const dual = readJson('evals/dual-reach/pairs.json');
const blindSlots = countPending(blind?.reviews);
const dualSlots = countPending(dual?.pairs);

const blindRun = runEval('evals/blind-review/run.mjs');
const dualRun = runEval('evals/dual-reach/run.mjs');
const blindProgress = runEval('evals/blind-review/progress.mjs');
const dualProgress = runEval('evals/dual-reach/progress.mjs');
const compressionPartner = runEval('evals/compression/score-partner.mjs');
const pulseSoakPartner = runEval('evals/pulse-soak/score-partner.mjs');
const agentAdoptionPartner = runEval('evals/agent-adoption/score-partner.mjs');
const phase2CloseoutPartner = runEval('evals/phase2-closeout/score-partner.mjs');

const evidence = {
  2: 'diligence/ops/phase2-partner-evidence.md',
  3: 'diligence/ops/phase3-partner-soak-evidence.md',
  4: 'diligence/ops/phase4-partner-evidence.md',
  5: 'diligence/ops/phase5-partner-evidence.md',
  6: 'diligence/ops/phase6-partner-evidence.md',
  7: 'diligence/ops/phase7-partner-evidence.md',
  8: 'diligence/ops/phase8-partner-evidence.md',
};

const chatStarters = [2, 3, 4, 5, 6, 7, 8].map((n) => {
  const rel = g(n).chatStarter;
  return { phase: n, path: rel, exists: rel ? fs.existsSync(path.join(root, rel)) : false };
});

const phase2Next =
  g(2).nextPartnerAction ||
  (blindSlots.pending > 0 || dualSlots.pending > 0
    ? 'Fill blind + dual-reach worksheets → import → exitClaim'
    : 'Fill phase2-closeout customers+OCI → eval:phase2-closeout:partner');

const report = {
  id: 'phase-completion-status',
  badges: {
    preview: gates.previewOpen,
    built: gates.built,
    note: 'Phases 0–8 Built (2/3/5 waiver 2026-12-06; 4+6–8 waiver 2026-12-05); evidence rows stay non-claiming. Sourced from phaseGates.ts.',
  },
  exitClaim: false,
  note: 'All phases Built via eng Met + human waiver where noted. Diligence fill still recommended; partnerExitClaim stays false.',
  gatesNote: gates.note,
  phase2: {
    badge: g(2).status === 'built' ? 'built (human waiver 2026-12-06)' : g(2).status,
    note: 'Evidence rows remain recommended; partnerExitClaim stays false.',
    blind: {
      ...blindSlots,
      exitClaim: blindRun.exitClaim,
      evidence: evidence[2],
      worksheetsCmd: 'npm run eval:blind:worksheets',
      progressCmd: 'npm run eval:blind:progress',
      smokeImportCmd: 'npm run eval:blind:smoke-import',
      importCmd: 'npm run eval:blind:import',
      readyToImport: blindProgress.parsed?.readyToImport ?? 0,
      incompleteTemplates: blindProgress.parsed?.incompleteTemplates ?? null,
      progressMd: 'evals/blind-review/out/worksheets/PROGRESS.md',
    },
    dualReach: {
      ...dualSlots,
      exitClaim: dualRun.exitClaim,
      evidence: evidence[2],
      worksheetsCmd: 'npm run eval:dual-reach:worksheets',
      progressCmd: 'npm run eval:dual-reach:progress',
      smokeImportCmd: 'npm run eval:dual-reach:smoke-import',
      importCmd: 'npm run eval:dual-reach:import',
      readyToImport: dualProgress.parsed?.readyToImport ?? 0,
      incompleteTemplates: dualProgress.parsed?.incompleteTemplates ?? null,
      progressMd: 'evals/dual-reach/out/worksheets/PROGRESS.md',
    },
    customers: 'OUT OF ENG',
    ociSoak: 'OUT OF ENG — docs/ops/oci-sandbox-soak-runbook.md',
    closeoutPartner: {
      exitClaim: phase2CloseoutPartner.exitClaim,
      complete: phase2CloseoutPartner.parsed?.complete === true,
      filePresent: fs.existsSync(path.join(root, 'evals/phase2-closeout/partner-measurements.json')),
      missingNote: phase2CloseoutPartner.parsed?.note ?? null,
      scoreCmd: 'npm run eval:phase2-closeout:partner',
      templatePath: 'evals/phase2-closeout/partner-template.json',
      measurementsPath: 'evals/phase2-closeout/partner-measurements.json',
      missingMd: 'evals/phase2-closeout/MISSING.md',
    },
    handoff: g(2).partnerHandoff,
    chatStarter: g(2).chatStarter,
    partnerEvidence: g(2).partnerEvidence ?? evidence[2],
    nextAction: phase2Next,
  },
  phase3: {
    badge: g(3).status === 'built' ? 'built (human waiver 2026-12-06)' : g(3).status,
    note: 'Evidence rows remain recommended; partnerExitClaim stays false.',
    soakPartner: {
      exitClaim: pulseSoakPartner.exitClaim,
      complete: pulseSoakPartner.parsed?.complete === true,
      filePresent: fs.existsSync(path.join(root, 'evals/pulse-soak/partner-measurements.json')),
      missingNote: pulseSoakPartner.parsed?.note ?? null,
      scoreCmd: 'npm run eval:pulse-soak:partner',
      templatePath: 'evals/pulse-soak/partner-template.json',
      measurementsPath: 'evals/pulse-soak/partner-measurements.json',
      missingMd: 'evals/pulse-soak/MISSING.md',
      evidence: evidence[3],
    },
    evidence: evidence[3],
    open: g(3).partnerBlockers,
    handoff: g(3).partnerHandoff,
    chatStarter: g(3).chatStarter,
    partnerEvidence: g(3).partnerEvidence ?? evidence[3],
    nextAction: g(3).nextPartnerAction,
  },
  phase4: {
    badge: g(4).status,
    compressionPartner: {
      exitClaim: compressionPartner.exitClaim,
      complete: compressionPartner.parsed?.complete === true,
      filePresent: fs.existsSync(path.join(root, 'evals/compression/partner-measurements.json')),
      missingNote: compressionPartner.parsed?.note ?? null,
      scoreCmd: 'npm run eval:compression:partner',
      templatePath: 'evals/compression/partner-template.json',
      measurementsPath: 'evals/compression/partner-measurements.json',
      evidence: evidence[4],
    },
    open: g(4).partnerBlockers,
    handoff: g(4).partnerHandoff,
    chatStarter: g(4).chatStarter,
    partnerEvidence: g(4).partnerEvidence ?? evidence[4],
    nextAction: g(4).nextPartnerAction,
  },
  phase5: {
    badge: g(5).status === 'built' ? 'built (human waiver 2026-12-06)' : g(5).status,
    note: 'Evidence rows remain recommended; partnerExitClaim stays false.',
    adoptionPartner: {
      exitClaim: agentAdoptionPartner.exitClaim,
      complete: agentAdoptionPartner.parsed?.complete === true,
      filePresent: fs.existsSync(path.join(root, 'evals/agent-adoption/partner-measurements.json')),
      missingNote: agentAdoptionPartner.parsed?.note ?? null,
      scoreCmd: 'npm run eval:agent-adoption:partner',
      templatePath: 'evals/agent-adoption/partner-template.json',
      measurementsPath: 'evals/agent-adoption/partner-measurements.json',
      missingMd: 'evals/agent-adoption/MISSING.md',
      evidence: evidence[5],
    },
    evidence: evidence[5],
    open: g(5).partnerBlockers,
    handoff: g(5).partnerHandoff,
    chatStarter: g(5).chatStarter,
    partnerEvidence: g(5).partnerEvidence ?? evidence[5],
    nextAction: g(5).nextPartnerAction,
  },
  phase6: {
    badge: g(6).status === 'built' ? 'built (human waiver 2026-12-05)' : g(6).status,
    evidence: evidence[6],
    note: 'Evidence rows remain recommended; partnerExitClaim stays false.',
    handoff: g(6).partnerHandoff,
    chatStarter: g(6).chatStarter,
    partnerEvidence: g(6).partnerEvidence ?? evidence[6],
    nextAction: g(6).nextPartnerAction,
  },
  phase7: {
    badge: g(7).status === 'built' ? 'built (human waiver 2026-12-05)' : g(7).status,
    evidence: evidence[7],
    note: 'Evidence rows remain recommended; partnerExitClaim stays false.',
    handoff: g(7).partnerHandoff,
    chatStarter: g(7).chatStarter,
    partnerEvidence: g(7).partnerEvidence ?? evidence[7],
    nextAction: g(7).nextPartnerAction,
  },
  phase8: {
    badge: g(8).status === 'built' ? 'built (human waiver 2026-12-05)' : g(8).status,
    evidence: evidence[8],
    note: g(8).status === 'built' ? 'Evidence rows remain recommended; partnerExitClaim stays false.' : undefined,
    open: g(8).partnerBlockers,
    handoff: g(8).partnerHandoff,
    chatStarter: g(8).chatStarter,
    partnerEvidence: g(8).partnerEvidence ?? evidence[8],
    nextAction: g(8).nextPartnerAction,
  },
  partnerEvidencePresent: Object.fromEntries(
    Object.entries(evidence).map(([k, rel]) => [k, fs.existsSync(path.join(root, rel))]),
  ),
  chatStarters,
  partnerBlockers: Object.fromEntries(
    [2, 3, 4, 5, 6, 7, 8].map((id) => {
      const waived = {
        2: ['waived for Built — blind/dual judgments + customers + OCI still recommended'],
        3: ['waived for Built — live CH soak / collector / production FP still recommended'],
        4: ['waived for Built — partner letter/compression still recommended'],
        5: ['waived for Built — weekly partner use / live MCP still recommended'],
        6: ['waived for Built — partner dry-run/game-day still recommended'],
        7: ['waived for Built — soak/letters/WORM still recommended'],
        8: ['waived for Built — diligence/KEY-02/letter/books still recommended'],
      };
      if (!(g(id).partnerBlockers?.length) && waived[id]) return [id, waived[id]];
      return [id, g(id).partnerBlockers ?? []];
    }),
  ),
  programNext:
    'All phases Built — diligence fill via diligence/phase-plan/preview-partner-closeout.md. npm run phase:next',
  partnerCloseout: 'diligence/phase-plan/preview-partner-closeout.md',
  engExhaustedForPreview: true,
  noteEng:
    'Phases 0–8 Built (2/3/5 waiver 2026-12-06; 4+6–8 waiver 2026-12-05). Diligence worksheets/soak/adoption still recommended — do not invent partnerExitClaim.',
};

console.log(JSON.stringify(report, null, 2));
process.exit(0);

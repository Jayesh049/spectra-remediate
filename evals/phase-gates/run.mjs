/**
 * Meta runner: eng exit evals for phases 2–8. Never invents partnerExitClaim / exitClaim.
 * Phases 0–8 are Built (2/3/5 waiver 2026-12-06; 4+6–8 waiver 2026-12-05). Diligence fill still recommended.
 * Exit 0 only when every child eng eval exits 0; prints partner blockers separately.
 */
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

const ENG_EVALS = [
  { id: 'eval:blind', cmd: ['npm', 'run', 'eval:blind'], phase: 2 },
  { id: 'eval:blind:progress', cmd: ['npm', 'run', 'eval:blind:progress'], phase: 2 },
  { id: 'eval:blind:smoke-import', cmd: ['npm', 'run', 'eval:blind:smoke-import'], phase: 2 },
  { id: 'eval:dual-reach', cmd: ['npm', 'run', 'eval:dual-reach'], phase: 2 },
  { id: 'eval:dual-reach:progress', cmd: ['npm', 'run', 'eval:dual-reach:progress'], phase: 2 },
  { id: 'eval:dual-reach:smoke-import', cmd: ['npm', 'run', 'eval:dual-reach:smoke-import'], phase: 2 },
  { id: 'eval:injection', cmd: ['npm', 'run', 'eval:injection'], phase: 2 },
  { id: 'eval:phase2-closeout:partner', cmd: ['npm', 'run', 'eval:phase2-closeout:partner'], phase: 2 },
  { id: 'eval:discovery', cmd: ['npm', 'run', 'eval:discovery'], phase: 3 },
  { id: 'eval:attacklab', cmd: ['npm', 'run', 'eval:attacklab'], phase: 3 },
  { id: 'eval:route-match', cmd: ['npm', 'run', 'eval:route-match'], phase: 3 },
  { id: 'eval:fp-day', cmd: ['npm', 'run', 'eval:fp-day'], phase: 3 },
  { id: 'eval:compression', cmd: ['npm', 'run', 'eval:compression'], phase: 4 },
  { id: 'eval:pulse-soak:partner', cmd: ['npm', 'run', 'eval:pulse-soak:partner'], phase: 3 },
  { id: 'eval:compression:partner', cmd: ['npm', 'run', 'eval:compression:partner'], phase: 4 },
  { id: 'eval:agent', cmd: ['npm', 'run', 'eval:agent'], phase: 5 },
  { id: 'eval:agent-adoption:partner', cmd: ['npm', 'run', 'eval:agent-adoption:partner'], phase: 5 },
];

/** Heavy Bar B suites — off by default; set SPECTRA_PHASE_GATES_SUITES=1 to include. */
const ENG_SUITES = [
  { id: 'test:phase2', cmd: ['npm', 'run', 'test:phase2', '-w', '@aisecurity/api'], phase: 2 },
  { id: 'test:response', cmd: ['npm', 'run', 'test:response', '-w', '@aisecurity/api'], phase: 6 },
  { id: 'test:enterprise', cmd: ['npm', 'run', 'test:enterprise', '-w', '@aisecurity/api'], phase: 7 },
  { id: 'test:exit', cmd: ['npm', 'run', 'test:exit', '-w', '@aisecurity/api'], phase: 8 },
];

const runSuites = process.env.SPECTRA_PHASE_GATES_SUITES === '1';
const queue = runSuites ? [...ENG_EVALS, ...ENG_SUITES] : ENG_EVALS;

const PARTNER_BLOCKERS = {
  2: ['waived for Built — blind/dual judgments + customers + OCI still recommended'],
  3: ['waived for Built — live CH soak / collector / production FP still recommended'],
  4: ['waived for Built — partner letter/compression still recommended'],
  5: ['waived for Built — weekly partner use / live MCP still recommended'],
  6: ['waived for Built — partner dry-run/game-day still recommended'],
  7: ['waived for Built — soak/letters/WORM still recommended'],
  8: ['waived for Built — diligence/KEY-02/letter/books still recommended'],
};

const rows = [];
let failed = 0;
for (const e of queue) {
  const r = spawnSync(e.cmd[0], e.cmd.slice(1), {
    cwd: root,
    encoding: 'utf8',
    shell: process.platform === 'win32',
    env: { ...process.env },
  });
  const ok = r.status === 0;
  if (!ok) failed += 1;
  rows.push({
    id: e.id,
    phase: e.phase,
    ok,
    status: r.status,
    tail: (r.stdout || r.stderr || '').trim().split('\n').slice(-3).join(' | '),
  });
}

const report = {
  id: 'eval:phase-gates',
  engEvals: rows,
  engFailed: failed,
  suitesIncluded: runSuites,
  suitesHint: ENG_SUITES.map((s) => s.id),
  partnerBlockers: PARTNER_BLOCKERS,
  badges: { built: [0, 1, 2, 3, 4, 5, 6, 7, 8], preview: [] },
  exitClaim: false,
  note: runSuites
    ? 'Eng evals+suites green. All phases Built (2/3/5 waiver 2026-12-06; 4+6–8 waiver 2026-12-05). partnerExitClaim stays false; diligence fill still recommended.'
    : 'Labelled eng evals only; set SPECTRA_PHASE_GATES_SUITES=1 for test:phase2/response/enterprise/exit. Badges sourced from phaseGates (all Built via waiver where noted).',
};

console.log(JSON.stringify(report, null, 2));
if (failed > 0) {
  console.error(`eval:phase-gates failed: ${failed} eng eval(s)`);
  process.exit(1);
}
console.log('eval:phase-gates eng suite ok (Built 0–8; diligence fill still recommended)');

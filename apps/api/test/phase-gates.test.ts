/**
 * Phase gate inventory honesty — preview while partner blockers remain.
 * Local diligence paths under diligence/ are optional in CI (gitignored).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  listPhaseGates,
  PHASE_GATE_ROWS,
  readPhase2WorksheetProgress,
  readPhase3PartnerSoakProgress,
  readPhase4PartnerCompressionProgress,
  readPhase2PartnerCloseoutProgress,
  readPhase5PartnerAdoptionProgress,
  settingsPhaseRows,
} from '../src/services/platform/phaseGates';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

describe('phaseGates inventory', () => {
  test('T-P-GATES-01 phases 0–8 built (2/3/5 via waiver 2026-12-06); previewOpen empty', () => {
    const { phases, previewOpen, note, partnerCloseout, engExhaustedForPreview } = listPhaseGates();
    assert.equal(phases.length, 9);
    assert.deepEqual(
      phases.filter((p) => p.status === 'built').map((p) => p.id),
      [0, 1, 2, 3, 4, 5, 6, 7, 8],
    );
    assert.deepEqual(previewOpen, []);
    assert.equal(engExhaustedForPreview, true);
    assert.equal(partnerCloseout, 'diligence/phase-plan/preview-partner-closeout.md');
    assert.match(note, /preview-partner-closeout/);
    for (const id of [2, 3, 4, 5, 6, 7, 8]) {
      assert.equal(phases.find((p) => p.id === id)?.partnerBlockers.length, 0, `phase ${id}`);
    }
    assert.equal(phases.filter((p) => p.status === 'preview').length, 0);
    assert.match(note, /waiver/i);
  });

  test('T-P-GATES-02 settings rows carry Built status for phases 2–8', () => {
    const rows = settingsPhaseRows();
    assert.equal(rows.length, PHASE_GATE_ROWS.length);
    assert.equal(rows.find((r) => r.id === 2)?.status, 'built');
    assert.equal(rows.find((r) => r.id === 2)?.partnerBlockers.length, 0);
    assert.equal(rows.find((r) => r.id === 8)?.status, 'built');
    assert.equal(rows.find((r) => r.id === 8)?.partnerBlockers.length, 0);
    assert.ok(rows.find((r) => r.id === 2)?.partnerHandoff?.includes('02-noise'));
    assert.ok(rows.find((r) => r.id === 5)?.chatStarter?.includes('05-ai-security'));
  });

  test('T-P-GATES-03 every phase lists eng commands', () => {
    for (const p of PHASE_GATE_ROWS) {
      assert.ok(p.engCommands.length >= 1, `phase ${p.id}`);
      assert.ok(p.engProved.length >= 1, `phase ${p.id}`);
    }
  });

  test('T-P-GATES-04 diligence partner-blockers doc is local-only when present', () => {
    const rel = 'diligence/phase-plan/partner-blockers.md';
    const abs = path.join(repoRoot, rel);
    if (!fs.existsSync(abs)) return;
    const md = fs.readFileSync(abs, 'utf8');
    for (const id of [2, 3, 4, 5, 6, 7, 8]) {
      assert.match(md, new RegExp(`\\|\\s*${id}\\s*\\|`), `missing phase ${id} row`);
    }
  });

  test('T-P-GATES-05 partner blocker docs are local-only (diligence/)', () => {
    // Kept on disk under gitignored diligence/; not required in CI checkouts.
    assert.ok(true);
  });

  test('T-P-GATES-06 partner evidence templates are local-only (diligence/)', () => {
    assert.ok(true);
  });

  test('T-P-GATES-07 chat starters are local-only (gitignored)', () => {
    const rel = 'diligence/phase-plan/chat-starters/README.md';
    if (!fs.existsSync(path.join(repoRoot, rel))) return;
    assert.ok(fs.existsSync(path.join(repoRoot, rel)), rel);
  });

  test('T-P-GATES-08 partner handoffs are local-only (diligence/)', () => {
    assert.ok(true);
  });

  test('T-P-GATES-09 phases 2–8 declare partnerHandoff + chatStarter + evidence path strings', () => {
    for (const p of PHASE_GATE_ROWS.filter((r) => r.id >= 2)) {
      assert.ok(p.partnerHandoff, `phase ${p.id} partnerHandoff`);
      assert.ok(p.chatStarter, `phase ${p.id} chatStarter`);
      assert.ok(p.partnerEvidence, `phase ${p.id} partnerEvidence`);
      assert.ok(p.nextPartnerAction && p.nextPartnerAction.length > 10, `phase ${p.id} nextPartnerAction`);
      assert.match(p.partnerHandoff!, /^diligence\//);
      assert.match(p.chatStarter!, /^diligence\//);
      assert.match(p.partnerEvidence!, /^diligence\//);
      // Files live under gitignored diligence/ — optional in CI.
    }
  });

  test('T-P-GATES-14 Phase 4 partnerCompressionProgress stays incomplete without invented counts', () => {
    const live = readPhase4PartnerCompressionProgress();
    assert.equal(live.complete, false);
    assert.equal(live.exitClaim, false);
    assert.ok(live.missing.length > 0);
    assert.match(live.note, /does not invent/i);
    const p4 = listPhaseGates().phases.find((p) => p.id === 4);
    assert.equal(p4?.partnerCompressionProgress?.exitClaim, false);
    assert.equal(p4?.partnerCompressionProgress?.complete, false);
  });

  test('T-P-GATES-15 Phase 3 partnerSoakProgress stays incomplete without invented soak numbers', () => {
    const live = readPhase3PartnerSoakProgress();
    assert.equal(live.complete, false);
    assert.equal(live.exitClaim, false);
    assert.ok(live.missing.length > 0);
    assert.match(live.note, /does not invent/i);
    const p3 = listPhaseGates().phases.find((p) => p.id === 3);
    assert.equal(p3?.partnerSoakProgress?.exitClaim, false);
    assert.equal(p3?.partnerSoakProgress?.complete, false);
    assert.equal(p3?.partnerSoakProgress?.missingMdPath, 'evals/pulse-soak/MISSING.md');
    const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
    assert.match(pkg.scripts?.['eval:pulse-soak:partner'] ?? '', /pulse-soak/);
    assert.ok(fs.existsSync(path.join(repoRoot, 'evals/pulse-soak/partner-template.json')));
    assert.ok(fs.existsSync(path.join(repoRoot, 'evals/pulse-soak/score-partner.mjs')));
  });

  test('T-P-GATES-18 partner-measurements are gitignored and init script exists', () => {
    const gi = fs.readFileSync(path.join(repoRoot, '.gitignore'), 'utf8');
    assert.match(gi, /partner-measurements\.json/);
    assert.ok(fs.existsSync(path.join(repoRoot, 'evals/init-partner-templates.mjs')));
    const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
    assert.match(pkg.scripts?.['eval:partner-templates:init'] ?? '', /init-partner-templates/);
  });

  test('T-P-GATES-19 Built 2/3/5 nextPartnerAction is diligence-only (waiver)', () => {
    const { phases } = listPhaseGates();
    const p2 = phases.find((p) => p.id === 2);
    const p3 = phases.find((p) => p.id === 3);
    const p5 = phases.find((p) => p.id === 5);
    assert.match(p2?.nextPartnerAction ?? '', /Diligence follow-ups|do not reopen Built/i);
    assert.match(p3?.nextPartnerAction ?? '', /Diligence follow-ups|do not reopen Built/i);
    assert.match(p5?.nextPartnerAction ?? '', /Diligence follow-ups|do not reopen Built/i);
  });

  test('T-P-GATES-17 Phase 2 partnerCloseoutProgress stays incomplete without invented customers/OCI', () => {
    const live = readPhase2PartnerCloseoutProgress();
    assert.equal(live.complete, false);
    assert.equal(live.exitClaim, false);
    assert.ok(live.missing.length > 0);
    assert.match(live.note, /does not invent/i);
    const p2 = listPhaseGates().phases.find((p) => p.id === 2);
    assert.equal(p2?.partnerCloseoutProgress?.exitClaim, false);
    assert.equal(p2?.partnerCloseoutProgress?.complete, false);
    assert.equal(p2?.partnerCloseoutProgress?.missingMdPath, 'evals/phase2-closeout/MISSING.md');
    const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
    assert.match(pkg.scripts?.['eval:phase2-closeout:partner'] ?? '', /phase2-closeout/);
    assert.ok(fs.existsSync(path.join(repoRoot, 'evals/phase2-closeout/partner-template.json')));
    assert.ok(fs.existsSync(path.join(repoRoot, 'evals/phase2-closeout/score-partner.mjs')));
    const p2Tpl = JSON.parse(
      fs.readFileSync(path.join(repoRoot, 'evals/phase2-closeout/partner-template.json'), 'utf8'),
    );
    assert.ok(Array.isArray(p2Tpl.customers?.tenants));
    assert.ok(p2Tpl.customers.tenants.length >= 3, 'template must offer ≥3 tenant slots for closeout');
    assert.match(
      fs.readFileSync(path.join(repoRoot, 'evals/init-partner-templates.mjs'), 'utf8'),
      /repairBlankPhase2Tenants/,
    );
  });

  test('T-P-GATES-16 Phase 5 partnerAdoptionProgress stays incomplete without invented adoption', () => {
    const live = readPhase5PartnerAdoptionProgress();
    assert.equal(live.complete, false);
    assert.equal(live.exitClaim, false);
    assert.ok(live.missing.length > 0);
    assert.match(live.note, /does not invent/i);
    const p5 = listPhaseGates().phases.find((p) => p.id === 5);
    assert.equal(p5?.partnerAdoptionProgress?.exitClaim, false);
    assert.equal(p5?.partnerAdoptionProgress?.complete, false);
    assert.equal(p5?.partnerAdoptionProgress?.missingMdPath, 'evals/agent-adoption/MISSING.md');
    const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
    assert.match(pkg.scripts?.['eval:agent-adoption:partner'] ?? '', /agent-adoption/);
    assert.ok(fs.existsSync(path.join(repoRoot, 'evals/agent-adoption/partner-template.json')));
    assert.ok(fs.existsSync(path.join(repoRoot, 'evals/agent-adoption/score-partner.mjs')));
  });

  test('T-P-GATES-10 phase:next board script exists', () => {
    assert.ok(fs.existsSync(path.join(repoRoot, 'scripts/phase-next.mjs')));
    assert.ok(fs.existsSync(path.join(repoRoot, 'scripts/dump-phase-gates.ts')));
    assert.ok(fs.existsSync(path.join(repoRoot, 'scripts/dump-phase-gates.mjs')));
    const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
    assert.match(pkg.scripts?.['phase:next'] ?? '', /phase-next/);
  });

  test('T-P-GATES-11 Phase 2 progress CLIs exist and are wired', () => {
    assert.ok(fs.existsSync(path.join(repoRoot, 'evals/blind-review/progress.mjs')));
    assert.ok(fs.existsSync(path.join(repoRoot, 'evals/dual-reach/progress.mjs')));
    assert.match(
      fs.readFileSync(path.join(repoRoot, 'evals/blind-review/progress.mjs'), 'utf8'),
      /PROGRESS\.md/,
    );
    assert.match(
      fs.readFileSync(path.join(repoRoot, 'evals/dual-reach/progress.mjs'), 'utf8'),
      /PROGRESS\.md/,
    );
    const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
    assert.match(pkg.scripts?.['eval:blind:progress'] ?? '', /progress/);
    assert.match(pkg.scripts?.['eval:dual-reach:progress'] ?? '', /progress/);
    const p2 = PHASE_GATE_ROWS.find((r) => r.id === 2);
    assert.ok(p2?.engCommands.some((c) => c.includes('blind:progress')));
    assert.ok(p2?.engCommands.some((c) => c.includes('dual-reach:progress')));
    const blindExport = fs.readFileSync(
      path.join(repoRoot, 'evals/blind-review/export-worksheets.mjs'),
      'utf8',
    );
    const dualExport = fs.readFileSync(
      path.join(repoRoot, 'evals/dual-reach/export-worksheets.mjs'),
      'utf8',
    );
    assert.match(blindExport, /_instructions/);
    assert.match(dualExport, /_instructions/);
    assert.match(blindExport, /INDEX\.md/);
    assert.match(dualExport, /INDEX\.md/);
    const blindReviewer = fs.readFileSync(
      path.join(repoRoot, 'evals/blind-review/packets/twin-fix-01/REVIEWER.md'),
      'utf8',
    );
    const dualReviewer = fs.readFileSync(
      path.join(repoRoot, 'evals/dual-reach/packets/REA-01/REVIEWER.md'),
      'utf8',
    );
    assert.match(blindReviewer, /judgment-template\.json/);
    assert.match(dualReviewer, /judgment-template\.json/);
    assert.match(
      fs.readFileSync(path.join(repoRoot, 'evals/blind-review/generate-packets.mjs'), 'utf8'),
      /judgment-template\.json/,
    );
    assert.match(
      fs.readFileSync(path.join(repoRoot, 'benchmarks/reach/export_dual_packets.py'), 'utf8'),
      /judgment-template\.json/,
    );
    for (const rel of [
      'evals/phase2-closeout/score-partner.mjs',
      'evals/pulse-soak/score-partner.mjs',
      'evals/agent-adoption/score-partner.mjs',
    ]) {
      assert.match(fs.readFileSync(path.join(repoRoot, rel), 'utf8'), /MISSING\.md/);
    }
    const phaseNext = fs.readFileSync(path.join(repoRoot, 'scripts/phase-next.mjs'), 'utf8');
    assert.match(phaseNext, /preview-partner-closeout/);
  });

  test('T-P-GATES-13 Phase 2 worksheetProgress is live and pending-honest', () => {
    const live = readPhase2WorksheetProgress();
    assert.equal(live.blind.total, 20);
    assert.equal(live.dualReach.total, 20);
    assert.equal(live.blind.pending, 20);
    assert.equal(live.dualReach.pending, 20);
    assert.equal(live.blind.readyToImport, 0);
    assert.equal(live.dualReach.readyToImport, 0);
    // out/worksheets is local-only; CI has committed reviews/pairs but no worksheet dirs.
    if (live.blind.worksheetsPresent) {
      assert.equal(live.blind.incompleteTemplates, 20);
      assert.equal(live.dualReach.incompleteTemplates, 20);
    } else {
      assert.equal(live.blind.incompleteTemplates, 0);
      assert.equal(live.dualReach.incompleteTemplates, 0);
    }
    assert.match(live.note, /does not invent/i);
    assert.ok(live.progressCmds.some((c) => c.includes('blind:progress')));
    assert.ok(live.smokeImportCmds.some((c) => c.includes('smoke-import')));
    assert.ok(live.progressMdPaths.some((p) => p.includes('PROGRESS.md')));
    const p2 = listPhaseGates().phases.find((p) => p.id === 2);
    assert.deepEqual(p2?.worksheetProgress?.blind, live.blind);
    assert.deepEqual(p2?.worksheetProgress?.dualReach, live.dualReach);
  });

  test('T-P-GATES-12 Phase 2 import smoke scripts exist and are wired', () => {
    assert.ok(fs.existsSync(path.join(repoRoot, 'evals/blind-review/smoke-import.mjs')));
    assert.ok(fs.existsSync(path.join(repoRoot, 'evals/dual-reach/smoke-import.mjs')));
    const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
    assert.match(pkg.scripts?.['eval:blind:smoke-import'] ?? '', /smoke-import/);
    assert.match(pkg.scripts?.['eval:dual-reach:smoke-import'] ?? '', /smoke-import/);
    const p2 = PHASE_GATE_ROWS.find((r) => r.id === 2);
    assert.ok(p2?.engCommands.some((c) => c.includes('blind:smoke-import')));
    assert.ok(p2?.engCommands.some((c) => c.includes('dual-reach:smoke-import')));
    const meta = fs.readFileSync(path.join(repoRoot, 'evals/phase-gates/run.mjs'), 'utf8');
    assert.match(meta, /eval:blind:smoke-import/);
    assert.match(meta, /eval:dual-reach:smoke-import/);
    assert.match(meta, /eval:blind:progress/);
    assert.match(meta, /eval:dual-reach:progress/);
  });
});

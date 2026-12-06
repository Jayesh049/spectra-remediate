/**
 * Human-readable next-action board for the seven phase-completion chats.
 * Never flips badges / exitClaim. Prefer Phase 2 judgments first.
 */
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const r = spawnSync(process.execPath, [path.join(root, 'scripts/phase-completion-status.mjs')], {
  cwd: root,
  encoding: 'utf8',
});
if (r.status !== 0) {
  console.error(r.stderr || r.stdout || 'phase:status failed');
  process.exit(r.status || 1);
}

const report = JSON.parse((r.stdout || '').trim());
const phases = [2, 3, 4, 5, 6, 7, 8];

console.log('SPECTRA phase completion — next actions');
console.log(`Badges Built [${(report.badges?.built ?? []).join(',')}] · Preview [${(report.badges?.preview ?? []).join(',')}]`);
console.log(`exitClaim: ${report.exitClaim === true}`);
console.log(`programNext: ${report.programNext ?? ''}`);
console.log('');

for (const id of phases) {
  const row = report[`phase${id}`];
  if (!row) continue;
  const badge = row.badge ?? (id === 7 ? 'built' : 'preview');
  console.log(`Chat ${id === 7 ? 6 : id === 8 ? 7 : id - 1} · Phase ${id} · ${badge}`);
  if (row.nextAction) console.log(`  next: ${row.nextAction}`);
  if (row.chatStarter) console.log(`  chat: ${row.chatStarter}`);
  if (row.handoff) console.log(`  handoff: ${row.handoff}`);
  if (id === 2) {
    console.log(
      `  blind: ${row.blind?.reviewed ?? 0}/${row.blind?.total ?? 20} reviewed (pending ${row.blind?.pending ?? '?'})`,
    );
    console.log(
      `  dual:  ${row.dualReach?.reviewed ?? 0}/${row.dualReach?.total ?? 20} reviewed (pending ${row.dualReach?.pending ?? '?'})`,
    );
    if (row.blind?.worksheetsCmd) {
      console.log(`  worksheets: ${row.blind.worksheetsCmd} · ${row.dualReach?.worksheetsCmd}`);
      console.log(
        '  worksheetIndex: evals/blind-review/out/worksheets/INDEX.md · evals/dual-reach/out/worksheets/INDEX.md',
      );
      console.log(
        '  worksheetProgressMd: evals/blind-review/out/worksheets/PROGRESS.md · evals/dual-reach/out/worksheets/PROGRESS.md (after progress cmds)',
      );
    }
    if (row.blind?.progressCmd) {
      console.log(
        `  progress: blind ready ${row.blind.readyToImport ?? 0}/incomplete ${row.blind.incompleteTemplates ?? '?'} · dual ready ${row.dualReach?.readyToImport ?? 0}/incomplete ${row.dualReach?.incompleteTemplates ?? '?'}`,
      );
      console.log(`  progressCmd: ${row.blind.progressCmd} · ${row.dualReach?.progressCmd}`);
    }
    if (row.blind?.smokeImportCmd) {
      console.log(`  smokeImport: ${row.blind.smokeImportCmd} · ${row.dualReach?.smokeImportCmd}`);
    }
    if (row.closeoutPartner) {
      const cp = row.closeoutPartner;
      console.log(
        `  closeout: file ${cp.filePresent ? 'present' : 'missing'} · complete ${cp.complete === true} · exitClaim ${cp.exitClaim === true}`,
      );
      if (cp.scoreCmd) console.log(`  closeoutCmd: ${cp.scoreCmd}`);
      if (cp.templatePath) console.log(`  closeoutTemplate: ${cp.templatePath} → ${cp.measurementsPath}`);
      console.log('  missingMd: evals/phase2-closeout/MISSING.md (after closeoutCmd)');
    }
  }
  if (id === 3 && row.soakPartner) {
    const sp = row.soakPartner;
    console.log(
      `  soak: file ${sp.filePresent ? 'present' : 'missing'} · complete ${sp.complete === true} · exitClaim ${sp.exitClaim === true}`,
    );
    if (sp.scoreCmd) console.log(`  soakCmd: ${sp.scoreCmd}`);
    if (sp.templatePath) console.log(`  template: ${sp.templatePath} → ${sp.measurementsPath}`);
    console.log('  missingMd: evals/pulse-soak/MISSING.md (after soakCmd)');
  }
  if (id === 4 && row.compressionPartner) {
    const cp = row.compressionPartner;
    console.log(
      `  compression: file ${cp.filePresent ? 'present' : 'missing'} · complete ${cp.complete === true} · exitClaim ${cp.exitClaim === true}`,
    );
    if (cp.scoreCmd) console.log(`  compressionCmd: ${cp.scoreCmd}`);
    if (cp.templatePath) console.log(`  template: ${cp.templatePath} → ${cp.measurementsPath}`);
  }
  if (id === 5 && row.adoptionPartner) {
    const ap = row.adoptionPartner;
    console.log(
      `  adoption: file ${ap.filePresent ? 'present' : 'missing'} · complete ${ap.complete === true} · exitClaim ${ap.exitClaim === true}`,
    );
    if (ap.scoreCmd) console.log(`  adoptionCmd: ${ap.scoreCmd}`);
    if (ap.templatePath) console.log(`  template: ${ap.templatePath} → ${ap.measurementsPath}`);
    console.log('  missingMd: evals/agent-adoption/MISSING.md (after adoptionCmd)');
  }
  if (row.partnerEvidence) console.log(`  evidence: ${row.partnerEvidence}`);
  console.log('');
}

const preview = report.badges?.preview ?? [];
if (preview.length) {
  console.log(
    `Eng Met for Preview [${preview.join(',')}]: remaining work is partner/ops/commercial fill only — diligence/phase-plan/preview-partner-closeout.md`,
  );
}
console.log('Honesty: waived gates stay non-claiming without evidence. No commit from this script.');

/**
 * Copy dual-reach packets into out/worksheets/ (no engExpected).
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const catalog = JSON.parse(fs.readFileSync(path.join(root, 'case-catalog.json'), 'utf8'));
const outRoot = path.join(root, 'out', 'worksheets');

fs.rmSync(outRoot, { recursive: true, force: true });
fs.mkdirSync(outRoot, { recursive: true });

function copyDir(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const ent of fs.readdirSync(src, { withFileTypes: true })) {
    const from = path.join(src, ent.name);
    const to = path.join(dest, ent.name);
    if (ent.isDirectory()) copyDir(from, to);
    else fs.copyFileSync(from, to);
  }
}

function assertNoEngExpectedLeak(dest, caseId) {
  const metaPath = path.join(dest, 'case-meta.json');
  if (!fs.existsSync(metaPath)) {
    console.error(`export-worksheets: missing case-meta.json for ${caseId}`);
    process.exit(1);
  }
  const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
  if (
    Object.prototype.hasOwnProperty.call(meta, 'expected') ||
    Object.prototype.hasOwnProperty.call(meta, 'engExpected')
  ) {
    console.error(
      `export-worksheets: refuse leak — ${caseId} case-meta.json has engExpected/expected (partner worksheets must stay blind)`,
    );
    process.exit(1);
  }
}

let copied = 0;
for (const slot of catalog.slots ?? []) {
  const src = path.join(root, slot.packet || `packets/${slot.caseId}`);
  const dest = path.join(outRoot, `slot-${String(slot.slot).padStart(2, '0')}-${slot.caseId}`);
  copyDir(src, dest);
  assertNoEngExpectedLeak(dest, slot.caseId);
  fs.writeFileSync(
    path.join(dest, 'judgment-template.json'),
    JSON.stringify(
      {
        _instructions:
          'Two distinct human reviewers. Set reviewerA/B.id and label to reachable|not_reachable|unknown. Do not open engExpected or cases.py. See docs/ops/dual-reach-howto.md.',
        slot: slot.slot,
        caseId: slot.caseId,
        status: 'pending',
        reviewerA: { id: '', label: null },
        reviewerB: { id: '', label: null },
        notes: '',
      },
      null,
      2,
    ) + '\n',
  );
  copied += 1;
}

const indexLines = [
  '# Dual-reach worksheet index',
  '',
  'Check off each slot after both reviewers fill `judgment-template.json`. Do not invent labels or open engExpected.',
  '',
  '| Done | Slot | Folder |',
  '|---|---|---|',
];
for (const slot of catalog.slots ?? []) {
  const folder = `slot-${String(slot.slot).padStart(2, '0')}-${slot.caseId}`;
  indexLines.push(`| [ ] | ${slot.slot} | \`${folder}/\` |`);
}
indexLines.push(
  '',
  '```bash',
  'npm run eval:dual-reach:progress      # ready vs incomplete (never invents)',
  'npm run eval:dual-reach:smoke-import # dry-run import path; pending stays 20',
  'npm run eval:dual-reach:import',
  'npm run eval:dual-reach',
  '```',
  '',
  'Import skips incomplete templates. Phase 2 is Built via waiver; exitClaim + customers + OCI remain diligence.',
  '',
);
fs.writeFileSync(path.join(outRoot, 'INDEX.md'), indexLines.join('\n'));
fs.writeFileSync(
  path.join(outRoot, 'README.md'),
  `# Dual-reach worksheets\n\n${copied} slots. Fill each \`judgment-template.json\` (\`status\` stays \`pending\` until both reviewer ids + \`reachable\`|\`not_reachable\` labels are set; import then writes \`reviewed\`).\n\nSee [INDEX.md](INDEX.md) for the slot checklist.\n\n\`\`\`bash\nnpm run eval:dual-reach:progress      # ready vs incomplete (never invents)\nnpm run eval:dual-reach:smoke-import # dry-run import path; pending stays 20\nnpm run eval:dual-reach:import\nnpm run eval:dual-reach\n\`\`\`\n\nDo not consult engExpected. Import skips incomplete templates. Phase 2 is Built via waiver; exitClaim + customers + OCI remain diligence.\n`,
);

console.log(
  JSON.stringify(
    {
      id: 'eval:dual-reach:worksheets',
      slots: copied,
      out: 'evals/dual-reach/out/worksheets',
    },
    null,
    2,
  ),
);

/**
 * Export reviewer worksheets (no verdict hints) into evals/blind-review/out/worksheets/.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const catalog = JSON.parse(fs.readFileSync(path.join(root, 'fix-catalog.json'), 'utf8'));
const outRoot = path.join(root, 'out', 'worksheets');

fs.rmSync(outRoot, { recursive: true, force: true });
fs.mkdirSync(outRoot, { recursive: true });

const files = ['diff.patch', 'SECURITY_CHANGES.md', 'pr-body.md', 'twin-summary.json', 'REVIEWER.md'];
let copied = 0;

for (const slot of catalog.slots ?? []) {
  const rel = slot.packet || `packets/${slot.fixId}`;
  const src = path.join(root, rel);
  const dest = path.join(outRoot, `slot-${String(slot.slot).padStart(2, '0')}-${slot.fixId}`);
  fs.mkdirSync(dest, { recursive: true });
  for (const name of files) {
    const from = path.join(src, name);
    if (!fs.existsSync(from)) {
      console.error(`export-worksheets: missing ${from}`);
      process.exit(1);
    }
    fs.copyFileSync(from, path.join(dest, name));
  }
  fs.writeFileSync(
    path.join(dest, 'judgment-template.json'),
    JSON.stringify(
      {
        _instructions:
          'Two distinct human reviewers. Set reviewerA/B.id and mergeableWithoutChanges true|false. Leave status pending until both filled. See docs/ops/blind-review-howto.md. Never copy eng labels.',
        slot: slot.slot,
        fixId: slot.fixId,
        status: 'pending',
        reviewerA: { id: '', mergeableWithoutChanges: null },
        reviewerB: { id: '', mergeableWithoutChanges: null },
        notes: '',
      },
      null,
      2,
    ) + '\n',
  );
  copied += 1;
}

const indexLines = [
  '# Blind-review worksheet index',
  '',
  'Check off each slot after both reviewers fill `judgment-template.json`. Do not invent judgments.',
  '',
  '| Done | Slot | Folder |',
  '|---|---|---|',
];
for (const slot of catalog.slots ?? []) {
  const folder = `slot-${String(slot.slot).padStart(2, '0')}-${slot.fixId}`;
  indexLines.push(`| [ ] | ${slot.slot} | \`${folder}/\` |`);
}
indexLines.push(
  '',
  '```bash',
  'npm run eval:blind:progress      # ready vs incomplete (never invents)',
  'npm run eval:blind:smoke-import # dry-run import path; pending stays 20',
  'npm run eval:blind:import',
  'npm run eval:blind',
  '```',
  '',
  'Import skips incomplete templates. Phase 2 is Built via waiver; exitClaim + customers + OCI remain diligence.',
  '',
);
fs.writeFileSync(path.join(outRoot, 'INDEX.md'), indexLines.join('\n'));
fs.writeFileSync(
  path.join(outRoot, 'README.md'),
  `# Blind-review worksheets\n\n${copied} slots exported. Dual reviewers fill each \`judgment-template.json\` (\`status\` stays \`pending\` until both reviewer ids + boolean mergeable are set; import then writes \`reviewed\`).\n\nSee [INDEX.md](INDEX.md) for the slot checklist.\n\n\`\`\`bash\nnpm run eval:blind:progress      # ready vs incomplete (never invents)\nnpm run eval:blind:smoke-import # dry-run import path; pending stays 20\nnpm run eval:blind:import\nnpm run eval:blind\n\`\`\`\n\nImport skips incomplete templates and never invents judgments. Phase 2 is Built via waiver; exitClaim + customers + OCI remain diligence.\n`,
);

console.log(
  JSON.stringify(
    {
      id: 'eval:blind:worksheets',
      slots: copied,
      out: path.relative(path.join(root, '../..'), outRoot).replace(/\\/g, '/'),
      note: 'Worksheets contain no eng mergeability labels.',
    },
    null,
    2,
  ),
);

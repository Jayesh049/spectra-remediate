/**
 * Score Phase 2 partner customers + OCI soak closeout (after blind/dual).
 * Incomplete → exit 0, exitClaim false.
 * Complete (≥3 paying + OCI prepare/verify) → exitClaim true (Built via waiver; diligence only).
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const file = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.join(__dirname, 'partner-measurements.json');

function writeMissingMd(title, missing, exitClaim) {
  const lines = [
    `# ${title}`,
    '',
    `complete: **${missing.length === 0}** · exitClaim: **${exitClaim === true}**`,
    '',
    'Does not invent customers/OCI. Phase 2 is Built via waiver; fill for diligence only.',
    '',
  ];
  if (missing.length) {
    lines.push('## Missing', '');
    for (const m of missing) lines.push(`- [ ] \`${m}\``);
    lines.push('');
  } else {
    lines.push('All closeout fields filled.', '');
  }
  lines.push('```bash', 'npm run eval:phase2-closeout:partner', '```', '');
  fs.writeFileSync(path.join(__dirname, 'MISSING.md'), lines.join('\n'));
}

if (!fs.existsSync(file)) {
  writeMissingMd('Phase 2 closeout', ['partner-measurements.json (copy partner-template.json)'], false);
  console.log(
    JSON.stringify(
      {
        id: 'T-P2-CLOSEOUT-partner',
        complete: false,
        exitClaim: false,
        missingMd: 'evals/phase2-closeout/MISSING.md',
        note: `No partner file at ${path.relative(process.cwd(), file)} — copy partner-template.json to partner-measurements.json and fill customers + OCI soak.`,
      },
      null,
      2,
    ),
  );
  process.exit(0);
}

const data = JSON.parse(fs.readFileSync(file, 'utf8'));
const customers = data.customers ?? {};
const oci = data.ociSoak ?? {};
const signOff = data.signOff ?? {};
const missing = [];

const payingCount =
  typeof customers.payingCount === 'number' ? customers.payingCount : null;
if (payingCount === null || payingCount < 3) missing.push('customers.payingCount>=3');

const tenants = Array.isArray(customers.tenants) ? customers.tenants : [];
const filledTenants = tenants.filter(
  (t) =>
    t &&
    typeof t.tenantIdOrName === 'string' &&
    t.tenantIdOrName.trim() &&
    typeof t.sinceUtc === 'string' &&
    t.sinceUtc.trim(),
);
if (filledTenants.length < 3) missing.push('customers.tenants[0..2]');

if (oci.completed !== true) missing.push('ociSoak.completed');
if (typeof oci.dateUtc !== 'string' || !oci.dateUtc.trim()) missing.push('ociSoak.dateUtc');
if (oci.prepareOk !== true) missing.push('ociSoak.prepareOk');
if (oci.verifyOk !== true) missing.push('ociSoak.verifyOk');
if (typeof oci.artifactPath !== 'string' || !oci.artifactPath.trim()) {
  missing.push('ociSoak.artifactPath');
}

if (typeof signOff.partnerOrCommercial !== 'string' || !signOff.partnerOrCommercial.trim()) {
  missing.push('signOff.partnerOrCommercial');
}
if (typeof signOff.ops !== 'string' || !signOff.ops.trim()) missing.push('signOff.ops');
if (typeof signOff.dateUtc !== 'string' || !signOff.dateUtc.trim()) missing.push('signOff.dateUtc');

const complete = missing.length === 0;
const exitClaim = complete;

const report = {
  id: data.id ?? 'T-P2-CLOSEOUT-partner',
  complete,
  exitClaim,
  missing: complete ? [] : missing,
  customers: { payingCount, tenantsFilled: filledTenants.length },
  oci: {
    completed: oci.completed === true,
    prepareOk: oci.prepareOk === true,
    verifyOk: oci.verifyOk === true,
  },
  note: complete
    ? 'Customers + OCI exitClaim true — still need blind/dual exitClaim + human scorecard for Phase 2 Built.'
    : 'Phase 2 closeout incomplete — does not invent customers/OCI; blind/dual are separate; exitClaim false.',
};

writeMissingMd('Phase 2 closeout', complete ? [] : missing, exitClaim);
report.missingMd = 'evals/phase2-closeout/MISSING.md';

console.log(JSON.stringify(report, null, 2));
console.log(
  exitClaim
    ? 'Phase 2 customers+OCI gate met (Built via waiver; judgments still recommended diligence)'
    : 'Phase 2 closeout harness ok (incomplete or waiting; exitClaim false)',
);

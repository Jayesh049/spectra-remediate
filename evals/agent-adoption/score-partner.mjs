/**
 * Score partner-filled Phase 5 MCP + weekly adoption.
 * Incomplete → exit 0, exitClaim false.
 * Complete → exitClaim true (still does not flip Phase 5 badge).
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
    'Does not invent MCP/weekly adoption. Phase 5 is Built via waiver; fill for diligence only.',
    '',
  ];
  if (missing.length) {
    lines.push('## Missing', '');
    for (const m of missing) lines.push(`- [ ] \`${m}\``);
    lines.push('');
  } else {
    lines.push('All adoption fields filled.', '');
  }
  lines.push('```bash', 'npm run eval:agent-adoption:partner', '```', '');
  fs.writeFileSync(path.join(__dirname, 'MISSING.md'), lines.join('\n'));
}

if (!fs.existsSync(file)) {
  writeMissingMd('Phase 5 agent adoption', ['partner-measurements.json (copy partner-template.json)'], false);
  console.log(
    JSON.stringify(
      {
        id: 'T-P5-ADOPT-partner',
        complete: false,
        exitClaim: false,
        missingMd: 'evals/agent-adoption/MISSING.md',
        note: `No partner file at ${path.relative(process.cwd(), file)} — copy partner-template.json to partner-measurements.json and fill MCP + weekly use.`,
      },
      null,
      2,
    ),
  );
  process.exit(0);
}

const data = JSON.parse(fs.readFileSync(file, 'utf8'));
const mcp = data.mcp ?? {};
const weekly = data.weeklyUse ?? {};
const signOff = data.signOff ?? {};
const missing = [];

for (const [k, v] of Object.entries({
  'mcp.client': mcp.client,
  'mcp.firstLiveInvokeUtc': mcp.firstLiveInvokeUtc,
  'mcp.toolUsed': mcp.toolUsed,
  'signOff.partner': signOff.partner,
  'signOff.dateUtc': signOff.dateUtc,
})) {
  if (typeof v !== 'string' || !v.trim()) missing.push(k);
}
if (mcp.tokenConfiguredNonDemo !== true) missing.push('mcp.tokenConfiguredNonDemo');
if (mcp.successfulToolCall !== true) missing.push('mcp.successfulToolCall');
if (weekly.unpromptedWeeklyUse !== true) missing.push('weeklyUse.unpromptedWeeklyUse');

const weeks = Array.isArray(weekly.weeks) ? weekly.weeks : [];
const filledWeeks = weeks.filter(
  (w) =>
    w &&
    typeof w.weekUtc === 'string' &&
    w.weekUtc.trim() &&
    typeof w.incidentsOrRuns === 'number' &&
    w.incidentsOrRuns >= 0,
);
if (filledWeeks.length < 1) missing.push('weeklyUse.weeks[0]');

const complete = missing.length === 0;
const exitClaim = complete;

const report = {
  id: data.id ?? 'T-P5-ADOPT-partner',
  complete,
  exitClaim,
  missing: complete ? [] : missing,
  mcp: {
    client: typeof mcp.client === 'string' && mcp.client.trim() ? mcp.client : null,
    successfulToolCall: mcp.successfulToolCall === true,
  },
  weeklyWeeksFilled: filledWeeks.length,
  note: complete
    ? 'Partner MCP + weekly adoption exitClaim true — diligence only (Built via waiver 2026-12-06).'
    : 'Partner adoption measurements incomplete — eng eval:agent / test:mcp are separate; exitClaim false.',
};

writeMissingMd('Phase 5 agent adoption', complete ? [] : missing, exitClaim);
report.missingMd = 'evals/agent-adoption/MISSING.md';

console.log(JSON.stringify(report, null, 2));
console.log(
  exitClaim
    ? 'Partner adoption gate met (Built via waiver; diligence still recommended)'
    : 'Partner adoption harness ok (incomplete or waiting; exitClaim false)',
);

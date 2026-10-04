/**
 * API integration check for the six-stage remediation workflow.
 * Runs against a live API (default http://localhost:4000) with the seeded demo account.
 *
 *   node scripts/qa-remediation-api.mjs
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const AdmZip = require('adm-zip');

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const API = process.env.API_URL || 'http://localhost:4000';
const ARTIFACTS = path.resolve(repo, process.env.ARTIFACTS_DIR || 'artifacts');

let passed = 0;
let failed = 0;
function check(name, ok, detail = '') {
  if (ok) passed += 1;
  else failed += 1;
  console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
}

let token = '';
async function call(method, route, { json, form } = {}) {
  const headers = { Authorization: `Bearer ${token}` };
  if (json !== undefined) headers['Content-Type'] = 'application/json';
  return fetch(`${API}${route}`, { method, headers, body: json !== undefined ? JSON.stringify(json) : form });
}
const body = async (res) => (res.headers.get('content-type')?.includes('json') ? res.json() : res.text());

function sourceManifest(tenantId, projectId) {
  const root = path.join(ARTIFACTS, tenantId, projectId, 'src');
  const out = {};
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else out[path.relative(root, full)] = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
    }
  };
  walk(root);
  return out;
}

async function main() {
  console.log(`\nRemediation API check against ${API}\n`);

  const unauth = await fetch(`${API}/remediation/projects`);
  check('unauthenticated requests are refused', unauth.status === 401, `status ${unauth.status}`);

  const login = await fetch(`${API}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'owner@demo.aisecurity', password: 'demo-password' }),
  });
  token = (await login.json()).token;
  check('demo login', Boolean(token));
  const tenantId = (await body(await call('GET', '/auth/me'))).tenant.id;

  // ---------------------------------------------------------------- 1. analyze (ZIP)
  console.log('\n1. Analyze');
  const form = new FormData();
  form.append('archive', new Blob([fs.readFileSync(path.join(repo, 'samples/zips/vulnerable-mern.zip'))]), 'vulnerable-mern.zip');
  const created = await call('POST', '/remediation/sessions', { form });
  const { session } = await body(created);
  check('ZIP upload creates a session', created.status === 201, `status ${created.status}`);
  const lines = session.findings.map((f) => `${path.posix.basename(f.file)}:${f.lineStart}-${f.lineEnd}`);
  check('finds exactly the vulnerable lines', JSON.stringify(lines) === JSON.stringify(['server.js:9-9', 'server.js:16-18', 'Comment.jsx:5-5', 'Comment.jsx:9-9']), lines.join(', '));
  check(
    'each finding has path, range, name, attack type, severity, explanation, code window',
    session.findings.every((f) => f.file && f.lineStart && f.name && f.attackType && f.severity && f.explanation && f.codeWindow?.lines.length)
  );
  const manifestBefore = sourceManifest(tenantId, session.projectId);

  // ---------------------------------------------------------------- 2-3. approve gate
  console.log('\n2-3. Review, approval gate, generate');
  const early = await call('POST', `/remediation/sessions/${session.id}/fixes`, { json: {} });
  check('generating before approval is refused', early.status === 409 && (await body(early)).code === 'NOT_APPROVED', `status ${early.status}`);
  const approved = await body(await call('POST', `/remediation/sessions/${session.id}/approve`, { json: {} }));
  check('approval recorded with the approver', approved.session.stage === 'approved' && approved.session.approvedBy === 'owner@demo.aisecurity');
  const generated = await body(await call('POST', `/remediation/sessions/${session.id}/fixes`, { json: {} }));
  check('a fix is proposed for every finding', generated.changeSet?.totals.fixed === 4 && generated.session.stage === 'proposed');

  // ---------------------------------------------------------------- 4. proposed changes
  console.log('\n4. Proposed changes');
  const changes = (await body(await call('GET', `/remediation/sessions/${session.id}/changes`))).changeSet;
  check('changes are grouped per file', changes.files.length === 2);
  check(
    'every file has before/after hunks with removals and additions',
    changes.files.every((f) => f.hunks.some((h) => h.lines.some((l) => l[0] === '-')) && f.hunks.some((h) => h.lines.some((l) => l[0] === '+')))
  );
  check('every change explains what and why', changes.files.every((f) => f.changes.every((c) => c.summary && c.whySafer)));

  // ---------------------------------------------------------------- 6. regenerate one finding
  console.log('\n6. Regenerate');
  const target = generated.session.findings.find((f) => f.file.endsWith('server.js') && f.lineStart === 9);
  const othersBefore = generated.session.findings.filter((f) => f.id !== target.id).map((f) => [f.id, f.fix.strategyId, f.fix.attempt]);
  const tooLong = await call('POST', `/remediation/sessions/${session.id}/findings/${target.id}/regenerate`, { json: { feedback: 'x'.repeat(501) } });
  check('feedback over 500 characters is refused', tooLong.status === 400, `status ${tooLong.status}`);
  const regen = await body(
    await call('POST', `/remediation/sessions/${session.id}/findings/${target.id}/regenerate`, { json: { feedback: "don't add a helper function" } })
  );
  const regenerated = regen.session.findings.find((f) => f.id === target.id);
  check('regenerate returns an alternative fix for that finding', regenerated.fix.strategyId === 'mongo-inline-strip' && regenerated.fix.attempt === 2, regenerated.fix.strategyId);
  const othersAfter = regen.session.findings.filter((f) => f.id !== target.id).map((f) => [f.id, f.fix.strategyId, f.fix.attempt]);
  check('no other finding was regenerated', JSON.stringify(othersBefore) === JSON.stringify(othersAfter));

  // ---------------------------------------------------------------- 5. deliver
  console.log('\n5. Deliver');
  const noConfirm = await call('POST', `/remediation/sessions/${session.id}/deliver`, { json: {} });
  check('delivery without confirmation is refused', noConfirm.status === 400 && (await body(noConfirm)).code === 'CONFIRMATION_REQUIRED');
  const delivered = await body(await call('POST', `/remediation/sessions/${session.id}/deliver`, { json: { confirm: true } }));
  const deliveryId = delivered.delivery?.deliveryId;
  check('delivery created', Boolean(deliveryId) && delivered.session.stage === 'delivered');
  check('only changed files are delivered', delivered.delivery.files.length === 2);

  const latestChanges = regen.changeSet;
  for (const f of delivered.delivery.files) {
    const res = await call('GET', `/remediation/deliveries/${deliveryId}/file?path=${encodeURIComponent(f.path)}`);
    const text = await res.text();
    const expected = latestChanges.files.find((c) => c.path === f.path).after;
    check(`download ${path.posix.basename(f.path)} matches the proposed after-text`, res.status === 200 && text === expected);
    check(`${path.posix.basename(f.path)} is served as an attachment`, /attachment/.test(res.headers.get('content-disposition') || ''));
  }

  const archive = await call('GET', `/remediation/deliveries/${deliveryId}/archive`);
  const zip = new AdmZip(Buffer.from(await archive.arrayBuffer()));
  const entries = zip.getEntries().map((e) => path.posix.basename(e.entryName)).sort();
  check('archive holds only the fixed files plus the change-log', JSON.stringify(entries) === JSON.stringify(['CHANGELOG.md', 'Comment.jsx', 'changelog.json', 'server.js']), entries.join(', '));

  const changelog = await (await call('GET', `/remediation/deliveries/${deliveryId}/changelog`)).text();
  check('change-log lists every modification', session.findings.every((f) => changelog.includes(f.name)) && /Original files were not modified/.test(changelog));

  const traversal = await call('GET', `/remediation/deliveries/${deliveryId}/file?path=${encodeURIComponent('../src/server.js')}`);
  check('path traversal outside the delivery is refused', traversal.status === 404, `status ${traversal.status}`);

  check('original uploaded files are byte-identical', JSON.stringify(sourceManifest(tenantId, session.projectId)) === JSON.stringify(manifestBefore));

  const bundle = await body(await call('GET', `/bundles/${deliveryId}`));
  check('delivery also appears on the Downloads page API', bundle.bundle?.filesChanged?.length === 2 && Boolean(bundle.bundle.filesChanged[0].unifiedDiff));

  // ---------------------------------------------------------------- other inputs
  console.log('\nOther inputs');
  const folder = new FormData();
  const dotnetRoot = path.join(repo, 'samples/vulnerable-dotnet');
  const walk = (dir) =>
    fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]));
  for (const file of walk(dotnetRoot)) {
    folder.append('path', `vulnerable-dotnet/${path.relative(dotnetRoot, file).replace(/\\/g, '/')}`);
    folder.append('file', new Blob([fs.readFileSync(file)]), path.basename(file));
  }
  const folderRes = await call('POST', '/remediation/sessions', { form: folder });
  const folderSession = (await body(folderRes)).session;
  check('folder upload keeps relative paths and finds both issues', folderRes.status === 201 && folderSession?.findings.length === 2, folderSession?.findings.map((f) => f.file).join(', '));

  const evil = new FormData();
  evil.append('path', '../../evil.js');
  evil.append('file', new Blob(['x']), 'evil.js');
  const evilRes = await call('POST', '/remediation/sessions', { form: evil });
  check('folder upload refuses paths that escape the project', evilRes.status === 400, `status ${evilRes.status}`);

  const existing = await call('POST', '/remediation/sessions', { json: { projectId: session.projectId } });
  check('an existing project can be analyzed again', existing.status === 201);

  // ---------------------------------------------------------------- legacy flow unchanged
  console.log('\nLegacy upload flow');
  const legacyForm = new FormData();
  legacyForm.append('file', new Blob([fs.readFileSync(path.join(repo, 'samples/zips/vulnerable-mern.zip'))]), 'vulnerable-mern.zip');
  const legacy = await body(await call('POST', '/projects/upload', { form: legacyForm }));
  check('POST /projects/upload still creates a project', Boolean(legacy.project?.id));
  const scan = await body(await call('POST', `/projects/${legacy.project.id}/scan`, { json: {} }));
  check('legacy scan output unchanged (4 findings on mern)', scan.findings?.length === 4, `${scan.findings?.length}`);

  console.log(`\n${passed} passed, ${failed} failed\n`);
  process.exitCode = failed ? 1 : 0;
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

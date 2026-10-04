import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import AdmZip from 'adm-zip';
import { closeDatabase, dropTenant, prepareDatabase } from './helpers/db';

/*
 * End-to-end workflow test against the test database and a throwaway artifacts folder.
 * Every call runs inside a tenant transaction, the same way a request does: `inTenant` is what
 * the per-request hook does for the API.
 */
const repo = path.resolve(__dirname, '../../..');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aisec-remediation-'));
process.env.ARTIFACTS_DIR = path.join(tmp, 'artifacts');

type Mods = {
  pg: typeof import('../src/db/pg');
  ingest: typeof import('../src/services/ingest');
  workflow: typeof import('../src/services/remediation/workflow');
  workspace: typeof import('../src/services/remediation/workspace');
  repository: typeof import('../src/services/remediation/repository');
};
let m: Mods;
let tenantId = '';
let userId = '';

/** Run work the way a request does: one transaction, tenant set before the first query. */
const inTenant = <T>(fn: () => Promise<T>): Promise<T> => m.pg.withTenant(tenantId, userId, fn);

before(async () => {
  await prepareDatabase();
  const auth = await import('../src/plugins/auth');
  ({ tenantId, userId } = await auth.registerTenant({
    name: 'Test tenant',
    slug: `test-${Date.now()}`,
    ownerEmail: `reviewer-${Date.now()}@test.local`,
    ownerPassword: 'test-password-1',
    ownerName: 'Reviewer',
  }));
  m = {
    pg: await import('../src/db/pg'),
    ingest: await import('../src/services/ingest'),
    workflow: await import('../src/services/remediation/workflow'),
    workspace: await import('../src/services/remediation/workspace'),
    repository: await import('../src/services/remediation/repository'),
  };
});

after(async () => {
  if (tenantId) await dropTenant(tenantId);
  await closeDatabase();
  fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 3 });
});

const expectCode = (code: string, status: number) => (err: any) => {
  assert.equal(err.code, code);
  assert.equal(err.status, status);
  return true;
};

describe('safeRelativePath', () => {
  test('refuses anything that could escape the project folder', () => {
    const { safeRelativePath } = m.workspace;
    for (const bad of ['../x.js', '/etc/passwd', 'C:\\Windows\\x', 'a/../../b', 'a\0b', '', '..']) {
      assert.equal(safeRelativePath(bad), null, JSON.stringify(bad));
    }
    assert.equal(safeRelativePath('./src\\a.js'), 'src/a.js');
  });

  test('folder ingest rejects unsafe paths', async () => {
    await assert.rejects(() =>
      inTenant(() =>
        m.ingest.ingestFolderProject({ tenantId, actorUserId: userId, name: 'bad', files: [{ path: '../evil.js', data: Buffer.from('x') }] })
      )
    );
  });
});

describe('six-stage workflow on samples/vulnerable-mern', () => {
  let wf: InstanceType<Mods['workflow']['RemediationWorkflow']>;
  let projectId = '';
  let sessionId = '';
  let manifestBefore: Record<string, string> = {};
  let firstDeliveryId = '';
  const serverFinding = async () =>
    (await inTenant(() => wf.view(tenantId, sessionId))).findings.find(
      (f) => f.file.endsWith('server.js') && f.lineStart === 9
    )!;

  test('1. analyze finds exactly the vulnerable statements', async () => {
    wf = new m.workflow.RemediationWorkflow();
    projectId = await inTenant(() =>
      m.ingest.ingestZipProject({
        tenantId,
        actorUserId: userId,
        name: 'vulnerable-mern',
        buffer: fs.readFileSync(path.join(repo, 'samples/zips/vulnerable-mern.zip')),
      })
    );
    const view = await inTenant(() => wf.analyze(tenantId, userId, projectId));
    sessionId = view.id;
    manifestBefore = new m.workspace.ProjectWorkspace(tenantId, projectId).sourceManifest();

    assert.equal(view.stage, 'analyzed');
    assert.deepEqual(
      view.findings.map((f) => `${path.posix.basename(f.file)}:${f.lineStart}-${f.lineEnd}`),
      ['server.js:9-9', 'server.js:16-18', 'Comment.jsx:5-5', 'Comment.jsx:9-9']
    );
    for (const f of view.findings) {
      assert.ok(f.codeWindow, 'code window present');
      assert.ok(f.codeWindow!.flaggedStart === f.lineStart && f.codeWindow!.flaggedEnd === f.lineEnd);
      assert.equal(f.fix, null);
    }

    // Coverage wave 1: the full scan ran too, and what it found beyond the fixable findings is
    // listed as report only, never twice.
    assert.ok(Array.isArray(view.reportOnly));
    assert.equal(typeof view.dependencies.total, 'number');
    for (const extra of view.reportOnly) {
      const twin = view.findings.find(
        (f) => f.file === extra.file && extra.line >= f.lineStart && extra.line <= f.lineEnd && extra.cwe.some((c) => f.cweId === `CWE-${c}`)
      );
      assert.equal(twin, undefined, `${extra.file}:${extra.line} ${extra.ruleId} is already a fixable finding`);
    }
    const scans = await inTenant(async () => (await import('../src/services/scan/store')).listScans(tenantId, projectId, 5));
    assert.equal(scans.length, 1, 'analyze ran one full scan of the project');
  });

  test('2. fixes cannot be generated before the human approves', async () => {
    await assert.rejects(() => inTenant(() => wf.generate(tenantId, userId, sessionId)), expectCode('NOT_APPROVED', 409));
  });

  test('3. approve, then generate a fix for every finding', async () => {
    const approved = await inTenant(() => wf.approve(tenantId, userId, sessionId));
    assert.equal(approved.stage, 'approved');
    assert.match(approved.approvedBy!, /^reviewer-\d+@test\.local$/);
    await assert.rejects(() => inTenant(() => wf.approve(tenantId, userId, sessionId)), expectCode('INVALID_STAGE', 409));

    const { session, changeSet } = await inTenant(() => wf.generate(tenantId, userId, sessionId));
    assert.equal(session.stage, 'proposed');
    assert.equal(changeSet.totals.fixed, 4);
    assert.equal(changeSet.totals.unfixed, 0);
    assert.deepEqual(changeSet.files.map((f) => path.posix.basename(f.path)).sort(), ['Comment.jsx', 'server.js']);
  });

  test('4. proposed changes carry a diff, a summary and why each change is safer', async () => {
    const changeSet = await inTenant(() => wf.changes(tenantId, sessionId));
    for (const file of changeSet.files) {
      assert.ok(file.hunks.length > 0 && file.additions > 0 && file.deletions > 0);
      assert.ok(file.hunks.some((h) => h.lines.some((l) => l.startsWith('-'))));
      assert.ok(file.hunks.some((h) => h.lines.some((l) => l.startsWith('+'))));
      for (const c of file.changes) assert.ok(c.summary && c.whySafer && c.strategyTitle);
    }
  });

  test('6a. regenerate with feedback changes only that finding', async () => {
    const repo = new m.repository.RemediationRepository();
    const target = await serverFinding();
    const before = await inTenant(() => repo.currentFixes(sessionId));

    const { result, session } = await inTenant(() =>
      wf.regenerate(tenantId, userId, sessionId, target.id, "please don't add a helper function")
    );
    assert.equal(result.exhausted, false);
    assert.equal(result.fix?.strategyId, 'mongo-inline-strip');
    assert.equal(result.fix?.attempt, 2);
    assert.ok(result.understood.some((u) => /helper/.test(u)));
    assert.equal(session.counts.regenerated, 1);

    const afterFixes = await inTenant(() => repo.currentFixes(sessionId));
    for (const [findingId, fix] of before) {
      if (findingId === target.id) continue;
      const now = afterFixes.get(findingId)!;
      assert.deepEqual(
        { s: now.strategyId, a: now.attempt, e: now.edits, h: now.helpers },
        { s: fix.strategyId, a: fix.attempt, e: fix.edits, h: fix.helpers },
        'other findings are untouched'
      );
    }
  });

  test('5a. delivery requires explicit confirmation', async () => {
    await assert.rejects(() => inTenant(() => wf.deliver(tenantId, userId, sessionId, undefined)), expectCode('CONFIRMATION_REQUIRED', 400));
    await assert.rejects(() => inTenant(() => wf.deliver(tenantId, userId, sessionId, 'yes')), expectCode('CONFIRMATION_REQUIRED', 400));
  });

  test('5b. delivery writes only the changed files, leaves originals byte-identical', async () => {
    const { delivery, session } = await inTenant(() => wf.deliver(tenantId, userId, sessionId, true));
    firstDeliveryId = delivery.deliveryId;
    assert.equal(session.stage, 'delivered');
    assert.equal(delivery.files.length, 2);

    const ws = new m.workspace.ProjectWorkspace(tenantId, projectId);
    assert.deepEqual(ws.sourceManifest(), manifestBefore, 'originals unchanged');

    const deliveryDir = ws.deliveryDir(delivery.deliveryId);
    const fixedFiles: string[] = [];
    const walk = (dir: string) =>
      fs.readdirSync(dir, { withFileTypes: true }).forEach((e) =>
        e.isDirectory() ? walk(path.join(dir, e.name)) : fixedFiles.push(path.relative(path.join(deliveryDir, 'fixed'), path.join(dir, e.name)))
      );
    walk(path.join(deliveryDir, 'fixed'));
    assert.equal(fixedFiles.length, 2);

    const zipEntries = new AdmZip(path.join(deliveryDir, 'fixed-files.zip')).getEntries().map((e) => path.posix.basename(e.entryName)).sort();
    assert.deepEqual(zipEntries, ['CHANGELOG.md', 'Comment.jsx', 'changelog.json', 'server.js']);

    const serverPath = delivery.files.find((f) => f.path.endsWith('server.js'))!.path;
    const fixedServer = fs.readFileSync(ws.fixedFilePath(delivery.deliveryId, serverPath)!, 'utf8');
    assert.match(fixedServer, /Object\.fromEntries\(Object\.entries\(req\.query \?\? \{\}\)/);
    assert.match(fixedServer, /name: String\(req\.query\.name\)/);
    assert.doesNotMatch(fixedServer, /function sanitizeMongoFilter/, 'the regenerated fix needs no helper');
    assert.match(ws.readSource(serverPath)!, /find\(req\.query\)/, 'the original still has the vulnerable line');

    const changelog = fs.readFileSync(path.join(deliveryDir, 'CHANGELOG.md'), 'utf8');
    assert.match(changelog, /Original files were not modified/);
    for (const f of session.findings) assert.ok(changelog.includes(f.name), `changelog lists ${f.name}`);
    assert.match(changelog, /Reviewer feedback considered/);

    const statuses = await inTenant(() =>
      m.pg.q<{ status: string }>(`SELECT status FROM findings WHERE project_id = $1`, [projectId])
    );
    assert.ok(statuses.length > 0 && statuses.every((s) => s.status === 'bundle_ready'));
  });

  test('5c. downloads only serve files listed in the delivery', async () => {
    await assert.rejects(
      () => inTenant(() => wf.deliveryFile(tenantId, userId, firstDeliveryId, '../src/server.js')),
      expectCode('FILE_NOT_IN_DELIVERY', 404)
    );
    const view = await inTenant(() => wf.view(tenantId, sessionId));
    const target = await inTenant(() => wf.deliveryFile(tenantId, userId, firstDeliveryId, view.delivery!.files[0]));
    assert.ok(fs.existsSync(target.absolutePath));
    const archive = await inTenant(() => wf.deliveryArtifact(tenantId, userId, firstDeliveryId, 'archive'));
    assert.ok(fs.existsSync(archive.absolutePath));
    // Another tenant asking for this delivery is told it does not exist.
    await assert.rejects(
      () =>
        m.pg.withTenant('other-tenant', userId, () =>
          wf.deliveryFile('other-tenant', userId, firstDeliveryId, view.delivery!.files[0])
        ),
      expectCode('DELIVERY_NOT_FOUND', 404)
    );
  });

  test('6b. regenerating after delivery marks that delivery outdated', async () => {
    const target = await serverFinding();
    const { result, session } = await inTenant(() => wf.regenerate(tenantId, userId, sessionId, target.id, null));
    assert.equal(result.fix?.strategyId, 'mongo-reject-operators');
    assert.equal(result.fix?.attempt, 3);
    assert.equal(session.stage, 'proposed');
    assert.equal(session.delivery?.outdated, true);
  });

  test('6c. when alternatives run out, the current fix stays in place', async () => {
    const target = await serverFinding();
    const { result } = await inTenant(() => wf.regenerate(tenantId, userId, sessionId, target.id, null));
    assert.equal(result.exhausted, true);
    assert.equal(result.fix?.strategyId, 'mongo-reject-operators');
    assert.equal((await serverFinding()).fix?.attempt, 3);
  });

  test('5d. a new delivery can be created after regeneration', async () => {
    const { delivery, session } = await inTenant(() => wf.deliver(tenantId, userId, sessionId, true));
    assert.notEqual(delivery.deliveryId, firstDeliveryId);
    assert.equal(session.stage, 'delivered');
    assert.deepEqual(new m.workspace.ProjectWorkspace(tenantId, projectId).sourceManifest(), manifestBefore);
  });

  test('stale offsets are refused if the original changes after analysis', async () => {
    const ws = new m.workspace.ProjectWorkspace(tenantId, projectId);
    const serverPath = (await serverFinding()).file;
    // Simulates someone editing the uploaded source outside the workflow.
    const abs = path.join(ws.root, 'src', serverPath);
    fs.appendFileSync(abs, '\n// edited elsewhere\n');
    await assert.rejects(() => inTenant(() => wf.changes(tenantId, sessionId)), expectCode('SOURCE_CHANGED', 409));
    assert.equal((await inTenant(() => wf.view(tenantId, sessionId))).sourceChanged, true);
  });
});

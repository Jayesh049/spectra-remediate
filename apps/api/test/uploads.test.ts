/**
 * Uploads up to 10 GB (28 Sep 2026): the ZIP reader, the hardened ZIP extractor, and the upload
 * routes that stream to disk.
 *
 * The extractor gets the same treatment as the tarball one in sandbox.test.ts: every archive here is
 * built to break it, and the pass criterion is that the archive is refused before anything is written
 * or the dangerous member is skipped, and nothing lands outside the work directory.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { after, before, describe, test } from 'node:test';
import AdmZip from 'adm-zip';
import type { FastifyInstance } from 'fastify';
import { multipart, writeZip } from './fixtures/makeZip';
import { artifactsDir, closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

// Small enough to cross in a test. Read per request by the routes and once by app.ts, so set first.
const TEST_UPLOAD_LIMIT = 256 * 1024;
process.env.AISE_MAX_UPLOAD_BYTES = String(TEST_UPLOAD_LIMIT);

type Mods = {
  zip: typeof import('../src/services/scan/safeExtractZip');
  reader: typeof import('../src/services/scan/zipReader');
  limits: typeof import('../src/services/scan/limits');
  ingest: typeof import('../src/services/ingest');
};

let m: Mods;
let tmp = '';
let app: FastifyInstance;
let tenant: TestTenant;
let token = '';

const dir = (name: string) => {
  const p = path.join(tmp, name);
  fs.mkdirSync(p, { recursive: true });
  return p;
};

function tree(root: string): string[] {
  const out: string[] = [];
  const walk = (current: string, prefix: string) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(path.join(current, entry.name), rel);
      else out.push(rel);
    }
  };
  if (fs.existsSync(root)) walk(root, '');
  return out.sort();
}

/** Whether names that differ only in case are the same file in this folder (Windows, macOS) or not (Linux). */
function ignoresCase(dir: string): boolean {
  const probe = path.join(dir, `case-probe-${process.pid}`);
  fs.writeFileSync(probe, '');
  try {
    return fs.existsSync(path.join(dir, `CASE-PROBE-${process.pid}`));
  } finally {
    fs.rmSync(probe, { force: true });
  }
}

const refusedWith = (code: string) => (error: Error & { code?: string }) => {
  assert.equal(error.name, 'UnsafeArchiveError', error.message);
  assert.equal(error.code, code, error.message);
  return true;
};

const limits = () => m.limits.uploadLimits();

before(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aise-zip-'));
  m = {
    zip: await import('../src/services/scan/safeExtractZip'),
    reader: await import('../src/services/scan/zipReader'),
    limits: await import('../src/services/scan/limits'),
    ingest: await import('../src/services/ingest'),
  };
});

after(() => {
  fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 3 });
});

describe('the upload limit', () => {
  test('is 10 GB unless AISE_MAX_UPLOAD_BYTES says otherwise, and the unpack limits follow it', () => {
    const saved = process.env.AISE_MAX_UPLOAD_BYTES;
    try {
      delete process.env.AISE_MAX_UPLOAD_BYTES;
      assert.equal(m.limits.maxUploadBytes(), 10 * 1024 ** 3);
      const l = m.limits.uploadLimits();
      assert.equal(l.maxArchiveBytes, 10 * 1024 ** 3);
      assert.ok(l.maxTotalBytes >= 2 * l.maxArchiveBytes, 'a ZIP may unpack to twice its size before it is refused');
      process.env.AISE_MAX_UPLOAD_BYTES = String(1024 ** 3);
      assert.equal(m.limits.maxUploadBytes(), 1024 ** 3);
    } finally {
      process.env.AISE_MAX_UPLOAD_BYTES = saved;
    }
  });
});

describe('reading a ZIP from disk', () => {
  test('an archive made by an ordinary ZIP library unpacks, and the wrapper folder is reported', async () => {
    const zip = new AdmZip();
    zip.addFile('shop/package.json', Buffer.from('{"name":"shop"}'));
    zip.addFile('shop/src/server.js', Buffer.from("const express = require('express');\n".repeat(200)));
    zip.addFile('shop/README.md', Buffer.from('# shop\n'));
    const archive = path.join(tmp, 'library.zip');
    zip.writeZip(archive);

    const dest = dir('library');
    const result = await m.zip.safeExtractZip(archive, dest, limits());
    assert.equal(result.files, 3);
    assert.equal(result.skipped, 0);
    assert.equal(result.rootPrefix, 'shop');
    assert.deepEqual(tree(dest), ['shop/README.md', 'shop/package.json', 'shop/src/server.js']);
    assert.match(fs.readFileSync(path.join(dest, 'shop/src/server.js'), 'utf8'), /express/);
  });

  test('ZIP64 records are read: the form an archive takes past 4 GB or 65,535 members', async () => {
    const archive = writeZip(
      path.join(tmp, 'zip64.zip'),
      [
        { name: 'repo/a.js', body: 'module.exports = 1;\n' },
        { name: 'repo/b.py', body: 'print("hi")\n', method: 0 },
      ],
      { zip64: true }
    );
    const zip = await m.reader.ZipArchive.open(archive, 100);
    try {
      assert.deepEqual(
        zip.entries.map((e) => [e.name, e.size]),
        [
          ['repo/a.js', 20],
          ['repo/b.py', 12],
        ]
      );
    } finally {
      await zip.close();
    }
    const dest = dir('zip64');
    await m.zip.safeExtractZip(archive, dest, limits());
    assert.equal(fs.readFileSync(path.join(dest, 'repo/b.py'), 'utf8'), 'print("hi")\n');
  });

  test('a file that is not a ZIP is refused', async () => {
    const archive = path.join(tmp, 'not.zip');
    fs.writeFileSync(archive, 'this is a text file with a .zip name, and nothing more than that');
    await assert.rejects(() => m.zip.safeExtractZip(archive, dir('not'), limits()), refusedWith('not_a_zip'));
  });
});

describe('unpacking a ZIP we do not trust', () => {
  test('a member that climbs out with .. refuses the archive before anything is written', async () => {
    const archive = writeZip(path.join(tmp, 'dotdot.zip'), [
      { name: 'repo/ok.js', body: 'ok' },
      { name: 'repo/../../planted.sh', body: 'curl evil | sh' },
    ]);
    const dest = dir('dotdot');
    await assert.rejects(() => m.zip.safeExtractZip(archive, dest, limits()), refusedWith('path_escape'));
    assert.deepEqual(tree(dest), [], 'the plan is made first, so not even the ordinary file was written');
    assert.equal(fs.existsSync(path.join(tmp, 'planted.sh')), false);
  });

  test('an absolute path, Unix or Windows, refuses the archive', async () => {
    for (const name of ['/etc/cron.d/planted', 'C:\\Windows\\planted.bat', 'C:/Windows/planted.bat']) {
      const archive = writeZip(path.join(tmp, 'absolute.zip'), [{ name, body: 'x' }]);
      await assert.rejects(() => m.zip.safeExtractZip(archive, dir('absolute'), limits()), refusedWith('path_escape'), name);
    }
  });

  test('symbolic links, encrypted members and unknown compression are skipped; the rest is kept', async () => {
    const archive = writeZip(path.join(tmp, 'skips.zip'), [
      { name: 'repo/ok.js', body: 'ok' },
      { name: 'repo/passwd', body: '/etc/passwd', symlink: true, method: 0 },
      { name: 'repo/secret.js', body: 'scrambled', encrypted: true },
      { name: 'repo/odd.js', body: 'bzip2 data', method: 12 },
    ]);
    const dest = dir('skips');
    const result = await m.zip.safeExtractZip(archive, dest, limits());
    assert.deepEqual(tree(dest), ['repo/ok.js']);
    assert.deepEqual(result.skippedReasons, { link: 1, encrypted: 1, unsupported_compression: 1 });
  });

  test('vendored and build folders are not unpacked, and their top folders are recorded', async () => {
    const archive = writeZip(path.join(tmp, 'vendored.zip'), [
      { name: 'app/src/server.js', body: 'server' },
      { name: 'app/node_modules/express/index.js', body: 'vendored' },
      { name: 'app/node_modules/express/lib/router.js', body: 'vendored' },
      { name: 'app/web/node_modules/react/index.js', body: 'vendored' },
      { name: 'app/.git/config', body: '[core]' },
      { name: 'app/Api/bin/Debug/net8.0/Api.dll', body: 'MZ' },
      { name: 'app/public/jquery.min.js', body: 'minified' },
    ]);
    const dest = dir('vendored');
    const result = await m.zip.safeExtractZip(archive, dest, limits());
    assert.deepEqual(tree(dest), ['app/src/server.js']);
    assert.equal(result.skippedReasons.vendored, 6);
    assert.deepEqual(result.vendored, ['app/.git', 'app/Api/bin/Debug', 'app/node_modules', 'app/public/jquery.min.js', 'app/web/node_modules']);
  });

  test('a member that inflates past its declared size is stopped while it is still expanding', async () => {
    const declared = 1000;
    const archive = writeZip(path.join(tmp, 'bomb.zip'), [
      // Ten megabytes of zeros deflate to about ten kilobytes; the directory claims a thousand bytes.
      { name: 'repo/bomb.txt', body: Buffer.alloc(10 * 1024 ** 2), declaredSize: declared },
    ]);
    assert.ok(fs.statSync(archive).size < 64 * 1024, 'small on disk');
    const dest = dir('bomb');
    await assert.rejects(() => m.zip.safeExtractZip(archive, dest, limits()), refusedWith('size_mismatch'));
    const written = tree(dest).reduce((sum, name) => sum + fs.statSync(path.join(dest, name)).size, 0);
    assert.ok(written <= declared, `nothing past the declared size was written (${written} bytes)`);
  });

  test('a member that ends short, or fails its checksum, is a damaged archive', async () => {
    const short = writeZip(path.join(tmp, 'short.zip'), [{ name: 'repo/a.js', body: 'abc', declaredSize: 50 }]);
    await assert.rejects(() => m.zip.safeExtractZip(short, dir('short'), limits()), refusedWith('damaged'));
    const crc = writeZip(path.join(tmp, 'crc.zip'), [{ name: 'repo/a.js', body: 'abc', crc32: 12345 }]);
    await assert.rejects(() => m.zip.safeExtractZip(crc, dir('crc'), limits()), refusedWith('damaged'));
  });

  test('a file over the per-file limit is skipped, and the rest of the archive is kept', async () => {
    const archive = writeZip(path.join(tmp, 'big-file.zip'), [
      { name: 'repo/ok.js', body: 'ok' },
      { name: 'repo/huge.json', body: Buffer.alloc(4096, 'a') },
    ]);
    const dest = dir('big-file');
    const result = await m.zip.safeExtractZip(archive, dest, { ...limits(), maxFileBytes: 1024 });
    assert.deepEqual(tree(dest), ['repo/ok.js']);
    assert.equal(result.skippedReasons.file_too_large, 1);
  });

  test('members that add up past the unpacked limit refuse the archive before anything is written', async () => {
    const archive = writeZip(
      path.join(tmp, 'total.zip'),
      Array.from({ length: 10 }, (_, i) => ({ name: `repo/f${i}.txt`, body: Buffer.alloc(200 * 1024) }))
    );
    const dest = dir('total');
    await assert.rejects(
      () => m.zip.safeExtractZip(archive, dest, { ...limits(), maxTotalBytes: 1024 ** 2, maxFileBytes: 512 * 1024 }),
      refusedWith('unpacked_too_large')
    );
    assert.deepEqual(tree(dest), []);
  });

  test('an archive larger than the upload limit is refused unopened', async () => {
    const archive = writeZip(path.join(tmp, 'large.zip'), [{ name: 'repo/a.bin', body: Buffer.alloc(8192, 7), method: 0 }]);
    await assert.rejects(() => m.zip.safeExtractZip(archive, dir('large'), { ...limits(), maxArchiveBytes: 4096 }), refusedWith('archive_too_large'));
  });

  test('more members than the limit, or nesting deeper than it, refuses the archive', async () => {
    const many = writeZip(
      path.join(tmp, 'many.zip'),
      Array.from({ length: 60 }, (_, i) => ({ name: `repo/f${i}.js`, body: 'x' }))
    );
    await assert.rejects(() => m.zip.safeExtractZip(many, dir('many'), { ...limits(), maxMembers: 50 }), refusedWith('too_many_files'));

    const deep = writeZip(path.join(tmp, 'deep.zip'), [{ name: `${'d/'.repeat(40)}x.js`, body: 'x' }]);
    await assert.rejects(() => m.zip.safeExtractZip(deep, dir('deep'), { ...limits(), maxDepth: 16 }), refusedWith('too_deep'));
  });

  test('the same name twice, or in different case, is written once; the first one wins', async () => {
    const archive = writeZip(path.join(tmp, 'dupes.zip'), [
      { name: 'repo/App.js', body: 'first' },
      { name: 'repo/app.js', body: 'second' },
      { name: 'repo/App.js', body: 'third' },
      { name: 'repo/other.js', body: 'other' },
    ]);
    const dest = dir('dupes');
    const result = await m.zip.safeExtractZip(archive, dest, limits());
    assert.deepEqual(tree(dest), ['repo/App.js', 'repo/other.js']);
    assert.equal(fs.readFileSync(path.join(dest, 'repo/App.js'), 'utf8'), 'first');
    assert.equal(result.skippedReasons.duplicate, 2);
  });

  test('a file and a folder with the same name: the second is skipped, not a crash', async () => {
    const archive = writeZip(path.join(tmp, 'clash.zip'), [
      { name: 'repo/config', body: 'a file' },
      { name: 'repo/config/app.json', body: '{}' },
    ]);
    const dest = dir('clash');
    const result = await m.zip.safeExtractZip(archive, dest, limits());
    assert.deepEqual(tree(dest), ['repo/config']);
    assert.equal(result.skippedReasons.duplicate, 1);
  });
});

describe('the upload routes stream to disk', () => {
  before(async () => {
    await prepareDatabase();
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('uploads');
    const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: tenant.email, password: tenant.password } });
    assert.equal(res.statusCode, 200, res.body);
    token = JSON.parse(res.body).token;
  });

  after(async () => {
    await app?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  const post = (url: string, parts: Parameters<typeof multipart>[0]) => {
    const { payload, headers } = multipart(parts);
    return app.inject({ method: 'POST', url, payload, headers: { ...headers, authorization: `Bearer ${token}` } });
  };

  test('a ZIP upload is kept whole, unpacked without its node_modules, and the skip is recorded', async () => {
    const zip = new AdmZip();
    zip.addFile('shop/server.js', Buffer.from("app.get('/u', (req, res) => db.query('SELECT * FROM u WHERE id = ' + req.query.id));\n"));
    zip.addFile('shop/node_modules/left-pad/index.js', Buffer.from('module.exports = 1;'));
    const data = zip.toBuffer();

    const res = await post('/projects/upload', [
      { name: 'name', value: 'Shop' },
      { name: 'file', filename: 'shop.zip', data },
    ]);
    assert.equal(res.statusCode, 200, res.body);
    const { project } = JSON.parse(res.body);
    assert.equal(project.name, 'Shop');

    const projectDir = path.join(artifactsDir, tenant.tenantId, project.id);
    assert.deepEqual(fs.readFileSync(path.join(projectDir, 'original.zip')), data, 'the upload is kept exactly as it arrived');
    assert.deepEqual(tree(path.join(projectDir, 'src')), ['shop/server.js']);
    assert.deepEqual(m.ingest.readExtractionRecord(tenant.tenantId, project.id)?.vendored, ['shop/node_modules']);
    assert.deepEqual(fs.readdirSync(path.join(artifactsDir, tenant.tenantId, '.uploads')), [], 'the staging folder is cleaned up');
  });

  test('an upload over the limit is refused with the limit in words, not "Payload Too Large"', async () => {
    const data = zlib.gzipSync(Buffer.alloc(0)); // content does not matter: the size does
    const big = Buffer.concat([data, Buffer.alloc(TEST_UPLOAD_LIMIT + 1024, 1)]);
    const res = await post('/projects/upload', [{ name: 'file', filename: 'big.zip', data: big }]);
    assert.equal(res.statusCode, 413, res.body);
    const body = JSON.parse(res.body);
    assert.equal(body.code, 'UPLOAD_TOO_LARGE');
    assert.match(body.error, /uploads are limited to 256 KB/);
    assert.deepEqual(fs.readdirSync(path.join(artifactsDir, tenant.tenantId, '.uploads')), [], 'the partial upload is removed');
  });

  test('a request that declares more than the limit is refused before it is read', async () => {
    const res = await post('/remediation/sessions', [
      { name: 'archive', filename: 'huge.zip', data: Buffer.alloc(TEST_UPLOAD_LIMIT + 2 * 1024 ** 2) },
    ]);
    assert.equal(res.statusCode, 413, res.body);
    assert.match(JSON.parse(res.body).error, /This upload is \d+ MB; uploads are limited to 256 KB/);
  });

  test('an archive that is not a ZIP is refused with a reason', async () => {
    const res = await post('/projects/upload', [{ name: 'file', filename: 'notes.zip', data: Buffer.from('plain text, not an archive') }]);
    assert.equal(res.statusCode, 422, res.body);
    assert.match(JSON.parse(res.body).error, /The ZIP was not accepted: the file is not a ZIP archive/);
  });

  test('a folder upload leaves node_modules out and keeps the first of two clashing names', async () => {
    const res = await post('/remediation/sessions', [
      { name: 'name', value: 'Folder app' },
      { name: 'path', value: 'site/server.js' },
      { name: 'file', filename: 'server.js', data: Buffer.from("app.get('/', (req, res) => res.send(req.query.q));\n") },
      { name: 'path', value: 'site/node_modules/x/index.js' },
      { name: 'file', filename: 'index.js', data: Buffer.from('vendored') },
      { name: 'path', value: 'site/Server.js' },
      { name: 'file', filename: 'Server.js', data: Buffer.from('second') },
    ]);
    assert.equal(res.statusCode, 201, res.body);
    const { session } = JSON.parse(res.body);
    const projectDir = path.join(artifactsDir, tenant.tenantId, session.projectId);
    const files = tree(path.join(projectDir, 'src'));
    assert.ok(files.includes('site/server.js') || files.includes('server.js'), files.join(', '));
    assert.ok(!files.some((f) => f.includes('node_modules')), 'node_modules was not written');
    // Server.js and server.js are one file only where the file system ignores case (Windows, macOS):
    // there the first is kept. On Linux, where the hosted API runs, they are two files and both stay.
    const oneFile = ignoresCase(path.join(projectDir, 'src'));
    assert.equal(files.filter((f) => /server\.js$/i.test(f)).length, oneFile ? 1 : 2, oneFile ? 'one server.js, not two' : 'server.js and Server.js are two files here');
  });

  // 29 Sep 2026: a folder of 2,025 files was refused with 413 "reach parts limit" (the multipart
  // plugin allows 1,000 parts by default, and a folder sends two per file), and the browser only saw
  // "the connection closed".
  test('a folder of more than 500 files uploads: the multipart parts limit is not the default 1,000', async () => {
    const parts: Parameters<typeof multipart>[0] = [{ name: 'name', value: 'Many files' }];
    for (let i = 0; i < 600; i++) {
      parts.push({ name: 'path', value: `many/src/module${i}.js` });
      parts.push({ name: 'file', filename: `module${i}.js`, data: Buffer.from(`module.exports = ${i};\n`) });
    }
    const res = await post('/remediation/sessions', parts);
    assert.equal(res.statusCode, 201, res.body.slice(0, 300));
    const { session } = JSON.parse(res.body);
    assert.equal(tree(path.join(artifactsDir, tenant.tenantId, session.projectId, 'src')).length, 600);
  });

  test('a refusal found part-way is answered after the rest is read, with the reason', async () => {
    const res = await post('/remediation/sessions', [
      { name: 'path', value: '../outside.js' },
      { name: 'file', filename: 'outside.js', data: Buffer.from('x') },
      { name: 'path', value: 'app/after.js' },
      { name: 'file', filename: 'after.js', data: Buffer.from('y') },
    ]);
    assert.equal(res.statusCode, 400, res.body);
    assert.match(JSON.parse(res.body).error, /unsafe path/);
    assert.deepEqual(fs.readdirSync(path.join(artifactsDir, tenant.tenantId, '.uploads')), [], 'nothing was kept');
  });

  test('over a real connection, an upload that passes the limit mid-way gets the 413 and its reason, not a reset', async () => {
    await app.listen({ port: 0, host: '127.0.0.1' });
    const { port } = app.server.address() as { port: number };
    const boundary = '----spectra-slow';
    // Chunked, so the early Content-Length check cannot refuse it: the limit is found while reading.
    const result = await new Promise<{ status?: number; body: string; error?: string }>((resolve) => {
      const req = http.request(
        {
          host: '127.0.0.1',
          port,
          path: '/projects/upload',
          method: 'POST',
          headers: { authorization: `Bearer ${token}`, 'content-type': `multipart/form-data; boundary=${boundary}`, 'transfer-encoding': 'chunked' },
        },
        (res) => {
          let body = '';
          res.on('data', (chunk) => (body += chunk));
          res.on('end', () => resolve({ status: res.statusCode, body }));
        }
      );
      req.on('error', (error) => resolve({ body: '', error: (error as NodeJS.ErrnoException).code ?? error.message }));
      req.write(`--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="big.zip"\r\nContent-Type: application/zip\r\n\r\n`);
      // 600 KB against a 256 KB limit, in slow pieces, as a browser sends a large file.
      let sent = 0;
      const tick = setInterval(() => {
        if (sent >= 600 * 1024) {
          clearInterval(tick);
          req.end(`\r\n--${boundary}--\r\n`);
          return;
        }
        req.write(Buffer.alloc(32 * 1024, 7));
        sent += 32 * 1024;
      }, 5);
    });
    assert.equal(result.error, undefined, `the client saw ${result.error} instead of an answer`);
    assert.equal(result.status, 413, result.body);
    assert.match(JSON.parse(result.body).error, /uploads are limited to 256 KB/);
  });

  test('the console can ask how big an upload the server takes right now', async () => {
    const res = await app.inject({ method: 'GET', url: '/uploads/capacity', headers: { authorization: `Bearer ${token}` } });
    assert.equal(res.statusCode, 200, res.body);
    const capacity = JSON.parse(res.body);
    assert.equal(capacity.maxUploadBytes, TEST_UPLOAD_LIMIT);
    assert.ok(capacity.acceptsUpTo <= capacity.maxUploadBytes);
    assert.equal(capacity.maxFolderFiles, 100_000);
    const anonymous = await app.inject({ method: 'GET', url: '/uploads/capacity' });
    assert.equal(anonymous.statusCode, 401);
  });
});

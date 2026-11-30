/**
 * Fetching a connected repository (Phase 1, WP-1.7): the installation token is scoped to one repository
 * with read access only, the branch becomes a commit, and the tarball is unpacked into the project's
 * source folder without GitHub's wrapping directory. GitHub is a fake here; no network is used.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { describe, test } from 'node:test';
import { fetchSnapshot, GithubFetchError, type Fetcher } from '../src/services/github/fetch';

const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const CREDS = { appId: '123', privateKey: privateKey.export({ type: 'pkcs1', format: 'pem' }).toString() };
const SHA = 'b'.repeat(40);

function tarEntry(name: string, body: string): Buffer {
  const header = Buffer.alloc(512);
  header.write(name, 0, 100, 'utf8');
  header.write('0000644\0', 100);
  header.write('0000000\0', 108);
  header.write('0000000\0', 116);
  header.write(Buffer.byteLength(body).toString(8).padStart(11, '0') + '\0', 124);
  header.write('00000000000\0', 136);
  header.write('        ', 148);
  header.write('0', 156);
  header.write('ustar\0', 257);
  header.write('00', 263);
  let sum = 0;
  for (const b of header) sum += b;
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
  const data = Buffer.alloc(Math.ceil(Buffer.byteLength(body) / 512) * 512);
  data.write(body);
  return Buffer.concat([header, data]);
}

function tarball(entries: Array<[string, string]>): Buffer {
  return zlib.gzipSync(Buffer.concat([...entries.map(([n, b]) => tarEntry(n, b)), Buffer.alloc(1024)]));
}

function fakeGithub(archive: Buffer, calls: Array<{ url: string; init: RequestInit | undefined }>): Fetcher {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init });
    if (url === 'https://api.github.com/app/installations/42/access_tokens') return Response.json({ token: 'ghs_fake' }, { status: 201 });
    if (url === 'https://api.github.com/repos/acme/shop/commits/main') return Response.json({ sha: SHA });
    if (url === `https://api.github.com/repos/acme/shop/tarball/${SHA}`) return new Response(archive, { status: 200, headers: { 'content-length': String(archive.length) } });
    return new Response('{"message":"Not Found"}', { status: 404 });
  }) as Fetcher;
}

describe('fetching a connected repository', () => {
  test('the token reads one repository only, the branch becomes a commit, and the files land without the wrapper folder', async () => {
    const dest = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'aisec-ghf-')), 'src');
    fs.mkdirSync(dest);
    fs.writeFileSync(path.join(dest, 'stale.txt'), 'old');
    const calls: Array<{ url: string; init: RequestInit | undefined }> = [];
    const archive = tarball([['acme-shop-bbbbbbb/app.py', 'print(1)\n'], ['acme-shop-bbbbbbb/lib/util.js', 'module.exports = 1;\n']]);

    const result = await fetchSnapshot({ repoFullName: 'acme/shop', installationId: '42', branch: 'main', dest }, fakeGithub(archive, calls), CREDS);

    assert.equal(result.commitSha, SHA);
    assert.equal(result.files, 2);
    assert.equal(fs.readFileSync(path.join(dest, 'app.py'), 'utf8'), 'print(1)\n');
    assert.ok(fs.existsSync(path.join(dest, 'lib', 'util.js')));
    assert.ok(!fs.existsSync(path.join(dest, 'stale.txt')), 'the old copy is replaced');
    assert.deepEqual(fs.readdirSync(path.dirname(dest)), ['src'], 'no working folder is left behind');

    const tokenBody = JSON.parse(String(calls[0].init?.body));
    assert.deepEqual(tokenBody, { repositories: ['shop'], permissions: { contents: 'read', metadata: 'read' } });
    assert.match(String((calls[0].init?.headers as Record<string, string>).authorization), /^Bearer [\w-]+\.[\w-]+\.[\w-]+$/, 'the App JWT asks for the token');
    assert.equal((calls[2].init?.headers as Record<string, string>).authorization, 'Bearer ghs_fake', 'the installation token downloads the tarball');
  });

  test('without App credentials, or with a GitHub error, nothing on disk changes and the reason is given', async () => {
    const dest = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'aisec-ghf-')), 'src');
    fs.mkdirSync(dest);
    fs.writeFileSync(path.join(dest, 'keep.txt'), 'keep');

    await assert.rejects(fetchSnapshot({ repoFullName: 'acme/shop', installationId: '42', dest }, fakeGithub(Buffer.alloc(0), []), null), (e: unknown) => e instanceof GithubFetchError && /not configured/.test((e as Error).message));
    await assert.rejects(fetchSnapshot({ repoFullName: 'acme/other', installationId: '42', branch: 'main', dest }, fakeGithub(Buffer.alloc(0), []), CREDS), /HTTP 404: Not Found/);
    await assert.rejects(fetchSnapshot({ repoFullName: 'acme/shop', installationId: 'inst-1', dest }, fakeGithub(Buffer.alloc(0), []), CREDS), /must be a number/);
    assert.equal(fs.readFileSync(path.join(dest, 'keep.txt'), 'utf8'), 'keep');
  });

  test('a tarball over the archive limit is refused before it is unpacked', async () => {
    const dest = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'aisec-ghf-')), 'src');
    const previous = process.env.AISE_MAX_ARCHIVE_BYTES;
    process.env.AISE_MAX_ARCHIVE_BYTES = '100';
    try {
      const archive = tarball([['w/big.txt', 'x'.repeat(5000)]]);
      await assert.rejects(fetchSnapshot({ repoFullName: 'acme/shop', installationId: '42', branch: 'main', dest }, fakeGithub(archive, []), CREDS), /larger than 100 bytes/);
      assert.ok(!fs.existsSync(dest));
    } finally {
      if (previous === undefined) delete process.env.AISE_MAX_ARCHIVE_BYTES;
      else process.env.AISE_MAX_ARCHIVE_BYTES = previous;
    }
  });
});

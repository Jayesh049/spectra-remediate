/**
 * T-P1-SBX: a repository we do not trust cannot hurt us.
 *
 * Every archive here is built to break the thing that opens it. The pass criterion is the same in
 * each case: either the archive is refused before anything is written, or the dangerous member is
 * skipped and the rest of the scan carries on, and in both cases nothing lands outside the work
 * directory.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { HOSTILE, friendlyRepo, writeTar } from './fixtures/makeHostile';

type Mods = {
  extract: typeof import('../src/services/scan/safeExtract');
  limits: typeof import('../src/services/scan/limits');
};

let m: Mods;
let tmp = '';

const dir = (name: string) => {
  const p = path.join(tmp, name);
  fs.mkdirSync(p, { recursive: true });
  return p;
};

/** Everything unpacked, as repository-relative paths. */
function tree(root: string): string[] {
  const out: string[] = [];
  const walk = (current: string, prefix: string) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(path.join(current, entry.name), rel);
      else out.push(rel);
    }
  };
  walk(root, '');
  return out.sort();
}

before(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aise-sbx-'));
  m = {
    extract: await import('../src/services/scan/safeExtract'),
    limits: await import('../src/services/scan/limits'),
  };
});

after(() => {
  fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 3 });
});

describe('T-P1-SBX unpacking an untrusted repository', () => {
  test('an ordinary repository unpacks, and the wrapper directory is reported', async () => {
    const archive = friendlyRepo(path.join(tmp, 'friendly.tar.gz'));
    const dest = dir('friendly');
    const result = await m.extract.safeExtract(archive, dest);

    assert.equal(result.files, 3);
    assert.equal(result.skipped, 0);
    assert.equal(result.rootPrefix, 'repo-abc123');
    assert.deepEqual(tree(dest), ['repo-abc123/README.md', 'repo-abc123/package.json', 'repo-abc123/src/app.js']);
    assert.match(fs.readFileSync(path.join(dest, 'repo-abc123/src/app.js'), 'utf8'), /express/);
  });

  test('T-P1-SBX-01 a symbolic link to a file on this machine is never created', async () => {
    const archive = HOSTILE.symlinkEscape(path.join(tmp, 'symlink.tar'));
    const dest = dir('symlink');
    const result = await m.extract.safeExtract(archive, dest);

    assert.deepEqual(tree(dest), ['repo/ok.js'], 'the ordinary file is there and the links are not');
    assert.equal(result.skippedReasons.link, 2);
    assert.equal(fs.existsSync(path.join(dest, 'repo/passwd')), false);
  });

  test('T-P1-SBX-02 a member with an absolute path refuses the archive', async () => {
    const archive = HOSTILE.absolutePath(path.join(tmp, 'absolute.tar'));
    const dest = dir('absolute');
    await assert.rejects(() => m.extract.safeExtract(archive, dest), (error: Error & { code?: string }) => {
      assert.equal(error.name, 'UnsafeArchiveError');
      assert.equal(error.code, 'path_escape');
      return true;
    });
    assert.equal(fs.existsSync('/etc/cron.d/planted'), false);
  });

  test('T-P1-SBX-02 a member that climbs out with .. refuses the archive', async () => {
    const archive = HOSTILE.dotDotPath(path.join(tmp, 'dotdot.tar'));
    const dest = dir('dotdot');
    await assert.rejects(() => m.extract.safeExtract(archive, dest), /points outside the archive root/);
    assert.equal(fs.existsSync(path.join(tmp, 'planted.sh')), false, 'nothing was written beside the work directory');
    assert.deepEqual(tree(dest), ['repo/ok.js'], 'only what came before the bad member');
  });

  test('T-P1-SBX-03 a gzip bomb is stopped while it is still expanding', async () => {
    const archive = HOSTILE.gzipBomb(path.join(tmp, 'gzip-bomb.tar.gz'), 100 * 1024 ** 2);
    const dest = dir('gzip-bomb');
    const onDisk = fs.statSync(archive).size;
    assert.ok(onDisk < 2 * 1024 ** 2, `small on disk (${onDisk} bytes) and a hundred megabytes when opened`);

    const limits = { ...m.limits.DEFAULT_LIMITS, maxArchiveBytes: 8 * 1024 ** 2 };
    await assert.rejects(() => m.extract.safeExtract(archive, dest, limits), (error: Error & { code?: string }) => {
      assert.equal(error.code, 'archive_too_large');
      return true;
    });

    const written = tree(dest).reduce((sum, name) => sum + fs.statSync(path.join(dest, name)).size, 0);
    assert.ok(written <= limits.maxArchiveBytes, `it stopped near the limit rather than writing everything (${written} bytes)`);
  });

  test('T-P1-SBX-03 members that add up past the total limit refuse the archive', async () => {
    const limits = { ...m.limits.DEFAULT_LIMITS, maxTotalBytes: 1024 ** 2, maxFileBytes: 512 * 1024 };
    const archive = HOSTILE.archiveBomb(path.join(tmp, 'bomb.tar'), 10, 200 * 1024);
    const dest = dir('bomb');

    await assert.rejects(() => m.extract.safeExtract(archive, dest, limits), (error: Error & { code?: string }) => {
      assert.equal(error.code, 'unpacked_too_large');
      return true;
    });

    const written = tree(dest).reduce((sum, name) => sum + fs.statSync(path.join(dest, name)).size, 0);
    assert.ok(written <= limits.maxTotalBytes, `nothing past the limit was written (${written} bytes)`);
  });

  test('T-P1-SBX-03 a header that lies about its size is refused', async () => {
    const archive = HOSTILE.lyingHeader(path.join(tmp, 'lying.tar'));
    const dest = dir('lying');

    await assert.rejects(() => m.extract.safeExtract(archive, dest), (error: Error & { code?: string }) => {
      assert.ok(['truncated', 'file_too_large', 'unpacked_too_large'].includes(error.code ?? ''), error.code);
      return true;
    });
  });

  test('T-P1-SBX-04 more files than the limit refuses the archive', async () => {
    const limits = { ...m.limits.DEFAULT_LIMITS, maxMembers: 50 };
    const archive = HOSTILE.tooManyFiles(path.join(tmp, 'many.tar'), 60);
    const dest = dir('many');

    await assert.rejects(() => m.extract.safeExtract(archive, dest, limits), (error: Error & { code?: string }) => {
      assert.equal(error.code, 'too_many_files');
      return true;
    });
    assert.ok(tree(dest).length <= 50, 'it stopped at the limit rather than unpacking everything');
  });

  test('T-P1-SBX-05 nesting deeper than the limit refuses the archive', async () => {
    const limits = { ...m.limits.DEFAULT_LIMITS, maxDepth: 16 };
    const archive = HOSTILE.deepNesting(path.join(tmp, 'deep.tar'), 100);
    const dest = dir('deep');

    await assert.rejects(() => m.extract.safeExtract(archive, dest, limits), (error: Error & { code?: string }) => {
      assert.equal(error.code, 'too_deep');
      return true;
    });
  });

  test('T-P1-SBX-06 a single enormous line is unpacked but left out of the analysis', async () => {
    const archive = HOSTILE.minifiedLine(path.join(tmp, 'minified.tar'), 2 * 1024 * 1024);
    const dest = dir('minified');
    const limits = { ...m.limits.DEFAULT_LIMITS, maxAnalysisFileBytes: 1024 * 1024 };
    const result = await m.extract.safeExtract(archive, dest, limits);

    assert.equal(result.files, 2, 'both files are on disk');
    const big = fs.statSync(path.join(dest, 'repo/bundle.min.js')).size;
    assert.ok(big > limits.maxAnalysisFileBytes, 'and the big one is over the analysis limit, so the scanner will skip it');
  });

  test('T-P1-SBX-07 awkward file names are unpacked safely or skipped, and the scan carries on', async () => {
    const archive = HOSTILE.awkwardNames(path.join(tmp, 'awkward.tar'));
    const dest = dir('awkward');
    const result = await m.extract.safeExtract(archive, dest);

    assert.ok(result.files >= 1, 'the ordinary file came through');
    assert.ok(result.skippedReasons.unsafe_name >= 1, 'the names with control characters were skipped');
    const files = tree(dest);
    assert.ok(files.includes('repo/norm.js'));
    for (const name of files) {
      assert.ok(!name.includes('\0'), `no null byte in ${JSON.stringify(name)}`);
      const abs = path.resolve(dest, name);
      assert.ok(abs.startsWith(path.resolve(dest)), 'every path stayed inside the work directory');
    }
  });

  test('T-P1-SBX-08 a bomb inside the repository is just a file, and is not expanded', async () => {
    const archive = HOSTILE.nestedZipBomb(path.join(tmp, 'nested.tar'));
    const dest = dir('nested');
    const result = await m.extract.safeExtract(archive, dest);

    assert.ok(result.files >= 2);
    const bomb = path.join(dest, 'repo/fixtures/bomb.zip');
    assert.ok(fs.existsSync(bomb));
    assert.ok(fs.statSync(bomb).size < 1024 ** 2, 'it is stored as it arrived, compressed');
  });

  test('a file over the per-file limit is skipped, and the rest of the archive is kept', async () => {
    const limits = { ...m.limits.DEFAULT_LIMITS, maxFileBytes: 1024 };
    const archive = HOSTILE.oversizedFile(path.join(tmp, 'oversize.tar'), 4096);
    const dest = dir('oversize');
    const result = await m.extract.safeExtract(archive, dest, limits);

    assert.equal(result.skippedReasons.file_too_large, 1);
    assert.deepEqual(tree(dest), ['repo/small.js']);
  });

  test('devices, sockets and fifos are never created', async () => {
    const archive = HOSTILE.deviceNode(path.join(tmp, 'device.tar'));
    const dest = dir('device');
    const result = await m.extract.safeExtract(archive, dest);

    assert.equal(result.skippedReasons.special_file, 1);
    assert.deepEqual(tree(dest), ['repo/ok.js']);
  });

  test('a corrupt header refuses the archive rather than writing something strange', async () => {
    const target = path.join(tmp, 'corrupt.tar');
    fs.writeFileSync(target, Buffer.alloc(2048, 0x41));
    const dest = dir('corrupt');

    await assert.rejects(() => m.extract.safeExtract(target, dest), (error: Error & { code?: string }) => {
      assert.equal(error.code, 'bad_header');
      return true;
    });
  });

  test('an archive that ends inside a file is refused', async () => {
    const full = path.join(tmp, 'full.tar');
    writeTar(full, [{ name: 'repo/app.js', body: 'x'.repeat(2000) }]);
    const truncated = path.join(tmp, 'truncated.tar');
    fs.writeFileSync(truncated, fs.readFileSync(full).subarray(0, 1024));
    const dest = dir('truncated');

    await assert.rejects(() => m.extract.safeExtract(truncated, dest), (error: Error & { code?: string }) => {
      assert.equal(error.code, 'truncated');
      return true;
    });
  });

  test('unpacking stops at its deadline', async () => {
    const limits = { ...m.limits.DEFAULT_LIMITS, unpackDeadlineMs: -1 };
    const archive = friendlyRepo(path.join(tmp, 'deadline.tar.gz'));
    const dest = dir('deadline');

    await assert.rejects(() => m.extract.safeExtract(archive, dest, limits), (error: Error & { code?: string }) => {
      assert.equal(error.code, 'unpack_deadline');
      return true;
    });
  });

  test('the path check refuses everything that is not a plain repository-relative path', () => {
    const { safeMemberPath } = m.extract;
    for (const bad of [
      '/etc/passwd',
      'C:\\Windows\\System32\\drivers\\etc\\hosts',
      '../escape.js',
      'a/../../b.js',
      'repo/../../planted',
      'with\0null.js',
      '',
      '.',
      'repo/CON',
      'repo/aux.txt',
    ]) {
      assert.equal(safeMemberPath(bad), null, JSON.stringify(bad));
    }
    assert.equal(safeMemberPath('./repo/src/app.js'), 'repo/src/app.js');
    assert.equal(safeMemberPath('repo\\src\\app.js'), 'repo/src/app.js');
  });
});

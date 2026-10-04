/**
 * Running a project in containers (Remediate search, 4 Oct 2026): the run profile guessed from a
 * project's files, and the exact container commands, checked against a fake engine so the isolation
 * rules are pinned without Podman installed: no host environment, no network for build and test, a
 * private network for the running app, its port only on 127.0.0.1, and everything removed afterwards.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { detectRunProfile, STACK_IMAGES } from '../src/verification/runProfile';
import { ContainerSession, detectEngine, waitForApp, type EngineInfo, type Exec, type ExecResult } from '../src/verification/containerRunner';

const repo = path.resolve(__dirname, '../../..');

function readTree(dir: string, base = dir, out: Record<string, string> = {}): Record<string, string> {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!['node_modules', 'bin', 'obj'].includes(entry.name)) readTree(full, base, out);
    } else out[path.relative(base, full).replace(/\\/g, '/')] = fs.readFileSync(full, 'utf8');
  }
  return out;
}

const ok = (stdout = ''): ExecResult => ({ exitCode: 0, stdout, stderr: '', timedOut: false, spawnError: null, durationMs: 5 });
const missing: ExecResult = { exitCode: null, stdout: '', stderr: '', timedOut: false, spawnError: 'spawn podman ENOENT', durationMs: 0 };

/** A fake engine that records every call and answers from a script. */
function fakeEngine(answer: (args: string[]) => ExecResult = () => ok()) {
  const calls: Array<{ cli: string; args: string[] }> = [];
  const exec: Exec = async (cli, args) => {
    calls.push({ cli, args });
    return answer(args);
  };
  return { exec, calls };
}

describe('the run profile guessed from a project', () => {
  test('vulnerable-mern: Node, installed without scripts, started with node server.js on 5050, with MongoDB next to it', () => {
    const profile = detectRunProfile(readTree(path.join(repo, 'samples', 'vulnerable-mern')))!;
    assert.equal(profile.stack, 'node');
    assert.equal(profile.image, STACK_IMAGES.node);
    assert.ok(profile.install.includes('--ignore-scripts'));
    assert.deepEqual(profile.start, ['node', 'server.js']);
    assert.equal(profile.port, 5050);
    assert.deepEqual(profile.services.map((s) => s.name), ['mongo']);
    assert.deepEqual(profile.test, [], 'no test script, and the notes say so');
    assert.ok(profile.notes.some((n) => /No test script/.test(n)));
  });

  test('the .NET lab: the web project, its test project, restore, build, test and run on 8080', () => {
    const lab = readTree(path.join(repo, 'labs', 'DotNetSecurityLab'));
    const profile = detectRunProfile(lab)!;
    assert.equal(profile.stack, 'dotnet');
    assert.equal(profile.image, STACK_IMAGES.dotnet);
    assert.equal(profile.install[1], 'restore');
    assert.deepEqual(profile.test.slice(0, 2), ['dotnet', 'test']);
    assert.equal(profile.port, 8080);
    assert.ok(profile.start.includes('--urls'));
    assert.ok(profile.notes.some((n) => /Lab\.Tests/.test(n)));
  });

  test('other stacks are recognised from their manifests', () => {
    assert.equal(detectRunProfile({ 'pom.xml': '<project/>' })!.stack, 'java-maven');
    assert.equal(detectRunProfile({ 'build.gradle': '' })!.stack, 'java-gradle');
    assert.equal(detectRunProfile({ 'requirements.txt': 'django', 'manage.py': '' })!.start.join(' '), 'python manage.py runserver 0.0.0.0:8000');
    assert.equal(detectRunProfile({ 'composer.json': '{}', 'index.php': '' })!.stack, 'php');
    assert.equal(detectRunProfile({ Gemfile: '', 'config/application.rb': '' })!.stack, 'ruby');
    assert.equal(detectRunProfile({ 'go.mod': 'module x' })!.stack, 'go');
    assert.equal(detectRunProfile({ 'README.md': '# nothing to run' }), null);
  });

  test('environment settings are collected by name only, never by value', () => {
    const profile = detectRunProfile({ 'package.json': '{"scripts":{"start":"node a.js"}}', 'a.js': 'const k = process.env.API_KEY || "x"; const u = process.env["DB_URL"]; app.listen(process.env.PORT || 4000);' })!;
    assert.deepEqual(profile.envNames, ['API_KEY', 'DB_URL']);
    assert.equal(profile.port, 4000);
  });

  test('vendored and build folders do not decide the stack', () => {
    const profile = detectRunProfile({ 'node_modules/x/package.json': '{}', 'bin/Debug/x.csproj': '', 'go.mod': 'module x' })!;
    assert.equal(profile.stack, 'go');
  });
});

describe('finding the container engine', () => {
  test('none installed: null, so every container step can say "not run"', async () => {
    const { exec } = fakeEngine(() => missing);
    assert.equal(await detectEngine(exec), null);
  });

  test('Podman installed but its machine stopped: found, not ready, with what to do', async () => {
    const { exec } = fakeEngine((args) => (args[0] === '--version' ? ok('podman version 6.1.3') : { ...ok(), exitCode: 125, stderr: 'cannot connect' }));
    const engine = await detectEngine(exec);
    assert.equal(engine?.cli, 'podman');
    assert.equal(engine?.ready, false);
    assert.match(engine!.detail, /start the Podman machine/);
  });

  test('Podman ready', async () => {
    const { exec } = fakeEngine((args) => ok(args[0] === '--version' ? 'podman version 6.1.3' : 'linux'));
    assert.deepEqual(await detectEngine(exec), { cli: 'podman', version: 'podman version 6.1.3', ready: true, detail: 'podman version 6.1.3 is ready.' });
  });
});

describe('the container commands', () => {
  const engine: EngineInfo = { cli: 'podman', version: 'podman version 6.1.3', ready: true, detail: '' };
  const profile = detectRunProfile(readTree(path.join(repo, 'samples', 'vulnerable-mern')))!;
  const flag = (args: string[], name: string) => args.some((a) => a === name || a.startsWith(`${name}=`));

  test('install may reach the registry; build and test get no network at all', async () => {
    const { exec, calls } = fakeEngine();
    const session = new ContainerSession(engine, { ...profile, build: ['npm', 'run', 'build'], test: ['npm', 'test'] }, 'C:/tmp/copy', 'Job_1', exec);
    await session.install();
    await session.build();
    await session.test();
    const [install, build, testRun] = calls.map((c) => c.args);
    assert.equal(install.some((a) => a.startsWith('--network')), false, 'default network for the registry');
    assert.ok(build.includes('--network=none'));
    assert.ok(testRun.includes('--network=none'));
  });

  test('every command drops capabilities, forbids privilege gain, limits resources, and mounts only the copy', async () => {
    const { exec, calls } = fakeEngine();
    await new ContainerSession(engine, profile, 'C:/tmp/copy', 'job-2', exec).install();
    const args = calls[0].args;
    assert.ok(args.includes('--rm'));
    assert.ok(args.includes('--cap-drop=ALL'));
    assert.ok(args.includes('--security-opt=no-new-privileges'));
    for (const name of ['--pids-limit', '--memory', '--cpus']) assert.ok(flag(args, name), name);
    const mounts = args.filter((_, i) => args[i - 1] === '-v');
    assert.deepEqual(mounts.filter((m) => !m.startsWith('spectra-cache-')), ['C:/tmp/copy:/work'], 'the copy is the only host folder');
    assert.equal(args.filter((a, i) => args[i - 1] === '-e').length, 0, 'no environment from the host');
  });

  test('the running app: a private network, its services, its port on 127.0.0.1 only, and the values typed for this run', async () => {
    const { exec, calls } = fakeEngine();
    const session = new ContainerSession(engine, profile, 'C:/tmp/copy', 'job-3', exec);
    const { result, url } = await session.start({ JWT_SECRET: 'typed-for-this-run' });
    assert.equal(result.status, 'passed');
    assert.match(url!, /^http:\/\/127\.0\.0\.1:\d+$/);
    const [network, mongo, app] = calls.map((c) => c.args);
    assert.deepEqual(network.slice(0, 3), ['network', 'create', '--internal']);
    assert.ok(mongo.includes('docker.io/library/mongo:7'));
    const publish = app[app.indexOf('-p') + 1];
    assert.match(publish, /^127\.0\.0\.1:\d+:5050$/);
    const env = app.filter((_, i) => app[i - 1] === '-e');
    assert.ok(env.includes('JWT_SECRET=typed-for-this-run'));
    assert.ok(env.includes('MONGO_URL=mongodb://mongo:27017/app'));
    assert.ok(app.includes(`--network=${session.name}`));
  });

  test('stop removes every container and the network, and is safe to call twice', async () => {
    const { exec, calls } = fakeEngine();
    const session = new ContainerSession(engine, profile, 'C:/tmp/copy', 'job-4', exec);
    await session.start({});
    calls.length = 0;
    await session.stop();
    await session.stop();
    assert.deepEqual(calls.map((c) => c.args.slice(0, 2).join(' ')), ['rm -f', 'rm -f', 'network rm']);
  });

  test('a failed or slow command is a failed step with its output, never a pass', async () => {
    const { exec } = fakeEngine(() => ({ exitCode: 1, stdout: '', stderr: 'npm ERR! missing script', timedOut: false, spawnError: null, durationMs: 3 }));
    const failed = await new ContainerSession(engine, profile, 'C:/tmp/copy', 'job-5', exec).install();
    assert.equal(failed.status, 'failed');
    assert.match(failed.output, /missing script/);
    const slow: Exec = async () => ({ exitCode: null, stdout: '', stderr: '', timedOut: true, spawnError: null, durationMs: 900_000 });
    assert.equal((await new ContainerSession(engine, profile, 'C:/tmp/copy', 'job-6', slow).install()).status, 'failed');
  });

  test('a step the profile has no command for is "not run", with the reason', async () => {
    const { exec, calls } = fakeEngine();
    const result = await new ContainerSession(engine, { ...profile, test: [] }, 'C:/tmp/copy', 'job-7', exec).test();
    assert.equal(result.status, 'not_run');
    assert.equal(calls.length, 0);
  });
});

describe('waiting for the app', () => {
  test('answers below 500 count as up; nothing within the time is a clear failure', async () => {
    const up = await waitForApp('http://127.0.0.1:1', '/', 2000, (async () => new Response('', { status: 404 })) as typeof fetch);
    assert.deepEqual([up.ok, up.status], [true, 404]);
    const down = await waitForApp('http://127.0.0.1:1', '/', 1500, (async () => {
      throw new Error('ECONNREFUSED');
    }) as typeof fetch);
    assert.equal(down.ok, false);
    assert.match(down.detail, /did not answer/);
  });
});

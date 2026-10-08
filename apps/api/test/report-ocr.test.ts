/**
 * Reading a tester's screenshot on this computer (5 Oct 2026).
 *
 * The screenshot is drawn at run time from made-up values (fixtures/burpShot.ts), read by the real
 * engine with the pinned language data, and what it says is picked apart. The engine part is skipped,
 * with the reason, when this machine has no Chrome to draw the picture.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, test } from 'node:test';
import { languageDir, OcrUnavailable, readOcrText, TesseractEngine } from '../src/services/reports/ocr';
import { burpShot } from './fixtures/burpShot';

const cookie = `fake${Math.random().toString(36).slice(2, 10)}`;

describe('what the text of a screenshot says', () => {
  test('a Burp row read across both panes is split into request and response', () => {
    const r = readOcrText(['Request Response', '1 TRACE / HTTP/1.1 1 HTTP/1.1 200 OK', '2 Host: app.example.test 2 Server: Microsoft-IIS/10.0', `3 Cookie: s=${cookie} 3 X-Powered-By: ASP.NET`, '4 Accept: */*'].join('\n'));
    assert.deepEqual(r.request, { method: 'TRACE', path: '/' });
    assert.equal(r.host, 'app.example.test');
    assert.deepEqual(r.response, { status: 200, reason: 'OK' });
    assert.deepEqual(r.responseHeaders.map((h) => h.name), ['Server', 'X-Powered-By']);
    assert.deepEqual(r.requestHeaders.map((h) => h.name), ['Host', 'Cookie', 'Accept']);
    assert.equal(r.requestHeaders.find((h) => h.name === 'Cookie')?.value, '<redacted>');
    assert.ok(!r.text.includes(cookie), 'the cookie is not in the text that is kept');
    assert.ok(!r.suggestedRequest?.includes(cookie));
    assert.ok(r.signs.includes('Server header names IIS'));
  });

  test('the misreads small fonts cause most are read through: WTTP for HTTP, a host broken at a dot', () => {
    const r = readOcrText('1 GET / WTTP/1.1 1 NTTP/1.1 200 OK\n2 Host: upccms.example. test 2 Content-Type: text/html');
    assert.deepEqual(r.request, { method: 'GET', path: '/' });
    assert.deepEqual(r.response, { status: 200, reason: 'OK' });
    assert.equal(r.host, 'upccms.example.test');
  });

  test('a row whose two line numbers OCR read differently is still split at the second pane', () => {
    const r = readOcrText('3 User-Agent: PostmanRuntime/7.48.1 2 Server: Microsoft-IIS/10.0');
    assert.deepEqual(r.requestHeaders, [{ name: 'User-Agent', value: 'PostmanRuntime/7.48.1' }]);
    assert.deepEqual(r.responseHeaders, [{ name: 'Server', value: 'Microsoft-IIS/10.0' }]);
  });

  test('the ASP.NET error page is recognised, misread or not', () => {
    const r = readOcrText("Server Error in '/' Application.\nRuntime Error\nDescription: ... <customErrors mode=\"Off\"/>\nServer: Microsoft-115/10.0");
    assert.deepEqual(r.signs, ["ASP.NET error page (Server Error in '/' Application)", 'Runtime Error page', 'mentions customErrors', 'Server header names IIS']);
    assert.equal(r.request, null);
    assert.equal(r.suggestedRequest, null, 'no request line was read, so none is suggested');
  });

  test('language data that does not match the lock is never used', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'spectra-ocr-lock-'));
    fs.mkdirSync(path.join(root, 'data'));
    fs.writeFileSync(path.join(root, 'data', 'ocr.lock.json'), JSON.stringify({ package: '@tesseract.js-data/eng', version: '1.0.0', file: '4.0.0/eng.traineddata.gz', bytes: 1, sha256: '0'.repeat(64) }));
    assert.throws(() => languageDir(root), OcrUnavailable);
    fs.rmSync(root, { recursive: true, force: true });
    assert.ok(fs.existsSync(path.join(languageDir(), 'eng.traineddata.gz')), 'the real lock matches the installed data');
  });
});

describe('the engine reading a real picture', () => {
  const engine = new TesseractEngine();
  after(() => engine.stop());

  test('reads the request line, the host and the response headers, and keeps no cookie', async (t) => {
    const shot = await burpShot({
      request: ['TRACE / HTTP/1.1', 'User-Agent: PostmanRuntime/7.48.1', 'Accept: */*', 'Host: app.example.test', 'Connection: keep-alive', `Cookie: session=${cookie}`],
      response: ['HTTP/1.1 405 Method Not Allowed', 'Content-Type: text/html', 'X-Powered-By: ASP.NET', 'Allow: GET, POST'],
    });
    if (!shot) return t.skip('no Chrome on this machine to draw the screenshot');
    const before = new Set(fs.readdirSync(process.cwd()));
    const { text, confidence } = await engine.read(shot);
    const reading = readOcrText(text);
    assert.deepEqual(reading.request, { method: 'TRACE', path: '/' }, text);
    assert.equal(reading.host, 'app.example.test');
    assert.ok(reading.responseHeaders.some((h) => h.name === 'X-Powered-By' && h.value === 'ASP.NET'), JSON.stringify(reading.responseHeaders));
    assert.ok(!reading.text.includes(cookie) && !reading.suggestedRequest?.includes(cookie));
    assert.ok(confidence > 50, `confidence ${confidence}`);
    assert.deepEqual(new Set(fs.readdirSync(process.cwd())), before, 'nothing was cached to disk');
  });
});

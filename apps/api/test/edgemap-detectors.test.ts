import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { detectAuthBurst, detectEvents, detectRuntimeEvent } from '../src/services/edgemap/detectors';

describe('EDGEMAP detectors', () => {
  test('T-P3-DET-01 SQLi probe in path', () => {
    const hits = detectRuntimeEvent({
      method: 'GET',
      path: "/search?q=1' union select",
      status: 200,
    });
    assert.ok(hits.some((h) => h.ruleId === 'rule.sqli_probe'));
  });

  test('T-P3-DET-02 scanner UA', () => {
    const hits = detectRuntimeEvent({
      method: 'GET',
      path: '/',
      status: 200,
      ua: 'sqlmap/1.0',
    });
    assert.ok(hits.some((h) => h.ruleId === 'rule.scanner_ua'));
  });

  test('T-P3-DET-03 never requires a body field', () => {
    const event = { method: 'POST', path: '/login', status: 401, ip: '1.2.3.4' };
    assert.equal('body' in event, false);
    assert.ok(detectRuntimeEvent(event).some((h) => h.ruleId === 'rule.auth_fail'));
  });

  test('T-P3-DET-04 auth burst elevates', () => {
    const now = Date.now();
    const events = Array.from({ length: 20 }, (_, i) => ({
      method: 'POST',
      path: '/login',
      status: 401,
      ip: '203.0.113.9',
      ts: now - i * 100,
    }));
    const hits = detectAuthBurst(events, { threshold: 20, windowMs: 60_000 });
    assert.ok(hits.some((h) => h.ruleId === 'rule.auth_burst'));
    const all = detectEvents(events, { threshold: 20 });
    assert.ok(all.some((h) => h.ruleId === 'rule.auth_burst'));
  });

  test('T-P3-DET-05 XSS probe in path', () => {
    const hits = detectRuntimeEvent({
      method: 'GET',
      path: '/comment?text=<script>alert(1)</script>',
      status: 200,
    });
    assert.ok(hits.some((h) => h.ruleId === 'rule.xss_probe'));
  });

  test('T-P3-DET-06 path traversal probe', () => {
    const hits = detectRuntimeEvent({
      method: 'GET',
      path: '/static/../../etc/passwd',
      status: 200,
    });
    assert.ok(hits.some((h) => h.ruleId === 'rule.path_traversal'));
  });
});

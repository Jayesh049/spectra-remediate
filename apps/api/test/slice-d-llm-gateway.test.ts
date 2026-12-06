/**
 * WP-2.4 / B1: AiGateway is the only network LLM path; factory fails closed.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  createInnerAiProvider,
  createAiProvider,
  scrub,
  sidecarAllowed,
  type AiConfig,
  type GateCallRecord,
} from '@aisecurity/ai-core';

const base: AiConfig = {
  provider: 'null',
  model: 'x',
  triageEnabled: false,
  explainEnabled: false,
  pythonEnabled: false,
  timeoutMs: 1000,
};

describe('T-P2-LLM gateway factory', () => {
  test('T-P2-LLM-01 createInnerAiProvider matches createAiProvider for null config', () => {
    const a = createInnerAiProvider(base);
    const b = createAiProvider(base, {});
    assert.equal(a.kind, 'null');
    assert.equal(b.kind, 'null');
  });

  test('T-P2-LLM-02 null provider when triage and explain are off even if provider is openai', () => {
    const p = createInnerAiProvider({
      ...base,
      provider: 'openai',
      model: 'gpt-test',
      apiKey: 'fixture-openai-key',
    });
    assert.equal(p.kind, 'null');
  });

  test('T-P2-LLM-03 createAiProvider refuses ungated network openai (fail closed)', () => {
    const p = createAiProvider(
      {
        ...base,
        provider: 'openai',
        model: 'gpt-test',
        apiKey: 'fixture-openai-key',
        triageEnabled: true,
      },
      { SPECTRA_ALLOW_UNGATED_AI: undefined },
    );
    assert.equal(p.kind, 'null');
  });

  test('T-P2-LLM-04 createInnerAiProvider still builds openai when triage on (for AiGateway wrap)', () => {
    const p = createInnerAiProvider({
      ...base,
      provider: 'openai',
      model: 'gpt-test',
      apiKey: 'fixture-openai-key',
      triageEnabled: true,
    });
    assert.equal(p.kind, 'openai');
  });

  test('T-P2-LLM-05 SPECTRA_ALLOW_UNGATED_AI=1 restores deprecated createAiProvider network path', () => {
    const p = createAiProvider(
      {
        ...base,
        provider: 'openai',
        model: 'gpt-test',
        apiKey: 'fixture-openai-key',
        triageEnabled: true,
      },
      { SPECTRA_ALLOW_UNGATED_AI: '1' },
    );
    assert.equal(p.kind, 'openai');
  });

  test('T-P2-LLM-06 scrub redacts long opaque tokens from error text', () => {
    const opaque = 'opaque_token_abcdefghijklmnopqrstuvwxyz012345';
    const raw = `failed ${opaque} and short`;
    const cleaned = scrub(raw);
    assert.ok(!cleaned.includes(opaque));
    assert.ok(cleaned.includes('[long value removed]'));
    assert.ok(cleaned.length <= 300);
  });

  test('T-P2-LLM-07 sidecarAllowed only loopback http or https', () => {
    assert.equal(sidecarAllowed('http://127.0.0.1:8765'), true);
    assert.equal(sidecarAllowed('http://localhost:8765'), true);
    assert.equal(sidecarAllowed('https://gate.example.com'), true);
    assert.equal(sidecarAllowed('http://evil.example.com'), false);
    assert.equal(sidecarAllowed('not-a-url'), false);
  });

  test('T-P2-LLM-08 GateCallRecord carries costMicros + retainUntil for zero-retention accounting', () => {
    const record: GateCallRecord = {
      id: '00000000-0000-4000-7000-000000000001',
      kind: 'triage',
      provider: 'null',
      model: 'x',
      promptVersion: 'v1',
      prompt: null,
      reply: null,
      tokensIn: 10,
      tokensOut: 0,
      latencyMs: 1,
      outcome: 'ok',
      reason: null,
      spansFlagged: 0,
      costMicros: 42,
      retainUntil: '2026-01-01T00:00:00.000Z',
      modelClass: 'small',
    };
    assert.equal(record.costMicros, 42);
    assert.ok(record.retainUntil);
    assert.ok(!JSON.stringify(record).includes('apiKey'));
  });
});

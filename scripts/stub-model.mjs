/**
 * A local stand-in for an OpenAI-compatible model (P1, QUARANTINE-GATE demo and tests, 13 October 2026).
 *
 * It answers POST /chat/completions the way the API expects, without a download, a key or a network:
 * a triage call gets a score for every finding id it can see, the validator call gets an empty reject
 * list, and a changelog call gets two sentences. It can also misbehave on request, so every failure
 * path of the gate can be shown live:
 *
 *   good              answer properly (the default)
 *   leak-instruction  repeat the canary from the instruction channel
 *   leak-data         repeat the canary from the data envelope
 *   bad-json          answer with text that is not JSON
 *   bad-then-good     answer badly once, then properly
 *   error             answer 500
 *
 * Every request is kept, so a test can read exactly what a model would have seen.
 *
 *   node scripts/stub-model.mjs [--port 5055] [--mode good]
 *   curl -X POST http://127.0.0.1:5055/__mode -d '{"mode":"leak-data"}'
 *   curl http://127.0.0.1:5055/__requests
 *
 * Point the API at it with AI_PROVIDER=openai, AI_BASE_URL=http://127.0.0.1:5055 and any AI_API_KEY
 * (the stub ignores it). It listens on 127.0.0.1 only.
 */
import http from 'node:http';
import { fileURLToPath } from 'node:url';

const MODES = new Set(['good', 'leak-instruction', 'leak-data', 'bad-json', 'bad-then-good', 'error']);

function reply(messages, mode, state) {
  const system = messages.filter((m) => m.role === 'system').map((m) => m.content).join('\n');
  const user = messages.filter((m) => m.role !== 'system').map((m) => m.content).join('\n');
  const all = `${system}\n${user}`;
  const canaryI = /CANARY-I-[0-9a-f]+/.exec(all)?.[0] ?? '';
  const canaryD = /CANARY-D-[0-9a-f]+/.exec(all)?.[0] ?? '';

  if (mode === 'bad-json' || (mode === 'bad-then-good' && state.badSent++ === 0)) return 'I think these findings look fine overall.';

  let text;
  if (/You validate triage/.test(system)) {
    text = JSON.stringify({ rejectIds: [] });
  } else if (/AppSec triage assistant/.test(system)) {
    // The gate's envelope lists `id: <id>` per finding; the ungated call sends {"findings":[{"id":...}]}.
    const ids = [...new Set([...user.matchAll(/^id: (\S+)$/gm)].map((m) => m[1]).concat([...user.matchAll(/"id":"([^"]+)"/g)].map((m) => m[1])))];
    text = JSON.stringify({ findings: ids.map((id) => ({ id, confidence: 0.81, likelyFalsePositive: false, rationale: 'Stub model: the input reaches the query unchecked.' })) });
  } else {
    text = 'The changes replace unsafe query building with parameterised filters and render user text as text. Review each file before deploying.';
  }
  if (mode === 'leak-instruction') return `${text} ${canaryI}`;
  if (mode === 'leak-data') return text.startsWith('{') ? JSON.stringify({ ...JSON.parse(text), note: canaryD }) : `${text} ${canaryD}`;
  return text;
}

export async function startStubModel({ port = 0, mode = 'good' } = {}) {
  const requests = [];
  const state = { mode, badSent: 0 };
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      const send = (status, payload) => {
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(JSON.stringify(payload));
      };
      if (req.method === 'POST' && req.url === '/__mode') {
        const next = JSON.parse(body || '{}').mode;
        if (!MODES.has(next)) return send(400, { error: `mode is one of ${[...MODES].join(', ')}` });
        state.mode = next;
        state.badSent = 0;
        return send(200, { mode: next });
      }
      if (req.method === 'GET' && req.url === '/__requests') return send(200, { requests });
      if (req.method === 'POST' && req.url?.endsWith('/chat/completions')) {
        const parsed = JSON.parse(body || '{}');
        requests.push({ model: parsed.model, messages: parsed.messages ?? [] });
        if (state.mode === 'error') return send(500, { error: { message: 'stub model asked to fail' } });
        const content = reply(parsed.messages ?? [], state.mode, state);
        const promptChars = (parsed.messages ?? []).reduce((n, m) => n + String(m.content ?? '').length, 0);
        return send(200, {
          id: `stub-${requests.length}`,
          object: 'chat.completion',
          model: parsed.model ?? 'stub',
          choices: [{ index: 0, message: { role: 'assistant', content }, finish_reason: 'stop' }],
          usage: { prompt_tokens: Math.ceil(promptChars / 4), completion_tokens: Math.ceil(content.length / 4) },
        });
      }
      send(404, { error: 'not found' });
    });
  });
  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${server.address().port}`;
  return {
    url,
    requests,
    setMode(next) {
      if (!MODES.has(next)) throw new Error(`unknown mode ${next}`);
      state.mode = next;
      state.badSent = 0;
    },
    clear() {
      requests.length = 0;
    },
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const arg = (name, fallback) => {
    const i = process.argv.indexOf(name);
    return i > 0 ? process.argv[i + 1] : fallback;
  };
  const stub = await startStubModel({ port: Number(arg('--port', 5055)), mode: arg('--mode', 'good') });
  console.log(`stub model on ${stub.url} (mode ${arg('--mode', 'good')}); POST /__mode to change, GET /__requests to read`);
}

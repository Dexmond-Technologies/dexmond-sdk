#!/usr/bin/env node
import assert from 'node:assert/strict';
import http from 'node:http';
import { DexmondUnifiedClient } from '../packages/sdk/unified.mjs';
import { DexmondError } from '../packages/sdk/errors.mjs';

const received = [];

const server = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const rawBody = Buffer.concat(chunks).toString('utf8');
    let body = null;
    if (rawBody) {
      try { body = JSON.parse(rawBody); } catch { body = rawBody; }
    }
    received.push({
      method: req.method,
      url: req.url,
      headers: { ...req.headers },
      rawBody,
      body,
    });

    // Simulate missing/invalid BYOK key error
    if (body?.force_401 === true) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'MISSING_PROVIDER_KEY', message: 'Missing required BYOK header' }));
      return;
    }

    // Anthropic SSE streaming
    if (req.url === '/v1/anthropic/messages' && body?.stream === true) {
      if (body?.force_error === true) {
        res.writeHead(402, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'QUOTA_EXCEEDED', message: 'No credits left' }));
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache',
      });
      res.write(': keepalive\n');
      res.write('event: content_block_delta\n');
      res.write('data: {"type":"content_block_delta","delta":{"type":"text_delta","te');
      res.write('xt":"Bonjour "}}\n\n');
      res.write('event: content_block_delta\n');
      res.write('data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Claude"}}\n\n');
      res.write('event: message_stop\n');
      res.write('data: {"type":"message_stop"}\n\n');
      res.end();
      return;
    }

    // Gemini SSE streaming
    if (req.url === '/v1/gemini/generate' && body?.stream === true) {
      if (body?.force_error === true) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'TRANSFER_CONSENT_REQUIRED', message: 'Provide transfer_consent: ["gemini"]' }));
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache',
      });
      res.write(': keepalive\n');
      res.write('data: {"candidates":[{"content":{"parts":[{"te');
      res.write('xt":"Hello "}]}}]}\n\n');
      res.write('data: {"candidates":[{"content":{"parts":[{"text":"Gemini"}]}}]}\n\n');
      res.write('data: [DONE]\n\n');
      res.end();
      return;
    }

    if (req.url === '/v1/mcp' && req.method === 'POST') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        jsonrpc: '2.0',
        id: body?.id || '1',
        result: { protocolVersion: body?.params?.protocolVersion, echoClientInfo: body?.params?.clientInfo },
      }));
      return;
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      ok: true,
      method: req.method,
      url: req.url,
      body,
    }));
  });
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const { port } = server.address();
const baseUrl = `http://127.0.0.1:${port}`;

// Synthetic unit-test tokens (never real credentials)
const SYNTHETIC_ANTHROPIC_KEY = 'unit_' + 'anthropic_byok_token_001';
const SYNTHETIC_GEMINI_KEY = 'unit_' + 'gemini_byok_token_001';

function assertNoSecretInBodyOrUrl(entry, secret) {
  assert.equal(entry.url.includes(secret), false, `Secret leaked into URL: ${entry.url}`);
  assert.equal(entry.rawBody.includes(secret), false, `Secret leaked into body: ${entry.rawBody}`);
}

try {
  const pubClient = new DexmondUnifiedClient({ baseUrl });
  const client = new DexmondUnifiedClient({
    apiKey: 'dxk_test_claude_gemini_v39',
    baseUrl,
    maxRetries: 0,
  });

  // 1. Version bump verification on mcpInitialize default clientInfo
  const initRes = await pubClient.mcpInitialize();
  assert.equal(initRes.echoClientInfo.version, '3.11.0');

  // 2. Public Anthropic discovery endpoints (work without API key)
  const aCaps = await pubClient.anthropicCapabilities();
  assert.equal(aCaps.method, 'GET');
  assert.equal(aCaps.url, '/v1/anthropic/capabilities');

  const aModels = await pubClient.anthropicModels();
  assert.equal(aModels.method, 'GET');
  assert.equal(aModels.url, '/v1/anthropic/models');

  const aHealth = await pubClient.anthropicHealth();
  assert.equal(aHealth.method, 'GET');
  assert.equal(aHealth.url, '/v1/anthropic/health');

  // 3. Anthropic Messages (sync, BYOK header, signReceipt, idempotencyKey, confirmAction)
  const msgRes = await client.anthropicMessages(
    {
      model: 'claude-sonnet-4-6',
      max_tokens: 256,
      messages: [{ role: 'user', content: 'Hello Claude' }],
      transfer_consent: ['anthropic'],
    },
    {
      anthropicKey: SYNTHETIC_ANTHROPIC_KEY,
      signReceipt: true,
      confirmAction: true,
      idempotencyKey: 'idem-claude-1',
      extraHeaders: { 'X-Trace-Tag': 'unit-claude' },
    }
  );
  assert.equal(msgRes.method, 'POST');
  assert.equal(msgRes.url, '/v1/anthropic/messages');
  assert.equal(msgRes.body.sign_receipt, true);
  assert.equal(received.at(-1).headers['x-anthropic-key'], SYNTHETIC_ANTHROPIC_KEY);
  assert.equal(received.at(-1).headers['x-dexmond-confirm-action'], 'true');
  assert.equal(received.at(-1).headers['idempotency-key'], 'idem-claude-1');
  assert.equal(received.at(-1).headers['x-trace-tag'], 'unit-claude');
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_ANTHROPIC_KEY);

  // dryRun MUST omit X-Anthropic-Key header
  await client.anthropicMessages(
    { model: 'claude-sonnet-4-6', prompt: 'dry run', transfer_consent: ['anthropic'] },
    { anthropicKey: SYNTHETIC_ANTHROPIC_KEY, dryRun: true }
  );
  assert.equal(received.at(-1).headers['x-anthropic-key'], undefined);
  assert.equal(received.at(-1).body.dry_run, true);
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_ANTHROPIC_KEY);

  // 4. Anthropic SSE streaming
  const aEvents = [];
  for await (const ev of client.anthropicMessagesStream(
    { model: 'claude-sonnet-4-6', max_tokens: 128, prompt: 'stream me', transfer_consent: ['anthropic'] },
    { anthropicKey: SYNTHETIC_ANTHROPIC_KEY, signReceipt: true }
  )) {
    aEvents.push(ev);
  }
  assert.equal(aEvents.length, 3);
  assert.equal(aEvents.filter((e) => e.type === 'content_block_delta').map((e) => e.delta.text).join(''), 'Bonjour Claude');
  assert.equal(aEvents.at(-1).type, 'message_stop');
  assert.equal(received.at(-1).url, '/v1/anthropic/messages');
  assert.equal(received.at(-1).body.stream, true);
  assert.equal(received.at(-1).body.sign_receipt, true);
  assert.equal(received.at(-1).headers['x-anthropic-key'], SYNTHETIC_ANTHROPIC_KEY);
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_ANTHROPIC_KEY);

  // Anthropic stream error handling
  await assert.rejects(async () => {
    for await (const _ of client.anthropicMessagesStream({ force_error: true }, { anthropicKey: SYNTHETIC_ANTHROPIC_KEY })) {
      // throws before yielding
    }
  }, (err) => err instanceof DexmondError && err.status === 402 && err.code === 'QUOTA_EXCEEDED');

  // 5. Anthropic Count Tokens (I-28)
  const countRes = await client.anthropicCountTokens(
    { model: 'claude-sonnet-4-6', prompt: 'count these tokens', transfer_consent: ['anthropic'] },
    { anthropicKey: SYNTHETIC_ANTHROPIC_KEY, signReceipt: true, idempotencyKey: 'idem-claude-tok' }
  );
  assert.equal(countRes.method, 'POST');
  assert.equal(countRes.url, '/v1/anthropic/messages/count_tokens');
  assert.equal(countRes.body.sign_receipt, true);
  assert.equal(received.at(-1).headers['x-anthropic-key'], SYNTHETIC_ANTHROPIC_KEY);
  assert.equal(received.at(-1).headers['idempotency-key'], 'idem-claude-tok');
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_ANTHROPIC_KEY);

  // dryRun omits key on countTokens too
  await client.anthropicCountTokens(
    { model: 'claude-sonnet-4-6', prompt: 'dry count', transfer_consent: ['anthropic'] },
    { anthropicKey: SYNTHETIC_ANTHROPIC_KEY, dryRun: true }
  );
  assert.equal(received.at(-1).headers['x-anthropic-key'], undefined);
  assert.equal(received.at(-1).body.dry_run, true);
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_ANTHROPIC_KEY);

  // 6. Public Google Gemini discovery endpoints (work without API key)
  const gCaps = await pubClient.geminiCapabilities();
  assert.equal(gCaps.method, 'GET');
  assert.equal(gCaps.url, '/v1/gemini/capabilities');

  const gModels = await pubClient.geminiModels();
  assert.equal(gModels.method, 'GET');
  assert.equal(gModels.url, '/v1/gemini/models');

  const gHealth = await pubClient.geminiHealth();
  assert.equal(gHealth.method, 'GET');
  assert.equal(gHealth.url, '/v1/gemini/health');

  // 7. Gemini GenerateContent (sync, BYOK header, signReceipt, idempotencyKey, confirmAction)
  const genRes = await client.geminiGenerate(
    { model: 'gemini-2.5-flash', prompt: 'Hello Gemini', transfer_consent: ['gemini'] },
    {
      geminiKey: SYNTHETIC_GEMINI_KEY,
      signReceipt: true,
      confirmAction: true,
      idempotencyKey: 'idem-gemini-1',
      extraHeaders: { 'X-Trace-Tag': 'unit-gemini' },
    }
  );
  assert.equal(genRes.method, 'POST');
  assert.equal(genRes.url, '/v1/gemini/generate');
  assert.equal(genRes.body.sign_receipt, true);
  assert.equal(received.at(-1).headers['x-gemini-key'], SYNTHETIC_GEMINI_KEY);
  assert.equal(received.at(-1).headers['x-dexmond-confirm-action'], 'true');
  assert.equal(received.at(-1).headers['idempotency-key'], 'idem-gemini-1');
  assert.equal(received.at(-1).headers['x-trace-tag'], 'unit-gemini');
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_GEMINI_KEY);

  // dryRun MUST omit X-Gemini-Key header
  await client.geminiGenerate(
    { model: 'gemini-2.5-flash', prompt: 'dry run', transfer_consent: ['gemini'] },
    { geminiKey: SYNTHETIC_GEMINI_KEY, dryRun: true }
  );
  assert.equal(received.at(-1).headers['x-gemini-key'], undefined);
  assert.equal(received.at(-1).body.dry_run, true);
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_GEMINI_KEY);

  // 8. Gemini SSE streaming
  const gEvents = [];
  for await (const ev of client.geminiGenerateStream(
    { model: 'gemini-2.5-flash', prompt: 'stream gemini', transfer_consent: ['gemini'] },
    { geminiKey: SYNTHETIC_GEMINI_KEY, signReceipt: true }
  )) {
    gEvents.push(ev);
  }
  assert.equal(gEvents.length, 2);
  assert.equal(gEvents.map((e) => e.candidates[0].content.parts[0].text).join(''), 'Hello Gemini');
  assert.equal(received.at(-1).url, '/v1/gemini/generate');
  assert.equal(received.at(-1).body.stream, true);
  assert.equal(received.at(-1).body.sign_receipt, true);
  assert.equal(received.at(-1).headers['x-gemini-key'], SYNTHETIC_GEMINI_KEY);
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_GEMINI_KEY);

  // Gemini stream error handling
  await assert.rejects(async () => {
    for await (const _ of client.geminiGenerateStream({ force_error: true }, { geminiKey: SYNTHETIC_GEMINI_KEY })) {
      // throws before yielding
    }
  }, (err) => err instanceof DexmondError && err.status === 400 && err.code === 'TRANSFER_CONSENT_REQUIRED');

  // 9. Gemini Embeddings (single & batch, I-30)
  const embRes = await client.geminiEmbeddings(
    { model: 'gemini-embedding-001', texts: ['a', 'b'], transfer_consent: ['gemini'] },
    { geminiKey: SYNTHETIC_GEMINI_KEY, signReceipt: true, idempotencyKey: 'idem-gemini-emb' }
  );
  assert.equal(embRes.method, 'POST');
  assert.equal(embRes.url, '/v1/gemini/embeddings');
  assert.equal(embRes.body.sign_receipt, true);
  assert.equal(received.at(-1).headers['x-gemini-key'], SYNTHETIC_GEMINI_KEY);
  assert.equal(received.at(-1).headers['idempotency-key'], 'idem-gemini-emb');
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_GEMINI_KEY);

  // dryRun omits key on embeddings
  await client.geminiEmbeddings(
    { model: 'gemini-embedding-001', text: 'dry', transfer_consent: ['gemini'] },
    { geminiKey: SYNTHETIC_GEMINI_KEY, dryRun: true }
  );
  assert.equal(received.at(-1).headers['x-gemini-key'], undefined);
  assert.equal(received.at(-1).body.dry_run, true);
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_GEMINI_KEY);

  // 10. Sync HTTP 401 error propagation
  await assert.rejects(
    () => client.anthropicMessages({ force_401: true }),
    (err) => err instanceof DexmondError && err.status === 401 && err.code === 'MISSING_PROVIDER_KEY'
  );
  await assert.rejects(
    () => client.geminiGenerate({ force_401: true }),
    (err) => err instanceof DexmondError && err.status === 401 && err.code === 'MISSING_PROVIDER_KEY'
  );

  // 11. Adversarial CRLF / control-char header injection MUST fail BEFORE hitting network
  const countBeforeBad = received.length;
  await assert.rejects(
    () => client.anthropicMessages({ prompt: 'hi' }, { anthropicKey: 'bad\r\nX-Injected: 1' }),
    (err) => err instanceof DexmondError && err.code === 'INVALID_HEADER'
  );
  await assert.rejects(
    () => client.anthropicCountTokens({ prompt: 'hi' }, { anthropicKey: 'bad\nkey' }),
    (err) => err instanceof DexmondError && err.code === 'INVALID_HEADER'
  );
  await assert.rejects(async () => {
    for await (const _ of client.anthropicMessagesStream({ prompt: 'hi' }, { anthropicKey: 'bad\rkey' })) {
      // never reached
    }
  }, (err) => err instanceof DexmondError && err.code === 'INVALID_HEADER');
  await assert.rejects(
    () => client.geminiGenerate({ prompt: 'hi' }, { geminiKey: 'bad\r\nX-Injected: 1' }),
    (err) => err instanceof DexmondError && err.code === 'INVALID_HEADER'
  );
  await assert.rejects(
    () => client.geminiEmbeddings({ text: 'hi' }, { geminiKey: 'bad\x00key' }),
    (err) => err instanceof DexmondError && err.code === 'INVALID_HEADER'
  );
  await assert.rejects(async () => {
    for await (const _ of client.geminiGenerateStream({ prompt: 'hi' }, { geminiKey: 'bad\nkey' })) {
      // never reached
    }
  }, (err) => err instanceof DexmondError && err.code === 'INVALID_HEADER');
  assert.equal(received.length, countBeforeBad, 'CRLF-rejected requests must never hit the network');

  console.log('JS UNIFIED CLAUDE & GEMINI v3.9.0 TESTS PASS: 12 Anthropic Claude + Google Gemini methods, BYOK header isolation, SSE streaming & CRLF guards verified');
} finally {
  await new Promise((resolve) => server.close(resolve));
}

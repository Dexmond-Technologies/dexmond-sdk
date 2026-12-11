#!/usr/bin/env node
import assert from 'node:assert/strict';
import http from 'node:http';
import { DexmondUnifiedClient } from '../packages/sdk/unified.mjs';

const received = [];
const server = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
    received.push({
      method: req.method,
      url: req.url,
      headers: req.headers,
      body,
    });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      ok: true,
      provider: body.provider,
      model: body.model,
      dry_run: body.dry_run,
      received_upstream_header: Boolean(req.headers['x-upstream-api-key']),
    }));
  });
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const { port } = server.address();
const baseUrl = `http://127.0.0.1:${port}`;

try {
  const client = new DexmondUnifiedClient({
    apiKey: 'dxk_test_proxy_helper_unit',
    baseUrl,
  });

  // 1. previewPiiRedaction forces dry_run=true and NEVER sends X-Upstream-Api-Key
  const prev = await client.previewPiiRedaction({
    messages: [{ role: 'user', content: 'IBAN DE89370400440532013000' }],
  });
  assert.equal(prev.dry_run, true);
  assert.equal(prev.received_upstream_header, false);
  assert.equal(received.at(-1).body.block_secrets, true);

  // 2. proxyOpenAI / proxyAnthropic / proxyGemini forward provider, default models & BYOK header
  const syntheticUpstream = 'unit_' + 'byok_token_01';
  const rOpen = await client.proxyOpenAI({
    messages: [{ role: 'user', content: 'hi' }],
    upstreamApiKey: syntheticUpstream,
  });
  assert.equal(rOpen.provider, 'openai');
  assert.equal(rOpen.model, 'gpt-4o-mini');
  assert.equal(rOpen.received_upstream_header, true);

  const rAnth = await client.proxyAnthropic({
    messages: [{ role: 'user', content: 'hi' }],
    upstreamApiKey: syntheticUpstream,
  });
  assert.equal(rAnth.provider, 'anthropic');
  assert.equal(rAnth.model, 'claude-3-5-sonnet-latest');

  const rGem = await client.proxyGemini({
    messages: [{ role: 'user', content: 'hi' }],
    upstreamApiKey: syntheticUpstream,
  });
  assert.equal(rGem.provider, 'gemini');
  assert.equal(rGem.model, 'gemini-2.5-flash');

  // 3. Adversarial client-side validation blocks CRLF injection, unknown providers & empty messages
  const countBefore = received.length;
  await assert.rejects(
    () => client.proxyChatCompletions({ provider: 'evil-upstream', model: 'm', messages: [{ role: 'user', content: 'x' }] }),
    /Unsupported EU PII proxy provider/
  );
  await assert.rejects(
    () => client.proxyOpenAI({ model: 'gpt-4o\r\nX-Injected: 1', messages: [{ role: 'user', content: 'x' }], upstreamApiKey: syntheticUpstream }),
    /Invalid model identifier/
  );
  await assert.rejects(
    () => client.proxyOpenAI({ messages: [{ role: 'user', content: 'x' }], upstreamApiKey: 'bad\r\nheader' }),
    /Invalid X-Upstream-Api-Key/
  );
  await assert.rejects(
    () => client.proxyOpenAI({ messages: [], upstreamApiKey: syntheticUpstream }),
    /non-empty messages/
  );
  assert.equal(received.length, countBefore, 'Rejected requests must never hit the network');

  console.log('JS UNIFIED EU PII PROXY HELPERS PASS: previewPiiRedaction + OpenAI/Anthropic/Gemini + CRLF/provider validation verified');
} finally {
  await new Promise((resolve) => server.close(resolve));
}

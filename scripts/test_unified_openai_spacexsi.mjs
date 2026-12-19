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

    if (req.url === '/v1/openai/responses/resp_err_403' && req.method === 'DELETE' && req.headers['x-dexmond-confirm-action'] !== 'true') {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        error: 'HUMAN_APPROVAL_REQUIRED',
        message: 'Supply header X-Dexmond-Confirm-Action: true',
      }));
      return;
    }

    if ((req.url === '/v1/openai/responses' || req.url === '/v1/shield/responses') && body?.stream === true) {
      if (body?.force_error === true) {
        res.writeHead(402, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'QUOTA_EXCEEDED', message: 'No credits left' }));
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache',
      });
      // Deliberately split JSON across chunk boundaries & include event + keepalive comment lines
      res.write(': keepalive\n');
      res.write('event: response.output_text.delta\n');
      res.write('data: {"type":"response.output_text.delta","del');
      res.write('ta":"Hello "}\n\n');
      res.write('data: {"type":"response.output_text.delta","delta":"world"}\n\n');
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
      service_id: body?.service_id || null,
      body,
    }));
  });
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const { port } = server.address();
const baseUrl = `http://127.0.0.1:${port}`;

const SYNTHETIC_OPENAI_KEY = 'unit_' + 'openai_byok_token_001';
const SYNTHETIC_XAI_KEY = 'unit_' + 'xai_byok_token_001';

function assertNoSecretInBodyOrUrl(entry, secret) {
  assert.equal(entry.url.includes(secret), false, `Secret leaked into URL: ${entry.url}`);
  assert.equal(entry.rawBody.includes(secret), false, `Secret leaked into body: ${entry.rawBody}`);
}

try {
  const pubClient = new DexmondUnifiedClient({ baseUrl });
  const client = new DexmondUnifiedClient({
    apiKey: 'dxk_test_openai_spacexsi_v38',
    baseUrl,
    maxRetries: 0,
  });

  // 1. Version bump check on mcpInitialize default clientInfo
  const initRes = await pubClient.mcpInitialize();
  assert.equal(initRes.echoClientInfo.version, '3.11.0');

  // 2. Public OpenAI discovery & health endpoints (work without API key)
  const caps = await pubClient.openaiCapabilities();
  assert.equal(caps.method, 'GET');
  assert.equal(caps.url, '/v1/openai/capabilities');

  const modelsPub = await pubClient.openaiModels({ dataRegion: 'eu' });
  assert.equal(modelsPub.method, 'GET');
  assert.equal(modelsPub.url, '/v1/openai/models?data_region=eu');

  const healthPub = await pubClient.openaiHealth();
  assert.equal(healthPub.method, 'GET');
  assert.equal(healthPub.url, '/v1/openai/health');

  // Authenticated live probes
  const modelsLive = await client.openaiModels({ live: true, dataRegion: 'global', openaiKey: SYNTHETIC_OPENAI_KEY });
  assert.equal(modelsLive.url, '/v1/openai/models?live=true&data_region=global');
  assert.equal(received.at(-1).headers['x-openai-key'], SYNTHETIC_OPENAI_KEY);
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_OPENAI_KEY);

  const healthLive = await client.openaiHealth({ live: true, openaiKey: SYNTHETIC_OPENAI_KEY });
  assert.equal(healthLive.url, '/v1/openai/health?live=true');
  assert.equal(received.at(-1).headers['x-openai-key'], SYNTHETIC_OPENAI_KEY);
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_OPENAI_KEY);

  // 3. OpenAI Responses (sync, dry_run, get, cancel, delete, shield)
  const respSync = await client.openaiResponses(
    { model: 'gpt-5.4-mini', input: 'Hello', transfer_consent: ['openai'] },
    {
      openaiKey: SYNTHETIC_OPENAI_KEY,
      openaiProject: 'proj_eu_1',
      openaiOrganization: 'org_eu_1',
      confirmAction: true,
      signReceipt: true,
      idempotencyKey: 'idem-oai-1',
    }
  );
  assert.equal(respSync.method, 'POST');
  assert.equal(respSync.url, '/v1/openai/responses');
  assert.equal(respSync.body.sign_receipt, true);
  const lastResp = received.at(-1);
  assert.equal(lastResp.headers['x-openai-key'], SYNTHETIC_OPENAI_KEY);
  assert.equal(lastResp.headers['x-openai-project'], 'proj_eu_1');
  assert.equal(lastResp.headers['x-openai-organization'], 'org_eu_1');
  assert.equal(lastResp.headers['x-dexmond-confirm-action'], 'true');
  assert.equal(lastResp.headers['idempotency-key'], 'idem-oai-1');
  assertNoSecretInBodyOrUrl(lastResp, SYNTHETIC_OPENAI_KEY);

  // dryRun MUST omit BYOK key header
  await client.openaiResponses(
    { model: 'gpt-5.4-mini', input: 'dry run test', transfer_consent: ['openai'] },
    { openaiKey: SYNTHETIC_OPENAI_KEY, dryRun: true }
  );
  assert.equal(received.at(-1).headers['x-openai-key'], undefined);
  assert.equal(received.at(-1).body.dry_run, true);
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_OPENAI_KEY);

  const respGet = await client.openaiGetResponse('resp_abc_123', { openaiKey: SYNTHETIC_OPENAI_KEY });
  assert.equal(respGet.method, 'GET');
  assert.equal(respGet.url, '/v1/openai/responses/resp_abc_123');
  assert.equal(received.at(-1).headers['x-openai-key'], SYNTHETIC_OPENAI_KEY);

  const respCancel = await client.openaiCancelResponse('resp_abc_123', { openaiKey: SYNTHETIC_OPENAI_KEY });
  assert.equal(respCancel.method, 'POST');
  assert.equal(respCancel.url, '/v1/openai/responses/resp_abc_123/cancel');
  assert.equal(received.at(-1).headers['x-openai-key'], SYNTHETIC_OPENAI_KEY);

  const respDel = await client.openaiDeleteResponse('resp_abc_123', { openaiKey: SYNTHETIC_OPENAI_KEY, confirmAction: true });
  assert.equal(respDel.method, 'DELETE');
  assert.equal(respDel.url, '/v1/openai/responses/resp_abc_123');
  assert.equal(received.at(-1).headers['x-dexmond-confirm-action'], 'true');

  // Error handling: missing confirmAction triggers 403 DexmondError
  await assert.rejects(
    () => client.openaiDeleteResponse('resp_err_403', { openaiKey: SYNTHETIC_OPENAI_KEY }),
    (err) => err instanceof DexmondError && err.status === 403 && err.code === 'HUMAN_APPROVAL_REQUIRED'
  );

  // Shield responses sync
  const shieldRes = await client.shieldResponses(
    { model: 'gpt-5.4-mini', input: 'IBAN IE29AIBK93115212345678', transfer_consent: ['openai'] },
    { openaiKey: SYNTHETIC_OPENAI_KEY, signReceipt: true }
  );
  assert.equal(shieldRes.method, 'POST');
  assert.equal(shieldRes.url, '/v1/shield/responses');
  assert.equal(received.at(-1).headers['x-openai-key'], SYNTHETIC_OPENAI_KEY);
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_OPENAI_KEY);

  // 4. SSE Streaming: openaiResponsesStream & shieldResponsesStream
  const oaiChunks = [];
  for await (const ev of client.openaiResponsesStream(
    { model: 'gpt-5.4-mini', input: 'stream me', transfer_consent: ['openai'] },
    { openaiKey: SYNTHETIC_OPENAI_KEY }
  )) {
    oaiChunks.push(ev);
  }
  assert.equal(oaiChunks.length, 2);
  assert.equal(oaiChunks.map((e) => e.delta).join(''), 'Hello world');
  assert.equal(received.at(-1).url, '/v1/openai/responses');
  assert.equal(received.at(-1).body.stream, true);
  assert.equal(received.at(-1).headers['x-openai-key'], SYNTHETIC_OPENAI_KEY);
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_OPENAI_KEY);

  const shieldChunks = [];
  for await (const ev of client.shieldResponsesStream(
    { model: 'gpt-5.4-mini', input: 'shield stream', transfer_consent: ['openai'] },
    { openaiKey: SYNTHETIC_OPENAI_KEY, confirmAction: true }
  )) {
    shieldChunks.push(ev);
  }
  assert.equal(shieldChunks.length, 2);
  assert.equal(shieldChunks.map((e) => e.delta).join(''), 'Hello world');
  assert.equal(received.at(-1).url, '/v1/shield/responses');
  assert.equal(received.at(-1).headers['x-dexmond-confirm-action'], 'true');

  // Stream HTTP error handling
  await assert.rejects(async () => {
    for await (const _ of client.openaiResponsesStream({ force_error: true }, { openaiKey: SYNTHETIC_OPENAI_KEY })) {
      // should throw before yielding
    }
  }, (err) => err instanceof DexmondError && err.status === 402 && err.code === 'QUOTA_EXCEEDED');

  // 5. Images, Audio, Realtime, Embeddings, Moderations
  const openAiEndpoints = [
    ['openaiGenerateImage', '/v1/openai/images/generations', { prompt: 'logo', transfer_consent: ['openai'] }],
    ['openaiEditImage', '/v1/openai/images/edits', { prompt: 'recolor', image_b64: 'AA==', transfer_consent: ['openai'] }],
    ['openaiTranscribeAudio', '/v1/openai/audio/transcriptions', { audio_b64: 'AA==', transfer_consent: ['openai'] }],
    ['openaiTranslateAudio', '/v1/openai/audio/translations', { audio_b64: 'AA==', transfer_consent: ['openai'] }],
    ['openaiSpeakAudio', '/v1/openai/audio/speech', { input: 'hello', voice: 'alloy', transfer_consent: ['openai'] }],
    ['openaiRealtimeSession', '/v1/openai/realtime/sessions', { model: 'gpt-realtime-2.1', transfer_consent: ['openai'] }],
    ['openaiEmbeddings', '/v1/openai/embeddings', { input: 'vectorize me', transfer_consent: ['openai'] }],
    ['openaiModerations', '/v1/openai/moderations', { input: 'check safety', transfer_consent: ['openai'] }],
  ];
  for (const [fnName, expectedPath, payload] of openAiEndpoints) {
    const out = await client[fnName](payload, { openaiKey: SYNTHETIC_OPENAI_KEY, signReceipt: true });
    assert.equal(out.method, 'POST', `${fnName} method`);
    assert.equal(out.url, expectedPath, `${fnName} path`);
    assert.equal(received.at(-1).headers['x-openai-key'], SYNTHETIC_OPENAI_KEY, `${fnName} header`);
    assert.equal(received.at(-1).body.sign_receipt, true, `${fnName} sign_receipt`);
    assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_OPENAI_KEY);
  }

  // 6. openaiData across resources + path traversal & protocol rejection
  const filesList = await client.openaiData('files', {
    method: 'GET',
    query: { purpose: 'assistants' },
    openaiKey: SYNTHETIC_OPENAI_KEY,
  });
  assert.equal(filesList.method, 'GET');
  assert.equal(filesList.url, '/v1/openai/files?purpose=assistants');
  assert.equal(received.at(-1).rawBody, '');

  const vsSearch = await client.openaiData('/vector-stores/vs_123/search', {
    method: 'POST',
    body: { query: 'compliance', transfer_consent: ['openai'] },
    openaiKey: SYNTHETIC_OPENAI_KEY,
    signReceipt: true,
  });
  assert.equal(vsSearch.method, 'POST');
  assert.equal(vsSearch.url, '/v1/openai/vector-stores/vs_123/search');
  assert.equal(vsSearch.body.sign_receipt, true);
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_OPENAI_KEY);

  const fileDel = await client.openaiData('files/file_999', {
    method: 'DELETE',
    openaiKey: SYNTHETIC_OPENAI_KEY,
    confirmAction: true,
  });
  assert.equal(fileDel.method, 'DELETE');
  assert.equal(fileDel.url, '/v1/openai/files/file_999');
  assert.equal(received.at(-1).headers['x-dexmond-confirm-action'], 'true');

  for (const dataPath of ['batches', 'fine-tuning/jobs', 'evals', 'containers', 'conversations']) {
    const r = await client.openaiData(dataPath, { method: 'GET', openaiKey: SYNTHETIC_OPENAI_KEY });
    assert.equal(r.url, `/v1/openai/${dataPath}`);
  }

  // Adversarial validation tests (MUST NEVER hit network)
  const countBeforeBad = received.length;
  const badPaths = [
    '',
    '../billing/usage',
    'files/../../secret',
    'https://evil.example/files',
    'http://127.0.0.1/files',
    '//evil.example/files',
    'files/%2e%2e/secret',
    'files\\secret',
    'files/a\r\nb',
    'unknown-resource/123',
  ];
  for (const bad of badPaths) {
    await assert.rejects(
      () => client.openaiData(bad, { openaiKey: SYNTHETIC_OPENAI_KEY }),
      (err) => err instanceof DexmondError && err.code === 'INVALID_RESOURCE_PATH',
      `Expected INVALID_RESOURCE_PATH for ${JSON.stringify(bad)}`
    );
  }
  await assert.rejects(
    () => client.openaiData('files', { method: 'PUT' }),
    (err) => err instanceof DexmondError && err.code === 'INVALID_METHOD'
  );
  await assert.rejects(
    () => client.openaiGetResponse('../secret'),
    (err) => err instanceof DexmondError && err.code === 'INVALID_PATH_PARAM'
  );
  await assert.rejects(
    () => client.openaiResponses({ input: 'hi' }, { openaiKey: 'bad\r\nX-Injected: 1' }),
    (err) => err instanceof DexmondError && err.code === 'INVALID_HEADER'
  );
  await assert.rejects(
    () => client.spacexsiText({ prompt: 'hi', transfer_consent: ['grok'] }, { xaiKey: 'bad\nkey' }),
    (err) => err instanceof DexmondError && err.code === 'INVALID_HEADER'
  );
  assert.equal(received.length, countBeforeBad, 'Rejected requests must never hit the network');

  // 7. All 10 SpaceXSI BYOK services (I-11..I-20)
  const spacexsiCases = [
    ['spacexsiText', 'I-11', { prompt: 'hello', transfer_consent: ['grok'] }],
    ['spacexsiXSearch', 'I-12', { prompt: 'latest launches', transfer_consent: ['grok'] }],
    ['spacexsiImage', 'I-13', { operation: 'generate', prompt: 'rocket', transfer_consent: ['grok'] }],
    ['spacexsiVideo', 'I-14', { operation: 'start', prompt: 'orbit', transfer_consent: ['grok'] }],
    ['spacexsiStt', 'I-15', { url: 'https://example.com/a.mp3', transfer_consent: ['grok'] }],
    ['spacexsiTts', 'I-16', { operation: 'speak', text: 'hello', transfer_consent: ['grok'] }],
    ['spacexsiRealtime', 'I-17', { voice: 'eve', transfer_consent: ['grok'] }],
    ['spacexsiSttStream', 'I-18', { encoding: 'pcm', sample_rate: 16000, transfer_consent: ['grok'] }],
    ['spacexsiCode', 'I-19', { prompt: 'compute 2+2', transfer_consent: ['grok'] }],
    ['spacexsiCollections', 'I-20', { prompt: 'find doc', file_search: { collection_ids: ['col_1'] }, transfer_consent: ['grok'] }],
  ];
  for (const [fnName, expectedId, params] of spacexsiCases) {
    const out = await client[fnName](params, {
      xaiKey: SYNTHETIC_XAI_KEY,
      signReceipt: true,
      idempotencyKey: `idem-${expectedId}`,
    });
    assert.equal(out.method, 'POST', `${fnName} method`);
    assert.equal(out.url, '/v1/execute', `${fnName} url`);
    assert.equal(out.service_id, expectedId, `${fnName} service_id`);
    assert.equal(out.body.sign_receipt, true, `${fnName} sign_receipt`);
    const entry = received.at(-1);
    assert.equal(entry.headers['x-xai-key'], SYNTHETIC_XAI_KEY, `${fnName} X-XAI-Key header`);
    assert.equal(entry.headers['idempotency-key'], `idem-${expectedId}`, `${fnName} idempotency key`);
    assertNoSecretInBodyOrUrl(entry, SYNTHETIC_XAI_KEY);
  }

  // SpaceXSI alternative upstreamApiKey header + confirmAction + dryRun key omission + execute extraHeaders
  await client.spacexsiText(
    { prompt: 'alt header', transfer_consent: ['grok'] },
    { upstreamApiKey: SYNTHETIC_XAI_KEY, confirmAction: true }
  );
  assert.equal(received.at(-1).headers['x-upstream-api-key'], SYNTHETIC_XAI_KEY);
  assert.equal(received.at(-1).headers['x-dexmond-confirm-action'], 'true');
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_XAI_KEY);

  await client.spacexsiText(
    { prompt: 'dry run', transfer_consent: ['grok'] },
    { xaiKey: SYNTHETIC_XAI_KEY, dryRun: true }
  );
  assert.equal(received.at(-1).headers['x-xai-key'], undefined);
  assert.equal(received.at(-1).body.dry_run, true);
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_XAI_KEY);

  await client.execute('I-11', { prompt: 'raw execute', transfer_consent: ['grok'] }, {
    extraHeaders: { 'X-XAI-Key': SYNTHETIC_XAI_KEY },
    confirmAction: true,
    confirmCall: 'rpc-42:dexmond_openai_data',
  });
  assert.equal(received.at(-1).headers['x-xai-key'], SYNTHETIC_XAI_KEY);
  assert.equal(received.at(-1).headers['x-dexmond-confirm-action'], 'true');
  assert.equal(received.at(-1).headers['x-dexmond-confirm-call'], 'rpc-42:dexmond_openai_data');
  assertNoSecretInBodyOrUrl(received.at(-1), SYNTHETIC_XAI_KEY);

  // Verify mcp-server schema pruned absent live OpenAI model IDs & removed LLM confirm_action promotion
  const mcpSrc = await import('node:fs').then((fs) =>
    fs.readFileSync(new URL('../packages/mcp-server/index.mjs', import.meta.url), 'utf8')
  );
  for (const absentId of ['"o4-mini"', '"o3-mini"', '"gpt-image-1-mini"', '"text-moderation-latest"']) {
    assert.ok(!mcpSrc.includes(absentId), `Absent OpenAI model ID ${absentId} must not be in mcp-server schema`);
  }
  assert.ok(mcpSrc.includes('"gpt-image-2.6-sunburst"'), 'Live verified gpt-image-2.6-sunburst should be present');
  assert.ok(!mcpSrc.includes("if (args?.confirm_action === true)"), 'Untrusted args.confirm_action must not be promoted to X-Dexmond-Confirm-Action');

  console.log('JS UNIFIED OPENAI & SPACEXSI TESTS PASS: OpenAI methods + SpaceXSI BYOK + SSE + live model alignment + r-00 F3 confirmCall verified');
} finally {
  await new Promise((resolve) => server.close(resolve));
}

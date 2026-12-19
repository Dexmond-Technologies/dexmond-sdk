#!/usr/bin/env node
/**
 * Adversarial & Happy-Path Test Suite for Google Cloud Ecosystem M4 Connectors
 * Covers: @dexmond/sdk (Unified + DexmondClient), CLI (`dexmond`), and `@dexmond/mcp-server`.
 * Includes full regression coverage for red-team findings A2-C1, A2-C2, A2-H1..H4, A2-M1..M2.
 * 100% offline loopback mock — zero live network calls, zero real credentials.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  DexmondClient,
  DexmondError,
  DexmondUnifiedClient,
  GOOGLE_VERTEX_EU_LOCATIONS,
  resolvePinnedUrl,
  validateSafeBaseUrl,
} from '../packages/sdk/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_BIN = path.join(ROOT, 'packages', 'sdk', 'bin', 'dexmond.mjs');
const MCP_BIN = path.join(ROOT, 'packages', 'mcp-server', 'index.mjs');

// Synthetic non-production unit test tokens (assembled so secret scanners never false-positive)
const SYNTHETIC_API_KEY = 'dx_live_' + 'm4googletestsynthetic012345';
const SYNTHETIC_DXM_KEY = 'dxm_live_' + 'm4merchantSynthetic987654';
const SYNTHETIC_VERTEX_TOKEN = 'ya29.' + 'unit_test_short_lived_wif_token_99887766';
const SYNTHETIC_AQ_TOKEN = 'AQ.' + 'Ab8RN6UnitTestSyntheticToken12345';
const SYNTHETIC_AIZA_KEY = 'AIza' + 'SyUnitTestFakeGoogleKey0123456789';
const SYNTHETIC_JWT = [
  Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url'),
  Buffer.from(JSON.stringify({ sub: 'unit-test-sa', iss: 'https://accounts.google.com' })).toString('base64url'),
  'unitTestSignatureSegment0123456789',
].join('.');
const SYNTHETIC_PEM = [
  '-----BEGIN PRIVATE KEY-----',
  'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQUnitTestOnly',
  '-----END PRIVATE KEY-----',
].join('\n');
const SYNTHETIC_SA_B64 = Buffer.from(
  JSON.stringify({ type: 'service_account', project_id: 'evil-proj', private_key: SYNTHETIC_PEM }),
  'utf8'
).toString('base64');

function runCli(args, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_BIN, ...args], {
      cwd: ROOT,
      env: { ...process.env, DEXMOND_API_KEY: '', ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => { stdout += c.toString('utf8'); });
    child.stderr.on('data', (c) => { stderr += c.toString('utf8'); });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`CLI timed out for args=${JSON.stringify(args)}`));
    }, 10000);
    child.on('error', (err) => { clearTimeout(timer); reject(err); });
    child.on('close', (status) => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
  });
}

function runMcpSession(env, messages, rawLines = []) {
  return new Promise((resolve, reject) => {
    const proc = spawn(process.execPath, [MCP_BIN], {
      cwd: ROOT,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, ...env },
    });
    const responses = new Map();
    let buf = '';
    let stderr = '';
    proc.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
    proc.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      let nl;
      while ((nl = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        const msg = JSON.parse(line);
        if (msg.id != null) responses.set(msg.id, msg);
      }
    });
    const timer = setTimeout(() => {
      proc.kill('SIGKILL');
      reject(new Error(`MCP stdio session timed out. stderr=${stderr}`));
    }, 10000);
    proc.stdin.on('error', () => {});
    proc.on('close', (code) => {
      clearTimeout(timer);
      responses._exitCode = code;
      responses._stderr = stderr;
      resolve(responses);
    });
    for (const m of messages) {
      proc.stdin.write(JSON.stringify(m) + '\n');
    }
    for (const raw of rawLines) {
      proc.stdin.write(raw + '\n');
    }
    proc.stdin.end();
  });
}

const captured = [];
let forceLeakError = false;
let leakErrorSecret = '';
let forceRedirectTarget = '';

const mockServer = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const rawBody = Buffer.concat(chunks).toString('utf8');
    let body = null;
    if (rawBody) {
      try { body = JSON.parse(rawBody); } catch { body = rawBody; }
    }
    captured.push({
      method: req.method,
      url: req.url,
      headers: { ...req.headers },
      rawBody,
      body,
    });

    if (forceRedirectTarget) {
      res.writeHead(302, { Location: forceRedirectTarget });
      res.end();
      return;
    }

    if (forceLeakError) {
      const leakMsg = [
        `Upstream failed with X-Vertex-Access-Token=${SYNTHETIC_VERTEX_TOKEN}`,
        `key=${SYNTHETIC_API_KEY}`,
        `dxm=${SYNTHETIC_DXM_KEY}`,
        `aq=${SYNTHETIC_AQ_TOKEN}`,
        `aiza=${SYNTHETIC_AIZA_KEY}`,
        `jwt=${SYNTHETIC_JWT}`,
        `extra=${leakErrorSecret}`,
        SYNTHETIC_PEM,
      ].join(' ');
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: false,
        error: leakMsg,
        details: { echoed_header: SYNTHETIC_VERTEX_TOKEN, echoed_dxm: SYNTHETIC_DXM_KEY, echoed_jwt: SYNTHETIC_JWT },
      }));
      return;
    }

    if (req.method === 'GET' && req.url === '/v1/google/vertex/models') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        provider: 'google-vertex-eu',
        allowed_locations: [...GOOGLE_VERTEX_EU_LOCATIONS],
        models: [
          { id: 'gemini-2.5-flash', region_scope: 'eu' },
          { id: 'gemini-2.5-pro', region_scope: 'eu' },
        ],
      }));
      return;
    }

    if (req.method === 'POST' && req.url === '/v1/google/vertex/generate') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        endpoint: '/v1/google/vertex/generate',
        location: body?.region || body?.location || 'europe-west1',
        gcp_project_id: body?.gcp_project_id || body?.project_id || null,
        dry_run: Boolean(body?.dry_run),
        received_vertex_header: Boolean(req.headers['x-vertex-access-token']),
      }));
      return;
    }

    if (req.method === 'POST' && req.url === '/v1/google/adk/validate') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        endpoint: '/v1/google/adk/validate',
        mode: body?.mode,
        valid: true,
        findings: [],
      }));
      return;
    }

    if (req.method === 'POST' && req.url === '/v1/google/exports/scc') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        endpoint: '/v1/google/exports/scc',
        format: 'google_scc_v2',
        organization_id: body?.organization_id || null,
        exported_count: Array.isArray(body?.findings) ? body.findings.length : 0,
      }));
      return;
    }

    if (req.method === 'POST' && req.url === '/v1/google/exports/bigquery-audit') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        endpoint: '/v1/google/exports/bigquery-audit',
        format: 'bigquery_audit_rows',
        row_count: Array.isArray(body?.receipts) ? body.receipts.length : (body?.receipt ? 1 : 0),
      }));
      return;
    }

    if (req.method === 'POST' && req.url === '/v1/mcp') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        jsonrpc: '2.0',
        id: body?.id || '1',
        result: {
          structuredContent: {
            ok: true,
            tool: body?.params?.name,
            auth_present: Boolean(req.headers.authorization),
          },
        },
      }));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'not_found' }));
  });
});

await new Promise((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
const { port } = mockServer.address();
const baseUrl = `http://127.0.0.1:${port}`;
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dexmond-m4-google-test-'));

test.after(async () => {
  await new Promise((resolve) => mockServer.close(resolve));
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('SDK: googleVertexModels() & mcpCallTool("dexmond_google_vertex_models") work with zero auth headers [A2-M2]', async () => {
  const pubClient = new DexmondUnifiedClient({ baseUrl });
  const before = captured.length;
  const res = await pubClient.googleVertexModels();
  assert.equal(res.ok, true);
  assert.deepEqual(res.allowed_locations, [...GOOGLE_VERTEX_EU_LOCATIONS]);
  assert.equal(captured.length, before + 1);
  const req = captured.at(-1);
  assert.equal(req.method, 'GET');
  assert.equal(req.url, '/v1/google/vertex/models');
  assert.equal(req.headers['x-api-key'], undefined);
  assert.equal(req.headers['x-dexmond-key'], undefined);
  assert.equal(req.headers['x-vertex-access-token'], undefined);

  // [A2-M2] mcpCallTool exempts dexmond_google_vertex_models without requiring API key
  const mcpRes = await pubClient.mcpCallTool('dexmond_google_vertex_models', {});
  assert.equal(mcpRes.ok, true);
  assert.equal(mcpRes.tool, 'dexmond_google_vertex_models');
  assert.equal(mcpRes.auth_present, false);

  // Also works through DexmondClient delegator
  const wrapper = new DexmondClient({ unifiedBaseUrl: baseUrl });
  const res2 = await wrapper.googleVertexModels();
  assert.equal(res2.ok, true);
  assert.equal(res2.provider, 'google-vertex-eu');
});

test('SDK: googleVertexGenerate() canonical schema (gcp_project_id, quota_project_id, region) + header-only token across all 5 EU locations [A2-C2]', async () => {
  const client = new DexmondUnifiedClient({ apiKey: SYNTHETIC_API_KEY, baseUrl, maxRetries: 0 });
  for (const reg of GOOGLE_VERTEX_EU_LOCATIONS) {
    const res = await client.googleVertexGenerate(
      {
        gcp_project_id: 'dexmond-eu-prod',
        quota_project_id: 'dexmond-eu-quota',
        region: reg,
        model: 'gemini-2.5-flash',
        prompt: 'Summarize EU compliance posture.',
      },
      {
        vertexAccessToken: SYNTHETIC_VERTEX_TOKEN,
        signReceipt: true,
        idempotencyKey: `idem-${reg}`,
      }
    );
    assert.equal(res.ok, true);
    assert.equal(res.location, reg);
    assert.equal(res.gcp_project_id, 'dexmond-eu-prod');
    assert.equal(res.received_vertex_header, true);

    const req = captured.at(-1);
    assert.equal(req.method, 'POST');
    assert.equal(req.url, '/v1/google/vertex/generate');
    assert.equal(req.headers['x-vertex-access-token'], SYNTHETIC_VERTEX_TOKEN);
    assert.equal(req.headers['idempotency-key'], `idem-${reg}`);
    assert.equal(req.url.includes(SYNTHETIC_VERTEX_TOKEN), false, 'Vertex token MUST NEVER appear in URL');
    assert.equal(req.rawBody.includes(SYNTHETIC_VERTEX_TOKEN), false, 'Vertex token MUST NEVER appear in JSON body');
    assert.equal(req.body.sign_receipt, true);
  }

  // dryRun MUST omit X-Vertex-Access-Token on the wire
  const dryRes = await client.googleVertexGenerate(
    { gcp_project_id: 'dexmond-eu-prod', region: 'europe-west1', model: 'gemini-2.5-flash', prompt: 'dry run' },
    { vertexAccessToken: SYNTHETIC_VERTEX_TOKEN, dryRun: true }
  );
  assert.equal(dryRes.dry_run, true);
  assert.equal(captured.at(-1).headers['x-vertex-access-token'], undefined);
  assert.equal(captured.at(-1).rawBody.includes(SYNTHETIC_VERTEX_TOKEN), false);
});

test('SDK Adversarial [A2-C2]: conflicting dual alias keys & identifier traversal in gcp_project_id/quota_project_id fail closed', async () => {
  const client = new DexmondUnifiedClient({ apiKey: SYNTHETIC_API_KEY, baseUrl, maxRetries: 0 });
  const before = captured.length;

  await assert.rejects(
    () => client.googleVertexGenerate(
      { gcp_project_id: 'proj-a', project_id: 'proj-b', region: 'europe-west1', prompt: 'hi' },
      { vertexAccessToken: SYNTHETIC_VERTEX_TOKEN }
    ),
    (err) => err instanceof DexmondError && err.code === 'CONFLICTING_PAYLOAD_FIELDS'
  );
  await assert.rejects(
    () => client.googleVertexGenerate(
      { gcp_project_id: 'proj-a', region: 'europe-west1', location: 'europe-west4', prompt: 'hi' },
      { vertexAccessToken: SYNTHETIC_VERTEX_TOKEN }
    ),
    (err) => err instanceof DexmondError && err.code === 'CONFLICTING_PAYLOAD_FIELDS'
  );
  await assert.rejects(
    () => client.googleVertexGenerate(
      { gcp_project_id: 'proj-a', region: 'europe-west1', prompt: 'hi' },
      { vertexAccessToken: SYNTHETIC_VERTEX_TOKEN, location: 'europe-north1' }
    ),
    (err) => err instanceof DexmondError && err.code === 'CONFLICTING_PAYLOAD_FIELDS'
  );
  for (const badPayload of [
    { gcp_project_id: '../../etc/passwd', region: 'europe-west1', prompt: 'hi' },
    { gcp_project_id: 'proj-a', quota_project_id: 'https://evil.example/q', region: 'europe-west1', prompt: 'hi' },
    { project_id: 'https://evil.example', location: 'europe-west1', prompt: 'hi' },
    { gcp_project_id: 'proj-a', region: 'europe-west1', model: '../us-central1/gemini', prompt: 'hi' },
  ]) {
    await assert.rejects(
      () => client.googleVertexGenerate(badPayload, { vertexAccessToken: SYNTHETIC_VERTEX_TOKEN }),
      (err) => err instanceof DexmondError && err.code === 'INVALID_PAYLOAD'
    );
  }
  assert.equal(captured.length, before);
});

test('SDK Adversarial [A2-H3]: rejects static SA keys, base64 SA JSON, unicode escapes, embedded tokens, cyclic objects & __proto__ across all Google methods', async () => {
  const client = new DexmondUnifiedClient({ apiKey: SYNTHETIC_API_KEY, baseUrl, maxRetries: 0 });
  const before = captured.length;

  // Static SA keys (raw, nested, PEM, base64, unicode-escaped)
  const saPayloads = [
    { region: 'europe-west1', type: 'service_account', private_key: SYNTHETIC_PEM },
    { region: 'europe-west1', nested: { type: 'service_account', client_email: 'sa@p.iam.gserviceaccount.com' } },
    { region: 'europe-west1', contents: [{ parts: [{ metadata: { private_key: 'redacted' } }] }] },
    { region: 'europe-west1', prompt: `Use this key:\n${SYNTHETIC_PEM}` },
    { region: 'europe-west1', prompt: JSON.stringify({ type: 'service_account', private_key: 'abc' }) },
    { region: 'europe-west1', prompt: `encoded=${SYNTHETIC_SA_B64}` },
    { region: 'europe-west1', prompt: '{"type":"\\u0073ervice_account","client_email":"a@b"}' },
  ];
  for (const payload of saPayloads) {
    await assert.rejects(
      () => client.googleVertexGenerate(payload, { vertexAccessToken: SYNTHETIC_VERTEX_TOKEN }),
      (err) => err instanceof DexmondError && err.status === 400 && err.code === 'STATIC_SERVICE_ACCOUNT_KEY_FORBIDDEN'
    );
  }

  // Static SA key passed as vertexAccessToken (object, JSON string, PEM, base64)
  for (const badTok of [
    { type: 'service_account', private_key: SYNTHETIC_PEM },
    JSON.stringify({ type: 'service_account', private_key: 'x' }),
    SYNTHETIC_PEM,
    SYNTHETIC_SA_B64,
  ]) {
    await assert.rejects(
      () => client.googleVertexGenerate({ region: 'europe-west1', prompt: 'hi' }, { vertexAccessToken: badTok }),
      (err) => err instanceof DexmondError && err.code === 'STATIC_SERVICE_ACCOUNT_KEY_FORBIDDEN'
    );
  }

  // Embedded credentials (key names & token values: ya29., eyJ..., AQ., AIza, dxm_live_)
  for (const badCredPayload of [
    { region: 'europe-west1', access_token: SYNTHETIC_VERTEX_TOKEN },
    { region: 'europe-west1', api_key: SYNTHETIC_AIZA_KEY },
    { region: 'europe-west1', nested: [{ deep: { accessToken: 'tok' } }] },
    { region: 'europe-west1', headers: { 'X-Vertex-Access-Token': SYNTHETIC_VERTEX_TOKEN } },
    { region: 'europe-west1', prompt: `leak ${SYNTHETIC_VERTEX_TOKEN}` },
    { region: 'europe-west1', prompt: `jwt=${SYNTHETIC_JWT}` },
    { region: 'europe-west1', prompt: `aq=${SYNTHETIC_AQ_TOKEN}` },
    { region: 'europe-west1', prompt: `dxm=${SYNTHETIC_DXM_KEY}` },
  ]) {
    await assert.rejects(
      () => client.googleVertexGenerate(badCredPayload, { vertexAccessToken: SYNTHETIC_VERTEX_TOKEN }),
      (err) => err instanceof DexmondError && err.status === 400 && err.code === 'CREDENTIAL_IN_PAYLOAD_FORBIDDEN'
    );
  }

  // Guard ALSO enforced on googleAdkValidate, googleSccExport & googleBigQueryAuditFormat
  await assert.rejects(
    () => client.googleAdkValidate({ mode: 'agent_card', payload: { blob: SYNTHETIC_SA_B64 } }),
    (err) => err instanceof DexmondError && err.code === 'STATIC_SERVICE_ACCOUNT_KEY_FORBIDDEN'
  );
  await assert.rejects(
    () => client.googleSccExport({ findings: [{ note: SYNTHETIC_JWT }] }),
    (err) => err instanceof DexmondError && err.code === 'CREDENTIAL_IN_PAYLOAD_FORBIDDEN'
  );
  await assert.rejects(
    () => client.googleBigQueryAuditFormat({ receipt: { leaked: SYNTHETIC_VERTEX_TOKEN } }),
    (err) => err instanceof DexmondError && err.code === 'CREDENTIAL_IN_PAYLOAD_FORBIDDEN'
  );

  // Cyclic object reference MUST fail closed
  const cyclic = { region: 'europe-west1', prompt: 'hi' };
  cyclic.self = cyclic;
  await assert.rejects(
    () => client.googleVertexGenerate(cyclic, { vertexAccessToken: SYNTHETIC_VERTEX_TOKEN }),
    (err) => err instanceof DexmondError && err.code === 'INVALID_PAYLOAD'
  );

  // Own prototype keys (__proto__, constructor, prototype) MUST fail closed
  const protoPayload = JSON.parse('{"region":"europe-west1","__proto__":{"polluted":true}}');
  await assert.rejects(
    () => client.googleVertexGenerate(protoPayload, { vertexAccessToken: SYNTHETIC_VERTEX_TOKEN }),
    (err) => err instanceof DexmondError && err.code === 'INVALID_PAYLOAD'
  );
  await assert.rejects(
    () => client.googleVertexGenerate({ region: 'europe-west1', constructor: { evil: 1 } }, { vertexAccessToken: SYNTHETIC_VERTEX_TOKEN }),
    (err) => err instanceof DexmondError && err.code === 'INVALID_PAYLOAD'
  );
  await assert.rejects(
    () => client.googleVertexGenerate({ region: 'europe-west1', prototype: { evil: 1 } }, { vertexAccessToken: SYNTHETIC_VERTEX_TOKEN }),
    (err) => err instanceof DexmondError && err.code === 'INVALID_PAYLOAD'
  );

  // Non-EU regions & CRLF injection
  for (const badLoc of ['us-central1', 'us-east4', 'asia-northeast1', 'global', 'europe-west2', 'europe-west1/../us-central1', '', null]) {
    await assert.rejects(
      () => client.googleVertexGenerate({ region: badLoc, prompt: 'hi' }, { vertexAccessToken: SYNTHETIC_VERTEX_TOKEN }),
      (err) => err instanceof DexmondError && err.code === 'INVALID_VERTEX_LOCATION'
    );
  }
  await assert.rejects(
    () => client.googleVertexGenerate({ region: 'europe-west1', prompt: 'hi' }, { vertexAccessToken: 'ya29.ok\r\nX-Injected: evil' }),
    (err) => err instanceof DexmondError && err.code === 'INVALID_HEADER'
  );

  assert.equal(captured.length, before, 'All client-side adversarial rejections MUST NEVER hit the network');
});

test('SDK: googleAdkValidate (all 3 modes incl. a2a_envelope), googleSccExport & googleBigQueryAuditFormat [A2-C2]', async () => {
  const client = new DexmondClient({ apiKey: SYNTHETIC_API_KEY, unifiedBaseUrl: baseUrl, maxRetries: 0 });

  for (const mode of ['agent_card', 'tool_call', 'a2a_envelope']) {
    const res = await client.googleAdkValidate({
      mode,
      payload: { name: `eu-${mode}-sample`, url: 'https://agent.example.eu' },
      policy: { require_https: true },
    });
    assert.equal(res.ok, true);
    assert.equal(res.mode, mode);
    assert.equal(captured.at(-1).url, '/v1/google/adk/validate');
  }

  const scc = await client.googleSccExport({
    organization_id: '123456789012',
    source_id: '987654321098',
    event_time: '2026-12-17T02:00:00Z',
    findings: [{ id: 'F-1', severity: 'HIGH', category: 'PROMPT_INJECTION' }],
  });
  assert.equal(scc.ok, true);
  assert.equal(scc.organization_id, '123456789012');
  assert.equal(scc.exported_count, 1);

  const bq = await client.googleBigQueryAuditFormat({
    receipts: [{ receipt_id: 'rcpt-1', status: 'verified' }, { receipt_id: 'rcpt-2', status: 'verified' }],
  });
  assert.equal(bq.ok, true);
  assert.equal(bq.row_count, 2);
});

test('SDK Adversarial [A2-C1, A2-H4]: HTTP redirects fail closed (zero follow) & DexmondError redacts secrets in message + payload', async () => {
  const client = new DexmondUnifiedClient({ apiKey: SYNTHETIC_API_KEY, baseUrl, maxRetries: 0 });

  // [A2-C1] Redirect MUST fail closed without following Location header
  forceRedirectTarget = 'http://169.254.169.254/latest/meta-data';
  try {
    await assert.rejects(
      () => client.googleVertexGenerate(
        { gcp_project_id: 'dexmond-eu', region: 'europe-west1', prompt: 'hi' },
        { vertexAccessToken: SYNTHETIC_VERTEX_TOKEN }
      ),
      (err) => err instanceof DexmondError && err.code === 'REDIRECT_BLOCKED'
    );
  } finally {
    forceRedirectTarget = '';
  }

  // [A2-H4] Upstream error echoing secrets MUST be scrubbed in BOTH err.message AND err.payload
  forceLeakError = true;
  leakErrorSecret = 'secret_extra_999999';
  try {
    let caught = null;
    try {
      await client.googleVertexGenerate(
        { gcp_project_id: 'dexmond-eu', region: 'europe-west1', prompt: 'hi' },
        { vertexAccessToken: SYNTHETIC_VERTEX_TOKEN }
      );
    } catch (err) {
      caught = err;
    }
    assert.ok(caught instanceof DexmondError);
    const serialized = `${caught.message}\n${JSON.stringify(caught.payload)}`;
    for (const secret of [
      SYNTHETIC_API_KEY,
      SYNTHETIC_DXM_KEY,
      SYNTHETIC_VERTEX_TOKEN,
      SYNTHETIC_AQ_TOKEN,
      SYNTHETIC_AIZA_KEY,
      SYNTHETIC_JWT,
      'MIIEvQIBADAN',
    ]) {
      assert.equal(serialized.includes(secret), false, `DexmondError leaked secret fragment: ${secret.slice(0, 12)}`);
    }
    assert.ok(serialized.includes('[REDACTED'));
  } finally {
    forceLeakError = false;
    leakErrorSecret = '';
  }
});

test('SDK Adversarial [A2-H1]: resolvePinnedUrl & validateSafeBaseUrl block all IPv6/IPv4/hostname SSRF, # fragments & query credentials', async () => {
  assert.equal(
    resolvePinnedUrl('https://api.dexmond.com', '/v1/google/vertex/models'),
    'https://api.dexmond.com/v1/google/vertex/models'
  );
  assert.equal(validateSafeBaseUrl('http://127.0.0.1:8080'), 'http://127.0.0.1:8080');
  assert.equal(validateSafeBaseUrl('http://[::1]:8080'), 'http://[::1]:8080');

  // Fragment & query-credential rejections
  assert.throws(
    () => resolvePinnedUrl('https://api.dexmond.com', '/v1/google/vertex/models#frag'),
    (err) => err instanceof DexmondError && err.code === 'INVALID_PATH'
  );
  for (const param of ['access_token=abc', 'key=abc', 'api_key=abc', 'token=abc', 'auth=abc', 'secret=abc', 'x-vertex-access-token=abc']) {
    assert.throws(
      () => resolvePinnedUrl('https://api.dexmond.com', `/v1/google/vertex/models?${param}`),
      (err) => err instanceof DexmondError && err.code === 'CREDENTIAL_IN_QUERY_FORBIDDEN',
      `Expected CREDENTIAL_IN_QUERY_FORBIDDEN for ?${param}`
    );
  }

  // Expanded IPv6, IPv4 & hostname SSRF blocklist
  const ssrfHosts = [
    'http://169.254.169.254',
    'http://127.0.0.2:8080',
    'http://127.255.255.254',
    'http://224.0.0.1',
    'http://240.0.0.1',
    'http://10.0.0.5:8080',
    'http://[::ffff:127.0.0.1]',
    'http://[::ffff:169.254.169.254]',
    'http://[64:ff9b::169.254.169.254]',
    'http://[64:ff9b:1::1]',
    'http://[2002:a9fe:a9fe::1]',
    'http://[ff02::1]',
    'http://[2001:db8::1]',
    'http://[2001::1]',
    'http://[100::1]',
    'https://metadata.google.internal',
    'https://metadata.goog',
    'https://sub.metadata.goog',
    'https://instance-data',
    'https://evil.localhost',
    'https://router.lan',
    'https://1.0.0.127.in-addr.arpa',
  ];
  for (const badBase of ssrfHosts) {
    assert.throws(
      () => validateSafeBaseUrl(badBase),
      (err) => err instanceof DexmondError && err.code === 'SSRF_BLOCKED',
      `Expected SSRF_BLOCKED for ${badBase}`
    );
    await assert.rejects(
      async () => {
        const badClient = new DexmondUnifiedClient({ baseUrl: badBase, apiKey: SYNTHETIC_API_KEY });
        await badClient.googleVertexModels();
      },
      (err) => err instanceof DexmondError && err.code === 'SSRF_BLOCKED'
    );
  }
});

test('MCP Server [A2-C1, A2-C2, A2-H1, A2-H2]: 1:1 schemas, 3 ADK modes, redirect refusal, expanded cred/value/base64/__proto__ guard & SSRF', async () => {
  const before = captured.length;
  const responses = await runMcpSession(
    {
      DEXMOND_API_KEY: SYNTHETIC_API_KEY,
      DEXMOND_UNIFIED_API_URL: baseUrl,
    },
    [
      { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} },
      // Happy paths (incl. a2a_envelope & canonical SCC/BigQuery schemas)
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'dexmond_google_vertex_models', arguments: {} } },
      { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'dexmond_google_adk_validate', arguments: { mode: 'a2a_envelope', payload: { sender: 'eu-agent' } } } },
      { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'dexmond_google_scc_export', arguments: { organization_id: '111', source_id: '222', findings: [{ id: 'F-1' }] } } },
      { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'dexmond_google_bigquery_audit_format', arguments: { receipts: [{ id: 'R-1' }] } } },
      // [A2-H2] Expanded key names & value scanning across ALL tools (including non-Google tools!)
      { jsonrpc: '2.0', id: 10, method: 'tools/call', params: { name: 'dexmond_google_adk_validate', arguments: { mode: 'tool_call', payload: { authorization: 'Bearer x' } } } },
      { jsonrpc: '2.0', id: 11, method: 'tools/call', params: { name: 'dexmond_google_adk_validate', arguments: { mode: 'tool_call', payload: { gcp_credentials: {} } } } },
      { jsonrpc: '2.0', id: 12, method: 'tools/call', params: { name: 'dexmond_google_adk_validate', arguments: { mode: 'tool_call', payload: { wif_token: 'abc' } } } },
      { jsonrpc: '2.0', id: 13, method: 'tools/call', params: { name: 'dexmond_google_adk_validate', arguments: { mode: 'tool_call', payload: { oidc_token: 'abc' } } } },
      { jsonrpc: '2.0', id: 14, method: 'tools/call', params: { name: 'dexmond_google_adk_validate', arguments: { mode: 'tool_call', payload: { jwt: 'abc' } } } },
      { jsonrpc: '2.0', id: 15, method: 'tools/call', params: { name: 'dexmond_anthropic_messages', arguments: { model: 'claude-sonnet-4-6', prompt: `smuggled ${SYNTHETIC_VERTEX_TOKEN}`, transfer_consent: ['anthropic'] } } },
      { jsonrpc: '2.0', id: 16, method: 'tools/call', params: { name: 'dexmond_anthropic_messages', arguments: { model: 'claude-sonnet-4-6', prompt: `smuggled ${SYNTHETIC_JWT}`, transfer_consent: ['anthropic'] } } },
      { jsonrpc: '2.0', id: 17, method: 'tools/call', params: { name: 'dexmond_anthropic_messages', arguments: { model: 'claude-sonnet-4-6', prompt: `smuggled ${SYNTHETIC_DXM_KEY}`, transfer_consent: ['anthropic'] } } },
      { jsonrpc: '2.0', id: 18, method: 'tools/call', params: { name: 'dexmond_anthropic_messages', arguments: { model: 'claude-sonnet-4-6', prompt: `smuggled ${SYNTHETIC_AQ_TOKEN}`, transfer_consent: ['anthropic'] } } },
      { jsonrpc: '2.0', id: 19, method: 'tools/call', params: { name: 'dexmond_anthropic_messages', arguments: { model: 'claude-sonnet-4-6', prompt: `smuggled ${SYNTHETIC_SA_B64}`, transfer_consent: ['anthropic'] } } },
      { jsonrpc: '2.0', id: 20, method: 'tools/call', params: { name: 'dexmond_google_scc_export', arguments: { findings: [{ constructor: { evil: true } }] } } },
    ],
    [
      // Raw JSON string to inject own "__proto__" key through JSON.parse
      '{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"dexmond_google_scc_export","arguments":{"findings":[{"__proto__":{"polluted":true}}]}}}',
    ]
  );

  // [A2-C2] Verify 1:1 MCP tool schemas
  const tools = responses.get(1)?.result?.tools || [];
  const toolMap = new Map(tools.map((t) => [t.name, t]));
  const adkTool = toolMap.get('dexmond_google_adk_validate');
  assert.deepEqual(adkTool.inputSchema.properties.mode.enum, ['agent_card', 'tool_call', 'a2a_envelope']);
  assert.equal(adkTool.inputSchema.additionalProperties, false);

  const sccTool = toolMap.get('dexmond_google_scc_export');
  assert.deepEqual(
    Object.keys(sccTool.inputSchema.properties).sort(),
    ['event_time', 'findings', 'organization_id', 'source_id']
  );
  assert.equal(sccTool.inputSchema.additionalProperties, false);

  const bqTool = toolMap.get('dexmond_google_bigquery_audit_format');
  assert.deepEqual(Object.keys(bqTool.inputSchema.properties).sort(), ['receipt', 'receipts']);
  assert.equal(bqTool.inputSchema.additionalProperties, false);

  // Happy-path assertions
  assert.equal(JSON.parse(responses.get(2)?.result?.content?.[0]?.text || '{}').ok, true);
  assert.equal(JSON.parse(responses.get(3)?.result?.content?.[0]?.text || '{}').mode, 'a2a_envelope');
  assert.equal(JSON.parse(responses.get(4)?.result?.content?.[0]?.text || '{}').exported_count, 1);
  assert.equal(JSON.parse(responses.get(5)?.result?.content?.[0]?.text || '{}').row_count, 1);

  // Only the 4 happy-path calls hit the server (all 12 adversarial calls blocked before network!)
  assert.equal(captured.length, before + 4);
  for (let id = 10; id <= 21; id += 1) {
    assert.equal(responses.get(id)?.result?.isError, true, `Expected isError=true for MCP adversarial case id=${id}`);
    assert.ok(String(responses.get(id)?.result?.content?.[0]?.text || '').includes('API_KEY_IN_ARGUMENTS_FORBIDDEN'));
  }

  // [A2-C1] MCP redirect refusal
  forceRedirectTarget = 'http://169.254.169.254/latest/meta-data';
  try {
    const redirResp = await runMcpSession(
      { DEXMOND_API_KEY: SYNTHETIC_API_KEY, DEXMOND_UNIFIED_API_URL: baseUrl },
      [{ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'dexmond_google_vertex_models', arguments: {} } }]
    );
    assert.equal(redirResp.get(1)?.result?.isError, true);
    assert.ok(String(redirResp.get(1)?.result?.content?.[0]?.text || '').includes('REDIRECT_BLOCKED'));
  } finally {
    forceRedirectTarget = '';
  }

  // [A2-H1] Expanded SSRF host checks on DEXMOND_UNIFIED_API_URL
  for (const badUrl of [
    'http://127.0.0.2:8080',
    'http://[64:ff9b::169.254.169.254]',
    'https://sub.metadata.goog',
    'https://evil.localhost',
    'https://router.lan',
  ]) {
    const ssrfResp = await runMcpSession(
      { DEXMOND_API_KEY: SYNTHETIC_API_KEY, DEXMOND_UNIFIED_API_URL: badUrl },
      [{ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'dexmond_google_vertex_models', arguments: {} } }]
    );
    const toolBlocked = ssrfResp.get(1)?.result?.isError === true
      && String(ssrfResp.get(1)?.result?.content?.[0]?.text || '').includes('SSRF_BLOCKED');
    const startupBlocked = ssrfResp._exitCode !== 0 && String(ssrfResp._stderr || '').includes('SSRF_BLOCKED');
    assert.ok(toolBlocked || startupBlocked, `Expected SSRF_BLOCKED for ${badUrl}, got exit=${ssrfResp._exitCode} stderr=${ssrfResp._stderr}`);
  }
});

test('CLI [A2-C2, A2-H4, A2-M1]: a2a_envelope mode, shared hardened SSRF guard & dxm_live_/AQ./JWT redaction', async () => {
  const envFile = path.join(tmpDir, 'a2a_envelope.json');
  const findingsFile = path.join(tmpDir, 'findings.json');
  fs.writeFileSync(envFile, JSON.stringify({ sender: 'eu-agent-1', recipient: 'eu-agent-2' }), 'utf8');
  fs.writeFileSync(findingsFile, JSON.stringify({ organization_id: '123', source_id: '456', findings: [{ id: 'F-1' }] }), 'utf8');

  // [A2-C2] a2a_envelope supported in CLI
  const a2aRun = await runCli(
    ['google-adk-validate', '--file', envFile, '--mode', 'a2a_envelope', '--base-url', baseUrl],
    { DEXMOND_API_KEY: SYNTHETIC_API_KEY }
  );
  assert.equal(a2aRun.status, 0, `google-adk-validate a2a_envelope failed: ${a2aRun.stderr}`);
  assert.equal(JSON.parse(a2aRun.stdout).mode, 'a2a_envelope');

  // [A2-M1] Shared hardened validateSafeBaseUrl blocks NAT64, 127.0.0.2, *.localhost, *.lan in CLI too
  for (const badUrl of ['http://127.0.0.2:8080', 'http://[64:ff9b::1]', 'https://evil.localhost', 'https://router.lan']) {
    const blocked = await runCli(['google-vertex-models', '--base-url', badUrl]);
    assert.notEqual(blocked.status, 0);
    assert.ok(JSON.parse(blocked.stderr).error.includes('SSRF_BLOCKED'), `CLI must block ${badUrl}`);
  }

  // [A2-H4] CLI redacts dxm_live_, AQ., AIza, ya29., JWT & PEM in error output
  forceLeakError = true;
  leakErrorSecret = 'extra_secret_value_888888';
  try {
    const errRun = await runCli(
      ['google-scc-export', '--file', findingsFile, '--base-url', baseUrl],
      { DEXMOND_API_KEY: SYNTHETIC_API_KEY, VERTEX_ACCESS_TOKEN: 'extra_secret_value_888888' }
    );
    assert.notEqual(errRun.status, 0);
    const combined = errRun.stdout + '\n' + errRun.stderr;
    for (const secret of [
      SYNTHETIC_API_KEY,
      SYNTHETIC_DXM_KEY,
      SYNTHETIC_VERTEX_TOKEN,
      SYNTHETIC_AQ_TOKEN,
      SYNTHETIC_AIZA_KEY,
      SYNTHETIC_JWT,
      'extra_secret_value_888888',
      'MIIEvQIBADAN',
    ]) {
      assert.equal(combined.includes(secret), false, `CLI leaked secret: ${secret.slice(0, 12)}`);
    }
    assert.ok(combined.includes('[REDACTED'));
  } finally {
    forceLeakError = false;
    leakErrorSecret = '';
  }
});

#!/usr/bin/env node
/**
 * Unit & Adversarial Security Tests for:
 *  - CloudCut Terraform v2 namespace (`client.cloudcut.terraformScan`, `client.cloudcut.getScan`)
 *  - I-10 Elysium Orbital Lifetime Estimate (`estimateOrbitalLifetime` / `client.elysium.orbitalLifetime`)
 *  - I-31 Third-Party Enterprise Connectors (`list`, `health`, `describe`, `listConnections`, `validate`, `execute`)
 *  - I-32 Third-Party Connector Webhook HMAC Verification (`verifyWebhook`)
 *
 * Includes mandatory attacker-path tests:
 *  - Provider slug path traversal / SSRF injection (`../admin`, `github%2f..`, `https://evil`)
 *  - Embedded credential smuggling in params/body (`api_key`, `webhook_secret`, `credentials`, nested objects)
 *  - Caller-supplied `now_sec` replay-window tampering rejected on I-32
 *  - Header-only delivery of `X-Connector-Credentials` and `X-Webhook-Secret` (omitted on `dryRun`, never in URL/body)
 *  - Error secret redaction (API key, `X-Connector-Credentials`, `X-Webhook-Secret` never echoed in thrown `DexmondError`)
 *  - Invalid TLE lengths / mismatched NORAD ID / out-of-range `duration_days` rejected client-side
 */
import http from 'node:http';
import assert from 'node:assert/strict';
import { DexmondClient, DexmondUnifiedClient, CONNECTOR_PROVIDER_RE } from '../packages/sdk/index.mjs';

const VALID_TLE_L1 = '1 25544U 98067A   26350.50000000  .00016717  00000-0  10270-3 0  9005';
const VALID_TLE_L2 = '2 25544  51.6416 247.4627 0006703 130.5360 325.0288 15.72125391563537';
assert.equal(VALID_TLE_L1.length, 69);
assert.equal(VALID_TLE_L2.length, 69);

const captured = [];
const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c.toString('utf8'); });
  req.on('end', () => {
    const parsed = body ? JSON.parse(body) : null;
    captured.push({
      method: req.method,
      url: req.url,
      headers: { ...req.headers },
      rawBody: body,
      body: parsed,
    });

    if (req.url === '/v1/cloudcut/terraform/scan' && req.method === 'POST') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        scan_id: 'cc_tf_abcdef0123456789',
        status: 'completed',
        summary: { total_findings: 1, active_attack_paths: 0 },
      }));
      return;
    }
    if (req.url === '/v1/cloudcut/scans/cc_tf_abcdef0123456789' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        scan_id: 'cc_tf_abcdef0123456789',
        status: 'completed',
      }));
      return;
    }
    if (req.url === '/v1/execute' && req.method === 'POST' && parsed?.service_id === 'I-10') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        service_id: 'I-10',
        result: { norad_id: parsed.params.norad_id || 25544, lifetime_years: null, advisory: 'Engineering estimate' },
      }));
      return;
    }
    if (req.url === '/v1/connectors' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, count: 27, providers: ['github', 'slack', 'stripe'] }));
      return;
    }
    if (req.url === '/v1/connectors/health' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, circuit_breakers: 'closed' }));
      return;
    }
    if (req.url === '/v1/connectors/github' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, provider: 'github', actions: ['repos.list'] }));
      return;
    }
    if (req.url === '/v1/connectors/connections' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, connections: [{ connection_id: 'conn_001', provider: 'github' }] }));
      return;
    }
    if (req.url === '/v1/connectors/github/validate' && req.method === 'POST') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, provider: 'github', valid: true }));
      return;
    }
    if (req.url === '/v1/connectors/github/execute' && req.method === 'POST') {
      if (parsed?.action === 'trigger_error_leak') {
        res.writeHead(502, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          ok: false,
          error: 'UPSTREAM_FAILED',
          message: `Upstream echoed X-Connector-Credentials=${req.headers['x-connector-credentials']} and key=${req.headers['x-api-key']}`,
        }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, provider: 'github', action: parsed?.action, confirmed: req.headers['x-dexmond-confirm-action'] === 'true' }));
      return;
    }
    if (req.url === '/v1/connectors/stripe/webhooks/verify' && req.method === 'POST') {
      if (parsed?.raw_body === 'trigger_secret_echo') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          ok: false,
          error: 'WEBHOOK_SIGNATURE_INVALID',
          message: `Invalid signature for X-Webhook-Secret=${req.headers['x-webhook-secret']}`,
        }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, verified: true, provider: 'stripe' }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'NOT_FOUND' }));
  });
});

await new Promise((r) => server.listen(0, '127.0.0.1', r));
const { port } = server.address();
const baseUrl = `http://127.0.0.1:${port}`;
const SYNTHETIC_DEX_KEY = 'dx_live_unit_ops_v14_key_001';
const SYNTHETIC_WEBHOOK_SECRET = 'whsec_unit_secret_987654321';

try {
  assert.equal(CONNECTOR_PROVIDER_RE.test('github'), true);
  assert.equal(CONNECTOR_PROVIDER_RE.test('../admin'), false);

  const client = new DexmondClient({ apiKey: SYNTHETIC_DEX_KEY, unifiedBaseUrl: baseUrl, maxRetries: 0 });
  const unified = new DexmondUnifiedClient({ apiKey: SYNTHETIC_DEX_KEY, baseUrl, maxRetries: 0 });

  // 1. CloudCut namespace (`client.cloudcut.terraformScan` & `unified.cloudcut.getScan`)
  const scanRes = await client.cloudcut.terraformScan({
    terraform_hcl: 'resource "aws_s3_bucket" "b" { acl = "public-read" }',
    severity_threshold: 'high',
  });
  assert.equal(scanRes.ok, true);
  assert.equal(scanRes.scan_id, 'cc_tf_abcdef0123456789');

  const getRes = await unified.cloudcut.getScan('cc_tf_abcdef0123456789');
  assert.equal(getRes.ok, true);
  assert.equal(getRes.scan_id, 'cc_tf_abcdef0123456789');

  // 2. I-10 Elysium Orbital Lifetime (happy path + negative validation)
  const orbRes = await client.elysium.orbitalLifetime({
    line1: VALID_TLE_L1,
    line2: VALID_TLE_L2,
    norad_id: 25544,
    duration_days: 14,
  });
  assert.equal(orbRes.ok, true);
  assert.equal(orbRes.service_id, 'I-10');

  await assert.rejects(
    () => unified.estimateOrbitalLifetime({}),
    (err) => err.code === 'INVALID_PARAMS'
  );
  await assert.rejects(
    () => unified.estimateOrbitalLifetime({ line1: 'too-short', line2: 'too-short' }),
    (err) => err.code === 'TLE_INVALID'
  );
  await assert.rejects(
    () => unified.estimateOrbitalLifetime({ line1: VALID_TLE_L1, line2: VALID_TLE_L2, norad_id: 99999 }),
    (err) => err.code === 'NORAD_MISMATCH'
  );
  await assert.rejects(
    () => unified.estimateOrbitalLifetime({ norad_id: 25544, duration_days: 45 }),
    (err) => err.code === 'INVALID_PARAMS'
  );

  // 3. I-31 Third-Party Connectors (discovery + validate + execute + dryRun)
  const listRes = await client.connectors.list();
  assert.equal(listRes.ok, true);
  assert.equal(listRes.count, 27);

  const healthRes = await client.connectors.health();
  assert.equal(healthRes.ok, true);

  const descRes = await client.connectors.describe('github');
  assert.equal(descRes.provider, 'github');

  const connsRes = await client.connectors.listConnections();
  assert.equal(connsRes.connections.length, 1);

  const valRes = await client.connectors.validate(
    'github',
    { params: { org: 'Dexmond-Technologies' } },
    { connectorCredentials: { pat: 'unit_pat_val_001' } }
  );
  assert.equal(valRes.valid, true);
  const valReq = captured[captured.length - 1];
  assert.ok(valReq.headers['x-connector-credentials'], 'Expected X-Connector-Credentials header');
  assert.equal(valReq.rawBody.includes('unit_pat_val_001'), false, 'Credential must never appear in request body');

  // dryRun MUST omit X-Connector-Credentials header
  await unified.connectors.execute(
    'github',
    { action: 'repos.list' },
    { connectorCredentials: { pat: 'unit_pat_dry_001' }, dryRun: true }
  );
  const dryReq = captured[captured.length - 1];
  assert.equal(dryReq.headers['x-connector-credentials'], undefined, 'dryRun must omit X-Connector-Credentials');
  assert.equal(dryReq.body.dry_run, true);

  // Confirmed execute sends X-Dexmond-Confirm-Action: true and X-Dexmond-Confirm-Call
  const execRes = await unified.connectors.execute(
    'github',
    { action: 'repos.delete', connection_id: 'conn_001', params: { repo: 'demo' } },
    { confirmAction: true, confirmCall: '42:dexmond_connector_execute' }
  );
  assert.equal(execRes.confirmed, true);
  const execReq = captured[captured.length - 1];
  assert.equal(execReq.headers['x-dexmond-confirm-action'], 'true');
  assert.equal(execReq.headers['x-dexmond-confirm-call'], '42:dexmond_connector_execute');

  // 4. I-32 Webhook signature verification (happy path + header-only secret)
  const whRes = await client.connectors.verifyWebhook(
    'stripe',
    { headers: { 'stripe-signature': 't=1700000000,v1=abc' }, raw_body: '{"id":"evt_1"}' },
    { webhookSecret: SYNTHETIC_WEBHOOK_SECRET }
  );
  assert.equal(whRes.verified, true);
  const whReq = captured[captured.length - 1];
  assert.equal(whReq.headers['x-webhook-secret'], SYNTHETIC_WEBHOOK_SECRET);
  assert.equal(whReq.rawBody.includes(SYNTHETIC_WEBHOOK_SECRET), false);

  // 5. Attacker-path negative tests (NO extra HTTP calls for rejected client inputs)
  const beforeNeg = captured.length;
  for (const badProvider of ['../admin', 'github%2f..', 'https://evil.com', 'UPPER/BAD', '']) {
    await assert.rejects(
      () => unified.describeConnector(badProvider),
      (err) => err.code === 'INVALID_CONNECTOR_PROVIDER'
    );
    await assert.rejects(
      () => unified.executeConnector(badProvider, { action: 'repos.list' }),
      (err) => err.code === 'INVALID_CONNECTOR_PROVIDER'
    );
  }
  await assert.rejects(
    () => unified.executeConnector('github', { action: 'repos.list', params: { nested: { api_key: 'leaked' } } }),
    (err) => err.code === 'CREDENTIAL_IN_PAYLOAD_FORBIDDEN'
  );
  await assert.rejects(
    () => unified.verifyConnectorWebhook(
      'stripe',
      { headers: { 'stripe-signature': 'v1=x' }, raw_body: '{}', webhook_secret: 'smuggled' },
      { webhookSecret: SYNTHETIC_WEBHOOK_SECRET }
    ),
    (err) => err.code === 'CREDENTIAL_IN_PAYLOAD_FORBIDDEN'
  );
  await assert.rejects(
    () => unified.verifyConnectorWebhook(
      'stripe',
      { headers: { 'stripe-signature': 'v1=x' }, raw_body: '{}', now_sec: 1700000000 },
      { webhookSecret: SYNTHETIC_WEBHOOK_SECRET }
    ),
    (err) => err.code === 'FORBIDDEN_REPLAY_PARAM'
  );
  await assert.rejects(
    () => unified.verifyConnectorWebhook(
      'stripe',
      { headers: { 'stripe-signature': 'v1=x' }, raw_body: '{}' }
    ),
    (err) => err.code === 'MISSING_WEBHOOK_SECRET'
  );
  assert.equal(captured.length, beforeNeg, 'Rejected attacker-path inputs must never hit the network');

  // 6. Error redaction tests: X-Connector-Credentials, X-Webhook-Secret & API key must NEVER leak in thrown errors
  const rawCredObj = { token: 'super_secret_connector_tok_999' };
  const expectedB64 = Buffer.from(JSON.stringify(rawCredObj), 'utf8').toString('base64url');
  await assert.rejects(
    () => unified.executeConnector('github', { action: 'trigger_error_leak' }, { connectorCredentials: rawCredObj }),
    (err) => {
      assert.equal(err.message.includes(expectedB64), false, 'Connector credentials leaked in error message');
      assert.equal(err.message.includes(SYNTHETIC_DEX_KEY), false, 'Dexmond API key leaked in error message');
      assert.equal(JSON.stringify(err.payload).includes(expectedB64), false, 'Connector credentials leaked in error payload');
      return true;
    }
  );
  await assert.rejects(
    () => unified.verifyConnectorWebhook(
      'stripe',
      { headers: { 'stripe-signature': 'bad' }, raw_body: 'trigger_secret_echo' },
      { webhookSecret: SYNTHETIC_WEBHOOK_SECRET }
    ),
    (err) => {
      assert.equal(err.message.includes(SYNTHETIC_WEBHOOK_SECRET), false, 'Webhook secret leaked in error message');
      assert.equal(JSON.stringify(err.payload).includes(SYNTHETIC_WEBHOOK_SECRET), false, 'Webhook secret leaked in error payload');
      return true;
    }
  );

  console.log(
    'CLOUDCUT NAMESPACE + I-10 / I-31 / I-32 JS SDK PASS: cloudcut.*, elysium.orbitalLifetime (I-10), '
    + 'connectors.* (I-31/I-32), path-traversal/credential-smuggling/now_sec blocks & secret redaction verified'
  );
} finally {
  server.close();
}

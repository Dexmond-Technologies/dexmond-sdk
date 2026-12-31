#!/usr/bin/env node
/**
 * Real MCP stdio JSON-RPC 2.0 end-to-end handshake, 85-tool catalog (all 47 live api.dexmond.com/mcp tools
 * incl. I-10/I-31/I-32 + CloudCut Terraform v2 + 4 Google Cloud M4 read-only tools + legacy aliases & loopback bridges), BYOK env header forwarding, credential-smuggling guard, and SSRF test.
 */
import { spawn } from 'node:child_process';
import http from 'node:http';
import assert from 'node:assert/strict';

const LIVE_47_TOOL_NAMES = [
  'dexmond_discover_modules',
  'dexmond_dlp_scan',
  'dexmond_pq_crypto',
  'dexmond_archive_policy',
  'dexmond_stealth_vault',
  'dexmond_sentinel_dpi',
  'dexmond_sql_gate',
  'dexmond_compliance_gate',
  'dexmond_local_llm',
  'dexmond_pilot_release_verify',
  'dexmond_android_apk_inspect',
  'dexmond_mcp_audit',
  'dexmond_mie_scan',
  'dexmond_repo_audit',
  'dexmond_xmod_synthesize',
  'dexmond_lod_compile',
  'dexmond_drone_mission_validate',
  'dexmond_drone_route_plan',
  'dexmond_sentinel_policy_compile',
  'dexmond_media_render',
  'dexmond_orbital_lifetime',
  'dexmond_spacexsi_text',
  'dexmond_spacexsi_x_search',
  'dexmond_spacexsi_image',
  'dexmond_spacexsi_video',
  'dexmond_spacexsi_stt',
  'dexmond_spacexsi_tts',
  'dexmond_spacexsi_realtime',
  'dexmond_spacexsi_stt_stream',
  'dexmond_spacexsi_code',
  'dexmond_spacexsi_collections',
  'dexmond_openai_responses',
  'dexmond_openai_images',
  'dexmond_openai_audio',
  'dexmond_openai_embeddings',
  'dexmond_openai_moderation',
  'dexmond_openai_data',
  'dexmond_anthropic_messages',
  'dexmond_anthropic_count_tokens',
  'dexmond_gemini_generate',
  'dexmond_gemini_embeddings',
  'dexmond_connector_execute',
  'dexmond_connector_webhook_verify',
  'dexmond_xmod_deliberate',
  'dexmond_atlas_twin',
  'dexmond_atlas_analytics',
  'dexmond_atlas_remediate',
];

const BILLABLE_AI_TOOLS = [
  'dexmond_spacexsi_text',
  'dexmond_spacexsi_x_search',
  'dexmond_spacexsi_image',
  'dexmond_spacexsi_video',
  'dexmond_spacexsi_stt',
  'dexmond_spacexsi_tts',
  'dexmond_spacexsi_realtime',
  'dexmond_spacexsi_stt_stream',
  'dexmond_spacexsi_code',
  'dexmond_spacexsi_collections',
  'dexmond_openai_responses',
  'dexmond_openai_images',
  'dexmond_openai_audio',
  'dexmond_openai_embeddings',
  'dexmond_openai_moderation',
  'dexmond_openai_data',
  'dexmond_anthropic_messages',
  'dexmond_anthropic_count_tokens',
  'dexmond_gemini_generate',
  'dexmond_gemini_embeddings',
];

function runMcpSession(env, messages) {
  return new Promise((resolve, reject) => {
    const proc = spawn(process.execPath, ['packages/mcp-server/index.mjs'], {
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
    }, 8000);
    proc.on('close', () => {
      clearTimeout(timer);
      resolve(responses);
    });
    for (const m of messages) {
      proc.stdin.write(JSON.stringify(m) + '\n');
    }
    proc.stdin.end();
  });
}

// Ephemeral loopback mock server acting as ProLab bridge, Sentinel bridge & Unified API /v1/execute
const capturedRequests = [];
const mockServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c.toString('utf8'); });
  req.on('end', () => {
    const parsed = body ? JSON.parse(body) : null;
    capturedRequests.push({
      method: req.method,
      url: req.url,
      auth: req.headers.authorization || '',
      dexmondKey: req.headers['x-dexmond-key'] || '',
      apiKey: req.headers['x-api-key'] || '',
      confirm: req.headers['x-dexmond-confirm-action'] || '',
      anthropicKey: req.headers['x-anthropic-key'] || '',
      geminiKey: req.headers['x-gemini-key'] || '',
      connectorCreds: req.headers['x-connector-credentials'] || '',
      webhookSecret: req.headers['x-webhook-secret'] || '',
      rawBody: body,
      body: parsed,
    });
    if (req.url === '/v1/cloudcut/terraform/scan') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        scan_id: 'cc_tf_0123456789abcdef',
        status: 'completed',
        engine: 'dexmond-cloudcut-terraform-v2',
        summary: {
          total_findings: 1,
          active_attack_paths: 1,
          severity_threshold: parsed?.severity_threshold || 'low',
          threshold_exceeded: true,
        },
        findings: [{ rule_id: 'AWS_S3_PUBLIC_ACL', severity: 'critical', resource: 'aws_s3_bucket.data' }],
      }));
      return;
    }
    if (req.url === '/v1/execute') {
      if (parsed?.service_id) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          ok: true,
          unified: true,
          service_id: parsed.service_id,
          has_anthropic_header: Boolean(req.headers['x-anthropic-key']),
          has_gemini_header: Boolean(req.headers['x-gemini-key']),
          has_connector_creds_header: Boolean(req.headers['x-connector-credentials']),
          has_webhook_secret_header: Boolean(req.headers['x-webhook-secret']),
          confirmed: req.headers['x-dexmond-confirm-action'] === 'true',
        }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, bridge: 'prolab', operation: parsed?.operation, confirmed: req.headers['x-dexmond-confirm-action'] === 'true' }));
      return;
    }
    if (req.url === '/v1/evaluate_flow' || req.url === '/v1/enforce/dynamic_rule') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, bridge: 'sentinel', endpoint: req.url, confirmed: req.headers['x-dexmond-confirm-action'] === 'true' }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'not_found' }));
  });
});

await new Promise((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
const { port } = mockServer.address();
const loopbackUrl = `http://127.0.0.1:${port}`;

const SYNTHETIC_ANTHROPIC_KEY = 'unit_' + 'mcp_anthropic_byok_001';
const SYNTHETIC_GEMINI_KEY = 'unit_' + 'mcp_gemini_byok_001';
const SYNTHETIC_CONNECTOR_CREDS = Buffer.from(JSON.stringify({ token: 'unit_conn_tok_001' })).toString('base64url');
const SYNTHETIC_WEBHOOK_SECRET = 'unit_' + 'whsec_mcp_test_001';

try {
  // 1. Standard handshake + loopback bridge calls + Unified API BYOK dispatch + credential-smuggling block
  const responses = await runMcpSession(
    {
      DEXMOND_API_KEY: 'dx_live_unit_mcp_test_key',
      DEXMOND_UNIFIED_API_URL: loopbackUrl,
      ANTHROPIC_API_KEY: SYNTHETIC_ANTHROPIC_KEY,
      GEMINI_API_KEY: SYNTHETIC_GEMINI_KEY,
      DEXMOND_CONNECTOR_CREDENTIALS: SYNTHETIC_CONNECTOR_CREDS,
      DEXMOND_WEBHOOK_SECRET: SYNTHETIC_WEBHOOK_SECRET,
      PROLAB_BRIDGE_URL: loopbackUrl,
      PROLAB_BRIDGE_TOKEN: 'prolab-test-secret',
      SENTINEL_BRIDGE_URL: loopbackUrl,
      SENTINEL_BRIDGE_TOKEN: 'sentinel-test-secret',
    },
    [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'ci-test', version: '1.0.0' } } },
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
      { jsonrpc: '2.0', id: 3, method: 'prompts/list', params: {} },
      { jsonrpc: '2.0', id: 4, method: 'prompts/get', params: { name: 'audit-sql-migration', arguments: { sql: 'CREATE TABLE x(id int);' } } },
      { jsonrpc: '2.0', id: 5, method: 'resources/list', params: {} },
      { jsonrpc: '2.0', id: 6, method: 'resources/read', params: { uri: 'dexmond://security/benchmark' } },
      { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'dexmond_prolab_local_bridge', arguments: { operation: 'prolab.devices.list' } } },
      { jsonrpc: '2.0', id: 8, method: 'tools/call', params: { name: 'dexmond_prolab_local_bridge', arguments: { operation: 'prolab.device.reboot', input: { serial: 'EMU-1', mode: 'normal' }, confirm_action: true } } },
      { jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'dexmond_sentinel_edge_bridge', arguments: { endpoint: 'evaluate_flow', input: { src_ip: '203.0.113.5' } } } },
      { jsonrpc: '2.0', id: 10, method: 'tools/call', params: { name: 'dexmond_sentinel_edge_bridge', arguments: { endpoint: 'enforce/dynamic_rule', input: { ip: '203.0.113.5', action: 'drop', ttl: 300 }, confirm_action: true } } },
      { jsonrpc: '2.0', id: 11, method: 'tools/call', params: { name: 'dexmond_anthropic_messages', arguments: { model: 'claude-sonnet-4-6', prompt: 'hi', transfer_consent: ['anthropic'] } } },
      { jsonrpc: '2.0', id: 12, method: 'tools/call', params: { name: 'dexmond_gemini_generate', arguments: { model: 'gemini-2.5-flash', prompt: 'hi', transfer_consent: ['gemini'] } } },
      { jsonrpc: '2.0', id: 13, method: 'tools/call', params: { name: 'dexmond_anthropic_messages', arguments: { api_key: 'smuggled', prompt: 'hi', transfer_consent: ['anthropic'] } } },
      { jsonrpc: '2.0', id: 14, method: 'tools/call', params: { name: 'dexmond_cloudcut_terraform_scan', arguments: { terraform_hcl: 'resource "aws_s3_bucket" "data" { acl = "public-read" }', severity_threshold: 'high', include_remediation_diffs: true } } },
      { jsonrpc: '2.0', id: 15, method: 'tools/call', params: { name: 'dexmond_cloudcut_terraform_scan', arguments: {} } },
      { jsonrpc: '2.0', id: 16, method: 'tools/call', params: { name: 'dexmond_cloudcut_terraform_scan', arguments: { terraform_hcl: 'resource "aws_s3_bucket" "x" {}', api_key: 'smuggled_key' } } },
      { jsonrpc: '2.0', id: 17, method: 'tools/call', params: { name: 'dexmond_cloudcut_terraform_scan', arguments: { terraform_hcl: 'a'.repeat(1024 * 1024 + 64) } } },
      { jsonrpc: '2.0', id: 18, method: 'tools/call', params: { name: 'dexmond_cloudcut_terraform_scan', arguments: { terraform_files: [{ path: '../etc/passwd', content: 'resource "aws_s3_bucket" "x" {}' }] } } },
      { jsonrpc: '2.0', id: 19, method: 'tools/call', params: { name: 'dexmond_orbital_lifetime', arguments: { norad_id: 25544, duration_days: 7 } } },
      { jsonrpc: '2.0', id: 20, method: 'tools/call', params: { name: 'dexmond_orbital_lifetime', arguments: { norad_id: 0 } } },
      { jsonrpc: '2.0', id: 21, method: 'tools/call', params: { name: 'dexmond_connector_execute', arguments: { provider: 'github', action: 'repos.list', params: { org: 'Dexmond-Technologies' } } } },
      { jsonrpc: '2.0', id: 22, method: 'tools/call', params: { name: 'dexmond_connector_execute', arguments: { provider: '../admin', action: 'repos.list' } } },
      { jsonrpc: '2.0', id: 23, method: 'tools/call', params: { name: 'dexmond_connector_execute', arguments: { provider: 'github', action: 'repos.list', credentials: { token: 'smuggled' } } } },
      { jsonrpc: '2.0', id: 24, method: 'tools/call', params: { name: 'dexmond_connector_webhook_verify', arguments: { provider: 'github', headers: { 'x-hub-signature-256': 'sha256=deadbeef' }, raw_body: '{"event":"ping"}' } } },
      { jsonrpc: '2.0', id: 25, method: 'tools/call', params: { name: 'dexmond_connector_webhook_verify', arguments: { provider: 'github', headers: { 'x-hub-signature-256': 'sha256=deadbeef' }, raw_body: '{}', webhook_secret: 'smuggled_secret' } } },
      { jsonrpc: '2.0', id: 26, method: 'tools/call', params: { name: 'dexmond_connector_webhook_verify', arguments: { provider: 'github', headers: { 'x-hub-signature-256': 'sha256=deadbeef' }, raw_body: '{}', now_sec: 1700000000 } } },
    ]
  );

  const init = responses.get(1)?.result;
  assert.equal(init?.serverInfo?.name, 'dexmond-mcp');
  assert.equal(init?.serverInfo?.version, '2.9.0');
  assert.ok(init?.capabilities?.tools && init?.capabilities?.prompts && init?.capabilities?.resources);

  const tools = responses.get(2)?.result?.tools || [];
  assert.equal(tools.length, 85, `Expected 85 tools (47 live api.dexmond.com/mcp + CloudCut v2 + 4 Google M4 + 6 DNSSEC + 27 legacy/bridge), got ${tools.length}`);

  const toolMap = new Map(tools.map((t) => [t.name, t]));
  assert.equal(toolMap.size, tools.length, 'Duplicate tool names detected');

  // Verify ALL 47 live api.dexmond.com/mcp tools are present
  for (const name of LIVE_47_TOOL_NAMES) {
    assert.ok(toolMap.has(name), `Missing live api.dexmond.com/mcp tool: ${name}`);
  }

  // Verify MCP 2025-06-18 annotations & zero API-key input arguments across all 85 tools
  const secretArgRe = /^(?:api[_-]?key|x[_-]?api[_-]?key|openai[_-]?api[_-]?key|anthropic[_-]?api[_-]?key|gemini[_-]?api[_-]?key|xai[_-]?api[_-]?key|access[_-]?token|private[_-]?key|x[_-]?vertex[_-]?access[_-]?token|webhook[_-]?secret|x[_-]?connector[_-]?credentials|connector[_-]?credentials)$/i;
  for (const t of tools) {
    assert.ok(t.annotations, `Tool ${t.name} missing MCP annotations`);
    assert.equal(typeof t.annotations.title, 'string', `Tool ${t.name} missing annotations.title`);
    assert.equal(typeof t.annotations.readOnlyHint, 'boolean', `Tool ${t.name} missing annotations.readOnlyHint`);
    assert.equal(typeof t.annotations.destructiveHint, 'boolean', `Tool ${t.name} missing annotations.destructiveHint`);
    assert.equal(typeof t.annotations.idempotentHint, 'boolean', `Tool ${t.name} missing annotations.idempotentHint`);
    assert.equal(typeof t.annotations.openWorldHint, 'boolean', `Tool ${t.name} missing annotations.openWorldHint`);
    for (const prop of Object.keys(t.inputSchema?.properties || {})) {
      assert.equal(secretArgRe.test(prop), false, `Tool ${t.name} must never accept API key argument "${prop}"`);
    }
  }

  // Verify billable AI provider tools (I-11..I-30) declare readOnlyHint: false & openWorldHint: true
  for (const name of BILLABLE_AI_TOOLS) {
    const t = toolMap.get(name);
    assert.equal(t.annotations.readOnlyHint, false, `${name} must declare readOnlyHint: false`);
    assert.equal(t.annotations.openWorldHint, true, `${name} must declare openWorldHint: true`);
  }
  assert.equal(toolMap.get('dexmond_openai_data').annotations.destructiveHint, true);

  // Verify CloudCut Terraform v2 & I-10 / I-31 / I-32 tool annotations
  const ccTool = toolMap.get('dexmond_cloudcut_terraform_scan');
  assert.ok(ccTool, 'Missing dexmond_cloudcut_terraform_scan tool');
  assert.equal(ccTool.annotations.readOnlyHint, true);
  assert.equal(ccTool.annotations.destructiveHint, false);
  assert.equal(ccTool.annotations.idempotentHint, true);
  assert.equal(ccTool.annotations.openWorldHint, false);

  const i10Tool = toolMap.get('dexmond_orbital_lifetime');
  assert.ok(i10Tool, 'Missing dexmond_orbital_lifetime (I-10) tool');
  assert.equal(i10Tool.annotations.readOnlyHint, true);
  assert.equal(i10Tool.annotations.destructiveHint, false);
  assert.equal(i10Tool.annotations.idempotentHint, true);
  assert.equal(i10Tool.annotations.openWorldHint, false);

  const i31Tool = toolMap.get('dexmond_connector_execute');
  assert.ok(i31Tool, 'Missing dexmond_connector_execute (I-31) tool');
  assert.equal(i31Tool.annotations.readOnlyHint, false);
  assert.equal(i31Tool.annotations.destructiveHint, true);
  assert.equal(i31Tool.annotations.idempotentHint, false);
  assert.equal(i31Tool.annotations.openWorldHint, true);

  const i32Tool = toolMap.get('dexmond_connector_webhook_verify');
  assert.ok(i32Tool, 'Missing dexmond_connector_webhook_verify (I-32) tool');
  assert.equal(i32Tool.annotations.readOnlyHint, true);
  assert.equal(i32Tool.annotations.destructiveHint, false);
  assert.equal(i32Tool.annotations.idempotentHint, true);
  assert.equal(i32Tool.annotations.openWorldHint, false);

  assert.ok(toolMap.has('dexmond_discover_modules'));
  assert.ok(toolMap.has('dexmond_prolab_local_bridge'));
  assert.ok(toolMap.has('dexmond_sentinel_edge_bridge'));
  assert.ok(!toolMap.has('dexmond_polyclaw_analyze'), 'Internal-only polyclaw must not be exposed in MCP');
  for (const name of [
    'dexmond_pilot_release_verify',
    'dexmond_drone_mission_validate',
    'dexmond_drone_route_plan',
    'dexmond_unified_tools_discover',
    'dexmond_sentinel_dpi_inspect',
    'dexmond_repo_audit_sbom',
    'dexmond_code_lod_compile',
    'dexmond_stealthdrive_vault',
    'dexmond_attack_path_remediate',
    'dexmond_google_vertex_models',
    'dexmond_google_adk_validate',
    'dexmond_google_scc_export',
    'dexmond_google_bigquery_audit_format',
  ]) {
    const found = toolMap.get(name);
    assert.ok(found, `Missing expected legacy/v2.5/Google M4 MCP tool: ${name}`);
    assert.equal(found.annotations?.readOnlyHint, true, `${name} must declare readOnlyHint: true`);
    assert.equal(found.annotations?.destructiveHint, false, `${name} must declare destructiveHint: false`);
  }

  const prompts = responses.get(3)?.result?.prompts || [];
  assert.equal(prompts.length, 4, `Expected 4 prompts, got ${prompts.length}`);
  assert.ok(responses.get(4)?.result?.messages?.[0]?.content?.text?.includes('dexmond_sqlalpha_audit'));

  const resources = responses.get(5)?.result?.resources || [];
  assert.equal(resources.length, 3, `Expected 3 resources, got ${resources.length}`);
  const bench = JSON.parse(responses.get(6)?.result?.contents?.[0]?.text || '{}');
  assert.equal(bench.total_assertions, 148);

  // Verify live loopback bridge calls + confirmation header invariants
  const r7 = JSON.parse(responses.get(7)?.result?.content?.[0]?.text || '{}');
  assert.equal(r7.ok, true);
  assert.equal(r7.operation, 'prolab.devices.list');
  assert.equal(r7.confirmed, false);

  const r8 = JSON.parse(responses.get(8)?.result?.content?.[0]?.text || '{}');
  assert.equal(r8.ok, true);
  assert.equal(r8.operation, 'prolab.device.reboot');
  assert.equal(r8.confirmed, true);

  const r9 = JSON.parse(responses.get(9)?.result?.content?.[0]?.text || '{}');
  assert.equal(r9.ok, true);
  assert.equal(r9.confirmed, false);

  const r10 = JSON.parse(responses.get(10)?.result?.content?.[0]?.text || '{}');
  assert.equal(r10.ok, true);
  assert.equal(r10.confirmed, true);

  // Verify Unified API BYOK env header forwarding (never in body)
  const r11 = JSON.parse(responses.get(11)?.result?.content?.[0]?.text || '{}');
  assert.equal(r11.ok, true);
  assert.equal(r11.service_id, 'I-27');
  assert.equal(r11.has_anthropic_header, true);

  const r12 = JSON.parse(responses.get(12)?.result?.content?.[0]?.text || '{}');
  assert.equal(r12.ok, true);
  assert.equal(r12.service_id, 'I-29');
  assert.equal(r12.has_gemini_header, true);

  // Verify API-key argument smuggling is rejected without hitting network
  assert.equal(responses.get(13)?.result?.isError, true);
  assert.ok(String(responses.get(13)?.result?.content?.[0]?.text || '').includes('API_KEY_IN_ARGUMENTS_FORBIDDEN'));

  // Verify CloudCut Terraform v2 MCP tool happy path, missing-input guard, and credential-smuggling guard
  const r14 = JSON.parse(responses.get(14)?.result?.content?.[0]?.text || '{}');
  assert.equal(responses.get(14)?.result?.isError, false);
  assert.equal(r14.ok, true);
  assert.equal(r14.scan_id, 'cc_tf_0123456789abcdef');
  assert.equal(r14.engine, 'dexmond-cloudcut-terraform-v2');

  assert.equal(responses.get(15)?.result?.isError, true);
  assert.ok(String(responses.get(15)?.result?.content?.[0]?.text || '').includes('MISSING_TERRAFORM_INPUT'));

  assert.equal(responses.get(16)?.result?.isError, true);
  assert.ok(String(responses.get(16)?.result?.content?.[0]?.text || '').includes('API_KEY_IN_ARGUMENTS_FORBIDDEN'));

  // Oversized (>1 MiB) and path-traversal negative rejections for dexmond_cloudcut_terraform_scan
  assert.equal(responses.get(17)?.result?.isError, true);
  assert.ok(String(responses.get(17)?.result?.content?.[0]?.text || '').includes('PAYLOAD_TOO_LARGE'));

  assert.equal(responses.get(18)?.result?.isError, true);
  assert.ok(String(responses.get(18)?.result?.content?.[0]?.text || '').includes('INVALID_PATH_PARAM'));

  // I-10 (dexmond_orbital_lifetime) happy path & invalid norad_id rejection
  const r19 = JSON.parse(responses.get(19)?.result?.content?.[0]?.text || '{}');
  assert.equal(responses.get(19)?.result?.isError, false);
  assert.equal(r19.ok, true);
  assert.equal(r19.service_id, 'I-10');

  assert.equal(responses.get(20)?.result?.isError, true);
  assert.ok(String(responses.get(20)?.result?.content?.[0]?.text || '').includes('INVALID_PARAMS'));

  // I-31 (dexmond_connector_execute) happy path, path-traversal provider block, & credential smuggling block
  const r21 = JSON.parse(responses.get(21)?.result?.content?.[0]?.text || '{}');
  assert.equal(responses.get(21)?.result?.isError, false);
  assert.equal(r21.ok, true);
  assert.equal(r21.service_id, 'I-31');
  assert.equal(r21.has_connector_creds_header, true);
  assert.equal(r21.confirmed, false);

  assert.equal(responses.get(22)?.result?.isError, true);
  assert.ok(String(responses.get(22)?.result?.content?.[0]?.text || '').includes('INVALID_CONNECTOR_PROVIDER'));

  assert.equal(responses.get(23)?.result?.isError, true);
  assert.ok(String(responses.get(23)?.result?.content?.[0]?.text || '').includes('API_KEY_IN_ARGUMENTS_FORBIDDEN'));

  // I-32 (dexmond_connector_webhook_verify) happy path, smuggled webhook_secret block, & now_sec replay-tamper block
  const r24 = JSON.parse(responses.get(24)?.result?.content?.[0]?.text || '{}');
  assert.equal(responses.get(24)?.result?.isError, false);
  assert.equal(r24.ok, true);
  assert.equal(r24.service_id, 'I-32');
  assert.equal(r24.has_webhook_secret_header, true);

  assert.equal(responses.get(25)?.result?.isError, true);
  assert.ok(String(responses.get(25)?.result?.content?.[0]?.text || '').includes('API_KEY_IN_ARGUMENTS_FORBIDDEN'));

  assert.equal(responses.get(26)?.result?.isError, true);
  assert.ok(String(responses.get(26)?.result?.content?.[0]?.text || '').includes('FORBIDDEN_REPLAY_PARAM'));

  assert.equal(capturedRequests.length, 10);
  assert.equal(capturedRequests[0].auth, 'Bearer prolab-test-secret');
  assert.equal(capturedRequests[0].confirm, '');
  assert.equal(capturedRequests[1].confirm, 'true');
  assert.equal(capturedRequests[2].auth, 'Bearer sentinel-test-secret');
  assert.equal(capturedRequests[2].confirm, '');
  assert.equal(capturedRequests[3].confirm, 'true');
  assert.equal(capturedRequests[4].anthropicKey, SYNTHETIC_ANTHROPIC_KEY);
  assert.equal(capturedRequests[4].rawBody.includes(SYNTHETIC_ANTHROPIC_KEY), false);
  assert.equal(capturedRequests[5].geminiKey, SYNTHETIC_GEMINI_KEY);
  assert.equal(capturedRequests[5].rawBody.includes(SYNTHETIC_GEMINI_KEY), false);
  assert.equal(capturedRequests[6].method, 'POST');
  assert.equal(capturedRequests[6].url, '/v1/cloudcut/terraform/scan');
  assert.equal(capturedRequests[6].dexmondKey, 'dx_live_unit_mcp_test_key');
  assert.equal(capturedRequests[6].apiKey, 'dx_live_unit_mcp_test_key');
  assert.equal(capturedRequests[6].rawBody.includes('dx_live_unit_mcp_test_key'), false);
  assert.equal(capturedRequests[7].body?.service_id, 'I-10');
  assert.equal(capturedRequests[8].body?.service_id, 'I-31');
  assert.equal(capturedRequests[8].connectorCreds, SYNTHETIC_CONNECTOR_CREDS);
  assert.equal(capturedRequests[8].rawBody.includes(SYNTHETIC_CONNECTOR_CREDS), false);
  assert.equal(capturedRequests[9].body?.service_id, 'I-32');
  assert.equal(capturedRequests[9].webhookSecret, SYNTHETIC_WEBHOOK_SECRET);
  assert.equal(capturedRequests[9].rawBody.includes(SYNTHETIC_WEBHOOK_SECRET), false);

  // 2. SSRF Protection: non-loopback bridge URLs MUST fail closed
  const ssrfResponses = await runMcpSession(
    {
      PROLAB_BRIDGE_URL: 'http://169.254.169.254/latest/meta-data',
      PROLAB_BRIDGE_TOKEN: 'dummy',
      SENTINEL_BRIDGE_URL: 'https://evil.example.com',
      SENTINEL_BRIDGE_TOKEN: 'dummy',
    },
    [
      { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'dexmond_prolab_local_bridge', arguments: { operation: 'prolab.devices.list' } } },
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'dexmond_sentinel_edge_bridge', arguments: { endpoint: 'capabilities' } } },
    ]
  );
  assert.equal(ssrfResponses.get(1)?.result?.isError, true);
  assert.ok(String(ssrfResponses.get(1)?.result?.content?.[0]?.text || '').includes('SSRF_BLOCKED'));
  assert.equal(ssrfResponses.get(2)?.result?.isError, true);
  assert.ok(String(ssrfResponses.get(2)?.result?.content?.[0]?.text || '').includes('SSRF_BLOCKED'));

  console.log(
    `MCP STDIO HANDSHAKE PASS: ${init.serverInfo.name} v${init.serverInfo.version} ` +
    `(${tools.length} tools incl. all 47 live api.dexmond.com/mcp tools, ${prompts.length} prompts, ${resources.length} resources, BYOK env headers, cred-arg guard, loopback bridges & SSRF guard verified)`
  );
} finally {
  mockServer.close();
}

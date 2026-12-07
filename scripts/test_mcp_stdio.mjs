#!/usr/bin/env node
/**
 * Real MCP stdio JSON-RPC 2.0 end-to-end handshake & local loopback bridge verification:
 * Verifies initialize (v2.4.0), tools/list (28 tools incl. Unified API v1.4 AUTODRONE/discovery tools & loopback ProLab/Sentinel bridges,
 * zero internal-only polyclaw), prompts/list (4), prompts/get, resources/list (3), resources/read,
 * live 127.0.0.1 loopback bridge calls with confirmation-header enforcement, and SSRF rejection.
 */
import { spawn } from 'node:child_process';
import http from 'node:http';
import assert from 'node:assert/strict';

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

// Ephemeral loopback mock server acting as both ProLab & Sentinel bridges
const capturedRequests = [];
const mockServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c.toString('utf8'); });
  req.on('end', () => {
    capturedRequests.push({
      method: req.method,
      url: req.url,
      auth: req.headers.authorization || '',
      confirm: req.headers['x-dexmond-confirm-action'] || '',
      body: body ? JSON.parse(body) : null,
    });
    if (req.url === '/v1/execute') {
      const parsed = JSON.parse(body || '{}');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, bridge: 'prolab', operation: parsed.operation, confirmed: req.headers['x-dexmond-confirm-action'] === 'true' }));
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

try {
  // 1. Standard handshake + loopback bridge calls
  const responses = await runMcpSession(
    {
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
    ]
  );

  const init = responses.get(1)?.result;
  assert.equal(init?.serverInfo?.name, 'dexmond-mcp');
  assert.equal(init?.serverInfo?.version, '2.7.1');
  assert.ok(init?.capabilities?.tools && init?.capabilities?.prompts && init?.capabilities?.resources);

  const tools = responses.get(2)?.result?.tools || [];
  assert.equal(tools.length, 34, `Expected 34 tools, got ${tools.length}`);
  assert.ok(tools.some((t) => t.name === 'dexmond_mcp_audit'), 'Missing v2.7.0 dexmond_mcp_audit tool');
  for (const t of tools) {
    assert.ok(t.annotations, `Tool ${t.name} missing MCP annotations`);
    assert.equal(typeof t.annotations.title, 'string', `Tool ${t.name} missing annotations.title`);
    assert.equal(typeof t.annotations.readOnlyHint, 'boolean', `Tool ${t.name} missing annotations.readOnlyHint`);
    assert.equal(typeof t.annotations.destructiveHint, 'boolean', `Tool ${t.name} missing annotations.destructiveHint`);
    assert.equal(typeof t.annotations.idempotentHint, 'boolean', `Tool ${t.name} missing annotations.idempotentHint`);
    assert.equal(typeof t.annotations.openWorldHint, 'boolean', `Tool ${t.name} missing annotations.openWorldHint`);
  }
  assert.ok(tools.some((t) => t.name === 'dexmond_discover_modules'));
  assert.ok(tools.some((t) => t.name === 'dexmond_prolab_local_bridge'));
  assert.ok(tools.some((t) => t.name === 'dexmond_sentinel_edge_bridge'));
  assert.ok(!tools.some((t) => t.name === 'dexmond_polyclaw_analyze'), 'Internal-only polyclaw must not be exposed in MCP');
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
  ]) {
    const found = tools.find((t) => t.name === name);
    assert.ok(found, `Missing expected v2.5.0 MCP tool: ${name}`);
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

  assert.equal(capturedRequests.length, 4);
  assert.equal(capturedRequests[0].auth, 'Bearer prolab-test-secret');
  assert.equal(capturedRequests[0].confirm, '');
  assert.equal(capturedRequests[1].confirm, 'true');
  assert.equal(capturedRequests[2].auth, 'Bearer sentinel-test-secret');
  assert.equal(capturedRequests[2].confirm, '');
  assert.equal(capturedRequests[3].confirm, 'true');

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
    `(${tools.length} tools, ${prompts.length} prompts, ${resources.length} resources, loopback ProLab/Sentinel bridges & SSRF guard verified)`
  );
} finally {
  mockServer.close();
}

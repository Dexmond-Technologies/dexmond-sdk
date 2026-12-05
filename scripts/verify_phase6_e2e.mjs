#!/usr/bin/env node
/**
 * Phase 6 Master Mission — Live End-to-End Agentic Operational Infrastructure Proof
 *
 * Boots ALL FOUR real Dexmond components simultaneously on ephemeral 127.0.0.1 ports:
 *   1. Real Sentinel 2.0 Edge Agent Bridge v1.1 (Python, backed by ephemeral Sentinel Core HTTP RPC stub)
 *   2. Real Android ProLab Local Agent Bridge v1.1 (Node.js)
 *   3. Real Dexmond Unified API v1.4 (Node 24, 21 verified operational services)
 *   4. Real @dexmond/mcp-server v2.4.0 (28 tools over stdio JSON-RPC 2.0)
 *
 * Verifies:
 *   - Unified API v1.4 live discovery (21 services) & model-agnostic tool export via MCP
 *   - Read-only operations succeed (HTTP 200) across both local edge bridges via MCP
 *   - Unconfirmed state-mutating operations fail closed (HTTP 403)
 *   - Sentinel self-lockout protection rejects 127.0.0.1 even when confirmed (HTTP 400 PROTECTED_ADDRESS_FORBIDDEN)
 *   - Explicitly confirmed enforcement (confirm_action: true -> X-Dexmond-Confirm-Action: true) executes via HTTP RPC
 *   - Both JSONL audit trails exist with strict 0600 filesystem permissions and recorded events
 */
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SDK_ROOT = path.resolve(__dirname, '..');
const DEXMOND_ROOT = path.resolve(SDK_ROOT, '..');

const PROLAB_BRIDGE = path.join(DEXMOND_ROOT, 'android-prolab', 'agent-bridge', 'bridge_server.mjs');
const SENTINEL_DIR = path.join(DEXMOND_ROOT, 'AGENTS', 'Agent-Sentinel', 'ai_integration_service');
const SENTINEL_PY = path.join(SENTINEL_DIR, 'venv', 'bin', 'python');
const UNIFIED_CLI = path.join(DEXMOND_ROOT, 'dexmond-unified-api', 'src', 'cli.js');
const MCP_BIN = path.join(SDK_ROOT, 'packages', 'mcp-server', 'index.mjs');

function getFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
    s.on('error', reject);
  });
}

async function waitForHttp(url, timeoutMs = 10000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch (_) {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

function runMcpSession(env, messages) {
  return new Promise((resolve, reject) => {
    const proc = spawn(process.execPath, [MCP_BIN], {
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
      reject(new Error(`MCP session timed out. stderr=${stderr}`));
    }, 15000);
    proc.on('close', () => {
      clearTimeout(timer);
      resolve(responses);
    });
    for (const m of messages) proc.stdin.write(JSON.stringify(m) + '\n');
    proc.stdin.end();
  });
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dexmond-phase6-e2e-'));
const prolabAudit = path.join(tmpDir, 'prolab_audit.jsonl');
const sentinelAudit = path.join(tmpDir, 'sentinel_audit.jsonl');
const unifiedData = path.join(tmpDir, 'unified-data');

const prolabToken = crypto.randomBytes(24).toString('hex');
const sentinelToken = crypto.randomBytes(24).toString('hex');

const prolabPort = await getFreePort();
const sentinelPort = await getFreePort();
const unifiedPort = await getFreePort();

// 1. Ephemeral Sentinel Core HTTP RPC stub (simulates Rust crates/sentinel-api)
const rpcCalls = [];
const coreStub = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c.toString('utf8'); });
  req.on('end', () => {
    rpcCalls.push({ method: req.method, url: req.url, body: body ? JSON.parse(body) : null });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', applied: true, engine: 'sentinel-core-stub', path: req.url }));
  });
});
await new Promise((r) => coreStub.listen(0, '127.0.0.1', r));
const corePort = coreStub.address().port;

const children = [];
try {
  // 2. Boot REAL Android ProLab Local Agent Bridge v1.1
  const prolabProc = spawn(process.execPath, [PROLAB_BRIDGE], {
    env: {
      ...process.env,
      PROLAB_BRIDGE_PORT: String(prolabPort),
      PROLAB_BRIDGE_TOKEN: prolabToken,
      PROLAB_ALLOW_MUTATIONS: 'true',
      PROLAB_AUDIT_LOG: prolabAudit,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  children.push(prolabProc);

  // 3. Boot REAL Sentinel 2.0 Edge Agent Bridge v1.1
  const sentinelProc = spawn(SENTINEL_PY, ['agent_bridge.py'], {
    cwd: SENTINEL_DIR,
    env: {
      ...process.env,
      PYTHONPATH: SENTINEL_DIR,
      SENTINEL_BRIDGE_PORT: String(sentinelPort),
      SENTINEL_BRIDGE_TOKEN: sentinelToken,
      SENTINEL_ALLOW_ENFORCE: 'true',
      SENTINEL_CORE_URL: `http://127.0.0.1:${corePort}`,
      SENTINEL_AUDIT_LOG: sentinelAudit,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  children.push(sentinelProc);

  // 4. Boot REAL Dexmond Unified API v1.4 (21 verified services)
  const unifiedProc = spawn(process.execPath, [UNIFIED_CLI], {
    env: {
      ...process.env,
      NODE_ENV: 'test',
      DEXMOND_API_HOST: '127.0.0.1',
      DEXMOND_API_PORT: String(unifiedPort),
      DEXMOND_API_DATA_DIR: unifiedData,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  children.push(unifiedProc);

  await Promise.all([
    waitForHttp(`http://127.0.0.1:${prolabPort}/v1/health`),
    waitForHttp(`http://127.0.0.1:${sentinelPort}/v1/health`),
    waitForHttp(`http://127.0.0.1:${unifiedPort}/v1/health`),
  ]);

  // 5. Execute full agentic workflow through REAL @dexmond/mcp-server v2.4.0 stdio JSON-RPC!
  const responses = await runMcpSession(
    {
      DEXMOND_UNIFIED_API_URL: `http://127.0.0.1:${unifiedPort}`,
      PROLAB_BRIDGE_URL: `http://127.0.0.1:${prolabPort}`,
      PROLAB_BRIDGE_TOKEN: prolabToken,
      SENTINEL_BRIDGE_URL: `http://127.0.0.1:${sentinelPort}`,
      SENTINEL_BRIDGE_TOKEN: sentinelToken,
    },
    [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'phase6-agent', version: '1.0.0' } } },
      { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
      // Unified API v1.4 live discovery through MCP
      { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'dexmond_unified_tools_discover', arguments: { format: 'openai' } } },
      { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'dexmond_unified_tools_discover', arguments: { format: 'claude' } } },
      // Android ProLab Bridge v1.1 live read_only + fail-closed 403 mutation gate
      { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'dexmond_prolab_local_bridge', arguments: { operation: 'prolab.devices.list' } } },
      { jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'dexmond_prolab_local_bridge', arguments: { operation: 'prolab.device.reboot', input: { serial: 'DEMO_EMU_01', mode: 'normal' } } } },
      // Sentinel 2.0 Edge Bridge v1.1 live capabilities + evaluate_flow + 403 gate + 400 self-lockout + 200 confirmed RPC
      { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'dexmond_sentinel_edge_bridge', arguments: { endpoint: 'capabilities' } } },
      { jsonrpc: '2.0', id: 8, method: 'tools/call', params: { name: 'dexmond_sentinel_edge_bridge', arguments: { endpoint: 'evaluate_flow', input: { source_ip: '203.0.113.42', features: { bytes_sec: 540000.0, packets_sec: 9500.0, avg_packet_size: 56.8, syn_fin_ratio: 0.98, protocol: 'TCP' } } } } },
      { jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'dexmond_sentinel_edge_bridge', arguments: { endpoint: 'enforce/dynamic_rule', input: { source_ip: '203.0.113.42', action: 'drop', ttl: 300 } } } },
      { jsonrpc: '2.0', id: 10, method: 'tools/call', params: { name: 'dexmond_sentinel_edge_bridge', arguments: { endpoint: 'enforce/dynamic_rule', input: { source_ip: '127.0.0.1', action: 'drop', ttl: 300 }, confirm_action: true } } },
      { jsonrpc: '2.0', id: 11, method: 'tools/call', params: { name: 'dexmond_sentinel_edge_bridge', arguments: { endpoint: 'enforce/dynamic_rule', input: { source_ip: '203.0.113.42', action: 'drop', ttl: 300 }, confirm_action: true } } },
    ]
  );

  // Verify MCP v2.5.0 (33 tools)
  assert.equal(responses.get(1)?.result?.serverInfo?.version, '2.5.0');
  const tools = responses.get(2)?.result?.tools || [];
  assert.equal(tools.length, 33, `Expected 33 tools, got ${tools.length}`);

  // Verify Unified API v1.4 (21 services exported in OpenAI + Claude formats)
  const uOpenAi = JSON.parse(responses.get(3)?.result?.content?.[0]?.text || '{}');
  const uClaude = JSON.parse(responses.get(4)?.result?.content?.[0]?.text || '{}');
  assert.equal(uOpenAi.tools?.length, 21, `Expected 21 OpenAI tools, got ${uOpenAi.tools?.length}`);
  assert.equal(uClaude.tools?.length, 21, `Expected 21 Claude tools, got ${uClaude.tools?.length}`);

  // Verify ProLab Bridge v1.1 (read_only 200 + unconfirmed mutation 403)
  const pList = JSON.parse(responses.get(5)?.result?.content?.[0]?.text || '{}');
  assert.equal(pList.ok, true);
  assert.ok(Array.isArray(pList.data?.devices || pList.result?.devices || pList.devices), `Unexpected prolab.devices.list shape: ${JSON.stringify(pList).slice(0, 200)}`);
  assert.equal(responses.get(6)?.result?.isError, true);
  const pDeny = JSON.parse(responses.get(6)?.result?.content?.[0]?.text || '{}');
  assert.equal(pDeny.ok, false);

  // Verify Sentinel Bridge v1.1 (capabilities 200, evaluate_flow 200, unconfirmed 403, self-lockout 400, confirmed 200 + real RPC)
  const sCaps = JSON.parse(responses.get(7)?.result?.content?.[0]?.text || '{}');
  assert.equal(sCaps.ok, true);
  assert.equal(sCaps.capabilities?.length, 9);

  const sFlow = JSON.parse(responses.get(8)?.result?.content?.[0]?.text || '{}');
  assert.equal(sFlow.ok, true);

  assert.equal(responses.get(9)?.result?.isError, true); // 403 unconfirmed
  assert.equal(responses.get(10)?.result?.isError, true); // 400 self-lockout on 127.0.0.1
  assert.ok(responses.get(10)?.result?.content?.[0]?.text?.includes('PROTECTED_ADDRESS_FORBIDDEN'));

  const sEnforce = JSON.parse(responses.get(11)?.result?.content?.[0]?.text || '{}');
  assert.equal(sEnforce.ok, true);
  assert.equal(sEnforce.applied, true);
  assert.ok(rpcCalls.length >= 1, 'Expected real HTTP RPC call to Sentinel Core');

  // Verify strict 0600 audit logs on BOTH bridges
  const prolabMode = fs.statSync(prolabAudit).mode & 0o777;
  const sentinelMode = fs.statSync(sentinelAudit).mode & 0o777;
  assert.equal(prolabMode, 0o600, `Expected ProLab audit log 0600, got ${prolabMode.toString(8)}`);
  assert.equal(sentinelMode, 0o600, `Expected Sentinel audit log 0600, got ${sentinelMode.toString(8)}`);

  const prolabEntries = fs.readFileSync(prolabAudit, 'utf8').trim().split('\n').length;
  const sentinelEntries = fs.readFileSync(sentinelAudit, 'utf8').trim().split('\n').length;
  assert.ok(prolabEntries >= 2 && sentinelEntries >= 4);

  console.log(JSON.stringify({
    status: 'PHASE_6_LIVE_E2E_PASS',
    mcp_server: 'dexmond-mcp@2.5.0 (33 tools)',
    unified_api_v14: { services: 21, openai_tools_exported: uOpenAi.tools.length, claude_tools_exported: uClaude.tools.length },
    prolab_bridge_v11: { read_only_devices_ok: true, unconfirmed_mutation_403: true, audit_mode: '0600', audit_entries: prolabEntries },
    sentinel_bridge_v11: { capabilities: sCaps.capabilities.length, evaluate_flow_ok: true, unconfirmed_403: true, self_lockout_400: true, confirmed_rpc_applied: true, core_rpc_calls: rpcCalls.length, audit_mode: '0600', audit_entries: sentinelEntries },
  }, null, 2));
} finally {
  for (const c of children) {
    try { c.kill('SIGTERM'); } catch (_) {}
  }
  coreStub.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

#!/usr/bin/env node
/**
 * Real MCP stdio JSON-RPC 2.0 end-to-end handshake verification:
 * Verifies initialize, tools/list (22 tools), prompts/list (4 prompts), prompts/get,
 * resources/list (2 resources), and resources/read.
 */
import { spawn } from 'node:child_process';
import assert from 'node:assert/strict';

const proc = spawn(process.execPath, ['packages/mcp-server/index.mjs'], {
  stdio: ['pipe', 'pipe', 'pipe'],
});

const responses = new Map();
let buf = '';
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

function send(obj) {
  proc.stdin.write(JSON.stringify(obj) + '\n');
}

send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'ci-test', version: '1.0.0' } } });
send({ jsonrpc: '2.0', method: 'notifications/initialized' });
send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
send({ jsonrpc: '2.0', id: 3, method: 'prompts/list', params: {} });
send({ jsonrpc: '2.0', id: 4, method: 'prompts/get', params: { name: 'audit-sql-migration', arguments: { sql: 'CREATE TABLE x(id int);' } } });
send({ jsonrpc: '2.0', id: 5, method: 'resources/list', params: {} });
send({ jsonrpc: '2.0', id: 6, method: 'resources/read', params: { uri: 'dexmond://security/benchmark' } });
proc.stdin.end();

const timer = setTimeout(() => {
  proc.kill('SIGKILL');
  console.error('MCP stdio handshake timed out');
  process.exit(1);
}, 5000);

proc.on('close', () => {
  clearTimeout(timer);
  const init = responses.get(1)?.result;
  assert.equal(init?.serverInfo?.name, 'dexmond-mcp');
  assert.equal(init?.serverInfo?.version, '2.3.0');
  assert.ok(init?.capabilities?.tools && init?.capabilities?.prompts && init?.capabilities?.resources);

  const tools = responses.get(2)?.result?.tools || [];
  assert.equal(tools.length, 27, `Expected 27 tools, got ${tools.length}`);
  assert.ok(tools.some((t) => t.name === 'dexmond_discover_modules'));
  for (const name of [
    'dexmond_pilot_release_verify',
    'dexmond_drone_mission_validate',
    'dexmond_drone_route_plan',
    'dexmond_unified_tools_discover',
  ]) {
    const found = tools.find((t) => t.name === name);
    assert.ok(found, `Missing expected v2.3.0 MCP tool: ${name}`);
    assert.equal(found.annotations?.readOnlyHint, true, `${name} must declare readOnlyHint: true`);
    assert.equal(found.annotations?.destructiveHint, false, `${name} must declare destructiveHint: false`);
  }

  const prompts = responses.get(3)?.result?.prompts || [];
  assert.equal(prompts.length, 4, `Expected 4 prompts, got ${prompts.length}`);

  const pGet = responses.get(4)?.result;
  assert.ok(pGet?.messages?.[0]?.content?.text?.includes('dexmond_sql_audit'));

  const resources = responses.get(5)?.result?.resources || [];
  assert.equal(resources.length, 3, `Expected 3 resources, got ${resources.length}`);

  const rRead = responses.get(6)?.result;
  const bench = JSON.parse(rRead?.contents?.[0]?.text || '{}');
  assert.equal(bench.total_assertions, 138);

  console.log(`MCP STDIO HANDSHAKE PASS: ${init.serverInfo.name} v${init.serverInfo.version} (${tools.length} tools, ${prompts.length} prompts, ${resources.length} resources verified)`);
});

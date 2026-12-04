#!/usr/bin/env node
/**
 * Real MCP stdio JSON-RPC 2.0 handshake & tool-catalog verification for @dexmond/mcp-server.
 */
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverPath = path.resolve(__dirname, '../packages/mcp-server/index.mjs');

const proc = spawn(process.execPath, [serverPath], {
  stdio: ['pipe', 'pipe', 'pipe'],
  env: { ...process.env, DEXMOND_API_KEY: 'dx_live_test_handshake_only' },
});

let buf = '';
const responses = new Map();

proc.stdout.on('data', (chunk) => {
  buf += chunk.toString('utf8');
  let nl;
  while ((nl = buf.indexOf('\n')) !== -1) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (!line) continue;
    try {
      const msg = JSON.parse(line);
      if (msg.id !== undefined) responses.set(msg.id, msg);
    } catch (_) {}
  }
});

function send(msg) {
  proc.stdin.write(JSON.stringify(msg) + '\n');
}

async function waitFor(id, timeoutMs = 4000) {
  const t0 = Date.now();
  while (!responses.has(id)) {
    if (Date.now() - t0 > timeoutMs) throw new Error(`Timed out waiting for MCP response id=${id}`);
    await new Promise((r) => setTimeout(r, 25));
  }
  return responses.get(id);
}

try {
  send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'dexmond-ci', version: '1.0.0' } } });
  const initRes = await waitFor(1);
  if (!initRes?.result?.serverInfo?.name) throw new Error('Invalid initialize response: ' + JSON.stringify(initRes));

  send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  const toolsRes = await waitFor(2);
  const tools = toolsRes?.result?.tools || [];
  if (tools.length !== 22) throw new Error(`Expected 22 MCP tools, got ${tools.length}`);

  for (const t of tools) {
    if (!t.name || !t.description || !t.inputSchema) {
      throw new Error(`Malformed tool schema: ${JSON.stringify(t)}`);
    }
  }
  console.log(`MCP STDIO HANDSHAKE PASS: ${initRes.result.serverInfo.name} v${initRes.result.serverInfo.version} (${tools.length} tools verified)`);
} finally {
  proc.kill('SIGTERM');
}

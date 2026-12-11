#!/usr/bin/env node
/**
 * dexmond-edge-bridge CLI v1.0.0 — Hardened 127.0.0.1-Only Loopback EdgeBridge Daemon
 */
import fs from 'node:fs';
import { createEdgeBridgeServer } from '../lib/bridge.mjs';

const args = process.argv.slice(2);
let port = Number(process.env.DEXMOND_EDGE_PORT || 8795);
let host = process.env.DEXMOND_EDGE_HOST || '127.0.0.1';
let tokenFile = null;

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--port') port = Number(args[++i]) || 8795;
  else if (args[i] === '--host') host = args[++i];
  else if (args[i] === '--token-file') tokenFile = args[++i];
  else if (args[i] === '-h' || args[i] === '--help') {
    console.error('Usage: dexmond-edge-bridge [--host 127.0.0.1|::1] [--port 8795] [--token-file /path/to/token]');
    process.exit(0);
  }
}

const bridge = createEdgeBridgeServer({
  host,
  token: process.env.DEXMOND_EDGE_TOKEN || undefined,
});

if (tokenFile) {
  fs.writeFileSync(tokenFile, bridge.token + '\n', { mode: 0o600 });
}

const addr = await bridge.listen(port);
console.error(`[dexmond-edge-bridge] Listening strictly on http://${bridge.bindHost}:${addr.port} (loopback-only, DNS-rebinding & CSRF protected)`);
if (!process.env.DEXMOND_EDGE_TOKEN && !tokenFile) {
  console.error(`[dexmond-edge-bridge] Ephemeral session token generated (${bridge.token.length} hex chars). Pass --token-file <0600-path> or DEXMOND_EDGE_TOKEN env to share with local MCP clients.`);
}

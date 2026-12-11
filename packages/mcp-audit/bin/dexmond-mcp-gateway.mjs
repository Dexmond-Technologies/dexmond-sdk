#!/usr/bin/env node
/**
 * dexmond-mcp-gateway CLI v1.1.0 — Runtime MCP Security Gateway (Zero Dependencies)
 *
 * Usage:
 *   dexmond-mcp-gateway [--lock mcp-lock.json] [--secret-mode redact|block] [--block-on high|critical] [--server-name name] -- <upstream-cmd> [args...]
 */
import { McpSecurityGatewayPolicy, startStdioMcpGateway } from '../lib/gateway.mjs';

function printHelp() {
  console.error(`dexmond-mcp-gateway v1.1.0 — Runtime MCP Security Firewall & Lockfile Enforcer

Usage:
  dexmond-mcp-gateway [options] -- <upstream-command> [upstream-args...]

Options:
  --lock <file>              Enforce mcp-lock.json tool hashes at runtime (blocks rug pulls)
  --server-name <name>       Server name key inside mcp-lock.json (default: upstream)
  --secret-mode <mode>       Outbound secret handling: redact (default) or block
  --block-on <severity>      Quarantine tools at >= critical|high|medium (default: high)
  -h, --help                 Show help`);
}

const argv = process.argv.slice(2);
const sepIdx = argv.indexOf('--');
const flagArgs = sepIdx === -1 ? argv : argv.slice(0, sepIdx);
const cmdArgs = sepIdx === -1 ? [] : argv.slice(sepIdx + 1);

let lockFile = null;
let serverName = 'upstream';
let secretMode = 'redact';
let blockOn = 'high';

for (let i = 0; i < flagArgs.length; i++) {
  const a = flagArgs[i];
  if (a === '-h' || a === '--help') {
    printHelp();
    process.exit(0);
  } else if (a === '--lock') {
    lockFile = flagArgs[++i];
  } else if (a === '--server-name') {
    serverName = flagArgs[++i] || 'upstream';
  } else if (a === '--secret-mode') {
    secretMode = flagArgs[++i] || 'redact';
  } else if (a === '--block-on') {
    blockOn = flagArgs[++i] || 'high';
  } else {
    console.error(`Unknown gateway option: ${a}`);
    process.exit(1);
  }
}

if (cmdArgs.length === 0) {
  printHelp();
  process.exit(1);
}

const policy = new McpSecurityGatewayPolicy({
  serverName,
  lockFile,
  secretMode,
  blockOn,
  onEvent: (ev) => {
    process.stderr.write(`[dexmond-mcp-gateway] ${JSON.stringify(ev)}\n`);
  },
});

const child = startStdioMcpGateway({
  upstreamCommand: cmdArgs[0],
  upstreamArgs: cmdArgs.slice(1),
  policy,
});

child.on('exit', (code) => {
  process.exit(code ?? 0);
});

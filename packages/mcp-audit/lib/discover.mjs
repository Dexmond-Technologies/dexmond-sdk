/**
 * Safe MCP Config Auto-Discovery & Opt-In Live Server Inspection (Zero Dependencies)
 *
 * Security invariants:
 *  - Auto-discovery ONLY reads known MCP config files (never .env, SSH keys, or vaults).
 *  - NEVER automatically executes commands found inside MCP config files.
 *  - Live `--stdio` and `--url` probes run ONLY when explicitly passed on the CLI.
 *  - Remote `--url` blocks link-local cloud metadata IPs (169.254.169.254 / fd00:ec2::254).
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

const PROJECT_CANDIDATES = [
  '.cursor/mcp.json',
  '.mcp.json',
  '.vscode/mcp.json',
  '.windsurf/mcp.json',
  'mcp.json',
  'claude_desktop_config.json',
];

function getGlobalCandidates(homeDir = os.homedir()) {
  return [
    path.join(homeDir, '.cursor', 'mcp.json'),
    path.join(homeDir, '.claude.json'),
    path.join(homeDir, '.config', 'Claude', 'claude_desktop_config.json'),
    path.join(homeDir, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
    path.join(homeDir, '.codeium', 'windsurf', 'mcp_config.json'),
    path.join(homeDir, '.vscode', 'mcp.json'),
  ];
}

export function discoverMcpConfigFiles(options = {}) {
  const cwd = options.cwd || process.cwd();
  const includeGlobal = Boolean(options.includeGlobal);
  const explicitPaths = Array.isArray(options.explicitPaths) ? options.explicitPaths : [];

  const found = [];
  const seen = new Set();

  const tryAdd = (p) => {
    const abs = path.resolve(cwd, p);
    if (seen.has(abs)) return;
    if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
      seen.add(abs);
      found.push(abs);
    }
  };

  if (explicitPaths.length > 0) {
    for (const p of explicitPaths) {
      const abs = path.resolve(cwd, p);
      if (!fs.existsSync(abs)) {
        throw new Error(`Target path not found: ${p}`);
      }
      const st = fs.statSync(abs);
      if (st.isFile()) {
        tryAdd(abs);
      } else if (st.isDirectory()) {
        for (const rel of PROJECT_CANDIDATES) tryAdd(path.join(abs, rel));
      }
    }
  } else {
    for (const rel of PROJECT_CANDIDATES) tryAdd(path.join(cwd, rel));
  }

  if (includeGlobal) {
    for (const gp of getGlobalCandidates(options.homeDir)) tryAdd(gp);
  }

  return found;
}

export function loadJsonFile(filePath) {
  const raw = fs.readFileSync(filePath, 'utf8');
  return JSON.parse(raw);
}

/**
 * Split a CLI command string respecting single and double quotes (no shell invocation).
 */
export function splitCommandArgs(cmdLine) {
  const tokens = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < cmdLine.length; i++) {
    const ch = cmdLine[i];
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur);
        cur = '';
      }
    } else {
      cur += ch;
    }
  }
  if (cur) tokens.push(cur);
  return tokens;
}

/**
 * Opt-in JSON-RPC 2.0 stdio probe: initialize -> notifications/initialized -> tools/list.
 */
export function probeStdioMcpServer(cmdLine, options = {}) {
  const timeoutMs = options.timeoutMs || 8000;
  const tokens = Array.isArray(cmdLine) ? cmdLine : splitCommandArgs(String(cmdLine || ''));
  if (!tokens.length) throw new Error('Empty --stdio command');

  const [command, ...args] = tokens;
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: false,
      env: { ...process.env },
    });

    let stdoutBuf = '';
    let stderrBuf = '';
    let settled = false;

    const finish = (err, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        child.kill('SIGTERM');
      } catch (killErr) {
        if (killErr?.code !== 'ESRCH') {
          stderrBuf += `\n[teardown] ${killErr?.message || killErr}`;
        }
      }
      if (err) reject(err);
      else resolve(result);
    };

    const timer = setTimeout(() => {
      finish(new Error(`Timed out after ${timeoutMs}ms waiting for MCP tools/list from "${command}"`));
    }, timeoutMs);

    child.on('error', (err) => finish(err));
    child.stderr.on('data', (chunk) => { stderrBuf += chunk.toString('utf8'); });

    let initDone = false;
    child.stdout.on('data', (chunk) => {
      stdoutBuf += chunk.toString('utf8');
      const lines = stdoutBuf.split('\n');
      stdoutBuf = lines.pop() || '';
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line || !line.startsWith('{')) continue;
        let msg;
        try { msg = JSON.parse(line); } catch { continue; }
        if (msg.id === 1 && !initDone) {
          initDone = true;
          child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
          child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) + '\n');
        } else if (msg.id === 2) {
          if (msg.error) {
            finish(new Error(`MCP tools/list error: ${msg.error.message || JSON.stringify(msg.error)}`));
          } else {
            const tools = Array.isArray(msg.result?.tools) ? msg.result.tools : [];
            finish(null, {
              command,
              args,
              serverInfo: msg.result?.serverInfo || null,
              tools,
              stderr: stderrBuf.trim(),
            });
          }
        }
      }
    });

    child.on('exit', (code) => {
      if (!settled) {
        finish(new Error(`MCP stdio server exited early (code ${code}): ${stderrBuf.slice(0, 300)}`));
      }
    });

    // Send initialize handshake
    child.stdin.write(JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-06-18',
        capabilities: {},
        clientInfo: { name: 'dexmond-mcp-audit', version: '1.0.0' },
      },
    }) + '\n');
  });
}

/**
 * Opt-in Streamable HTTP remote MCP probe (`POST <url>` JSON-RPC `tools/list`).
 */
export async function probeRemoteMcpServer(urlStr, options = {}) {
  const parsed = new URL(urlStr);
  if (!['https:', 'http:'].includes(parsed.protocol)) {
    throw new Error(`Unsupported MCP URL protocol: ${parsed.protocol}`);
  }
  const host = parsed.hostname.toLowerCase();
  if (host === '169.254.169.254' || host === 'metadata.google.internal' || host === 'fd00:ec2::254') {
    throw new Error(`Refusing SSRF probe to cloud metadata host: ${host}`);
  }

  const timeoutMs = options.timeoutMs || 10000;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(parsed.toString(), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        ...(options.headers || {}),
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/list',
        params: {},
      }),
      signal: ctrl.signal,
    });
    const text = await res.text();
    if (!res.ok) throw new Error(`Remote MCP HTTP ${res.status}: ${text.slice(0, 200)}`);

    // Support direct JSON or SSE `data: {...}`
    let parsedBody = null;
    try {
      parsedBody = JSON.parse(text);
    } catch {
      const dataLine = text.split('\n').find((l) => l.startsWith('data:'));
      if (dataLine) parsedBody = JSON.parse(dataLine.slice(5).trim());
    }
    if (!parsedBody) throw new Error('Unable to parse JSON-RPC response from remote MCP server');
    if (parsedBody.error) throw new Error(parsedBody.error.message || 'Remote MCP returned error');
    const tools = Array.isArray(parsedBody.result?.tools) ? parsedBody.result.tools : [];
    return { url: parsed.toString(), tools };
  } finally {
    clearTimeout(timer);
  }
}

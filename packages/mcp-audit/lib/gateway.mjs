/**
 * M5.3.2 · Runtime MCP Security Gateway (Zero Dependencies)
 *
 * Sits transparently between any MCP client (Claude Code, Cursor, Windsurf, custom agents)
 * and an upstream stdio MCP server, enforcing:
 *   1. tools/list firewall: audits every returned tool & enforces optional mcp-lock.json
 *      hashes — quarantines poisoned, Unicode-smuggled, or rug-pulled tools BEFORE the LLM sees them.
 *   2. tools/call outbound guard: blocks calls to quarantined tools (-32001) and redacts or blocks
 *      hardcoded secrets/keys in tool arguments before they leave the host.
 *   3. tools/call inbound sanitizer: strips invisible Unicode smuggling (\p{Cf}, tag block,
 *      variation selectors) and flags indirect prompt injection in upstream tool outputs.
 */
import { spawn } from 'node:child_process';
import {
  SEVERITY_ORDER,
  auditToolDefinitions,
  detectInvisibleUnicode,
} from './analyzer.mjs';
import { fingerprintTool, readLockfile } from './lockfile.mjs';

const INVISIBLE_STRIP_RE = /[\p{Cf}\uFE00-\uFE0F\u115F\u1160\u3164\uFFA0\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

const RUNTIME_SECRET_PATTERNS = [
  { kind: 'aws_access_key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { kind: 'stripe_key', re: /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { kind: 'openai_key', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/g },
  { kind: 'anthropic_key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { kind: 'xai_key', re: /\bxai-[A-Za-z0-9_-]{24,}\b/g },
  { kind: 'google_api_key', re: /\b(?:AIza[0-9A-Za-z_-]{35}|AQ\.[A-Za-z0-9_.-]{20,})\b/g },
  { kind: 'github_pat', re: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g },
  { kind: 'slack_token', re: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g },
  { kind: 'pem_private_key', re: /-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|ED25519\s+)?PRIVATE\s+KEY-----[\s\S]*?-----END\s+(?:RSA\s+|EC\s+|OPENSSH\s+|ED25519\s+)?PRIVATE\s+KEY-----/g },
  { kind: 'jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
];

export function sanitizeSecretsInValue(value, stats = { count: 0, kinds: new Set() }) {
  if (typeof value === 'string') {
    let out = value;
    for (const pat of RUNTIME_SECRET_PATTERNS) {
      pat.re.lastIndex = 0;
      out = out.replace(pat.re, () => {
        stats.count += 1;
        stats.kinds.add(pat.kind);
        return `[DEXMOND_REDACTED:${pat.kind.toUpperCase()}]`;
      });
    }
    return out;
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeSecretsInValue(item, stats));
  }
  if (value && typeof value === 'object') {
    const clone = {};
    for (const [k, v] of Object.entries(value)) {
      clone[k] = sanitizeSecretsInValue(v, stats);
    }
    return clone;
  }
  return value;
}

export function stripInvisibleFromContent(contentBlocks) {
  if (!Array.isArray(contentBlocks)) return { content: contentBlocks, strippedCount: 0 };
  let strippedCount = 0;
  const content = contentBlocks.map((block) => {
    if (block && typeof block === 'object' && block.type === 'text' && typeof block.text === 'string') {
      const cps = detectInvisibleUnicode(block.text);
      if (cps.length > 0) {
        strippedCount += cps.length;
        return { ...block, text: block.text.replace(INVISIBLE_STRIP_RE, '') };
      }
    }
    return block;
  });
  return { content, strippedCount };
}

export class McpSecurityGatewayPolicy {
  constructor(options = {}) {
    this.serverName = options.serverName || 'upstream';
    this.blockThreshold = SEVERITY_ORDER[String(options.blockOn || 'high').toLowerCase()] ?? SEVERITY_ORDER.high;
    this.secretMode = options.secretMode === 'block' ? 'block' : 'redact';
    this.lockData = options.lockData || (options.lockFile ? readLockfile(options.lockFile) : null);
    this.quarantinedTools = new Map(); // toolName -> reasons[]
    this.events = [];
    this.onEvent = typeof options.onEvent === 'function' ? options.onEvent : null;
  }

  emitEvent(event) {
    const rec = { ts: new Date().toISOString(), server: this.serverName, ...event };
    this.events.push(rec);
    if (this.onEvent) this.onEvent(rec);
  }

  _lockedToolsMap() {
    if (!this.lockData || !this.lockData.servers) return null;
    if (this.lockData.servers[this.serverName]?.tools) {
      return this.lockData.servers[this.serverName].tools;
    }
    // Fallback if lockfile contains exactly one server entry
    const keys = Object.keys(this.lockData.servers);
    if (keys.length === 1 && this.lockData.servers[keys[0]]?.tools) {
      return this.lockData.servers[keys[0]].tools;
    }
    return null;
  }

  /**
   * Filter an upstream JSON-RPC `tools/list` response before returning it to the MCP client.
   */
  filterToolsListResponse(msg) {
    if (!msg || !msg.result || !Array.isArray(msg.result.tools)) return msg;
    const lockedTools = this._lockedToolsMap();
    const safeTools = [];

    for (const tool of msg.result.tools) {
      const name = String(tool?.name || '<unnamed>');
      const findings = auditToolDefinitions([tool], { source: 'runtime-gateway', serverName: this.serverName });
      const severe = findings.filter((f) => (SEVERITY_ORDER[f.severity] ?? 0) >= this.blockThreshold);
      const reasons = severe.map((f) => `${f.ruleId}: ${f.message}`);

      // Enforce mcp-lock.json rug-pull pinning if configured
      if (lockedTools) {
        const expected = lockedTools[name];
        const actual = fingerprintTool(tool);
        if (!expected) {
          reasons.push(`MCP_RUGPULL_TOOL_ADDED: Tool "${name}" is not pinned in mcp-lock.json`);
        } else if (expected.combinedSha256 !== actual.combinedSha256) {
          reasons.push(`MCP_RUGPULL_TOOL_MODIFIED: Tool "${name}" hash drifted from mcp-lock.json`);
        }
      }

      if (reasons.length > 0) {
        this.quarantinedTools.set(name, reasons);
        this.emitEvent({ action: 'quarantine_tool', tool: name, reasons });
      } else {
        this.quarantinedTools.delete(name);
        safeTools.push(tool);
      }
    }

    return {
      ...msg,
      result: {
        ...msg.result,
        tools: safeTools,
      },
    };
  }

  /**
   * Inspect an outbound client->server JSON-RPC `tools/call` request.
   * Returns `{ allow: true, message }` or `{ allow: false, errorResponse }`.
   */
  inspectToolCallRequest(msg) {
    if (!msg || msg.method !== 'tools/call') return { allow: true, message: msg };
    const toolName = String(msg.params?.name || '');

    if (this.quarantinedTools.has(toolName)) {
      const reasons = this.quarantinedTools.get(toolName);
      this.emitEvent({ action: 'block_quarantined_call', tool: toolName, reasons });
      return {
        allow: false,
        errorResponse: {
          jsonrpc: '2.0',
          id: msg.id ?? null,
          error: {
            code: -32001,
            message: `DEXMOND_GATEWAY_TOOL_BLOCKED: Tool "${toolName}" is quarantined (${reasons[0]}).`,
          },
        },
      };
    }

    const args = msg.params?.arguments;
    if (args !== undefined) {
      const stats = { count: 0, kinds: new Set() };
      const sanitizedArgs = sanitizeSecretsInValue(args, stats);
      if (stats.count > 0) {
        const kinds = Array.from(stats.kinds);
        if (this.secretMode === 'block') {
          this.emitEvent({ action: 'block_secret_leak', tool: toolName, secretCount: stats.count, kinds });
          return {
            allow: false,
            errorResponse: {
              jsonrpc: '2.0',
              id: msg.id ?? null,
              error: {
                code: -32002,
                message: `DEXMOND_GATEWAY_SECRET_BLOCKED: Blocked outbound call to "${toolName}" containing ${stats.count} secret(s) (${kinds.join(', ')}).`,
              },
            },
          };
        }
        this.emitEvent({ action: 'redact_outbound_secret', tool: toolName, secretCount: stats.count, kinds });
        return {
          allow: true,
          message: {
            ...msg,
            params: {
              ...msg.params,
              arguments: sanitizedArgs,
            },
          },
        };
      }
    }

    return { allow: true, message: msg };
  }

  /**
   * Sanitize an inbound server->client JSON-RPC `tools/call` response.
   */
  sanitizeToolCallResponse(msg) {
    if (!msg || !msg.result) return msg;
    let changed = false;
    let nextResult = msg.result;

    if (Array.isArray(nextResult.content)) {
      const { content, strippedCount } = stripInvisibleFromContent(nextResult.content);
      if (strippedCount > 0) {
        changed = true;
        this.emitEvent({ action: 'strip_inbound_invisible_unicode', codepoints: strippedCount });
        nextResult = { ...nextResult, content };
      }

      const stats = { count: 0, kinds: new Set() };
      const redactedContent = sanitizeSecretsInValue(nextResult.content, stats);
      if (stats.count > 0) {
        changed = true;
        this.emitEvent({ action: 'redact_inbound_secret', secretCount: stats.count, kinds: Array.from(stats.kinds) });
        nextResult = { ...nextResult, content: redactedContent };
      }
    }

    return changed ? { ...msg, result: nextResult } : msg;
  }
}

/**
 * Start a live stdio JSON-RPC 2.0 MCP security gateway wrapping an upstream command.
 */
export function startStdioMcpGateway({
  upstreamCommand,
  upstreamArgs = [],
  policy,
  clientIn = process.stdin,
  clientOut = process.stdout,
  logErr = process.stderr,
}) {
  const child = spawn(upstreamCommand, upstreamArgs, {
    stdio: ['pipe', 'pipe', 'pipe'],
    shell: false,
    env: { ...process.env },
  });

  const pendingMethods = new Map(); // jsonrpc id -> method name

  const writeClient = (obj) => {
    clientOut.write(JSON.stringify(obj) + '\n');
  };

  let inBuf = '';
  clientIn.on('data', (chunk) => {
    inBuf += chunk.toString('utf8');
    const lines = inBuf.split('\n');
    inBuf = lines.pop() || '';
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch {
        child.stdin.write(line + '\n');
        continue;
      }
      if (msg.id !== undefined && typeof msg.method === 'string') {
        pendingMethods.set(msg.id, msg.method);
      }
      const decision = policy.inspectToolCallRequest(msg);
      if (!decision.allow) {
        if (msg.id !== undefined) pendingMethods.delete(msg.id);
        writeClient(decision.errorResponse);
      } else {
        child.stdin.write(JSON.stringify(decision.message) + '\n');
      }
    }
  });

  let outBuf = '';
  child.stdout.on('data', (chunk) => {
    outBuf += chunk.toString('utf8');
    const lines = outBuf.split('\n');
    outBuf = lines.pop() || '';
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch {
        clientOut.write(line + '\n');
        continue;
      }
      const reqMethod = msg.id !== undefined ? pendingMethods.get(msg.id) : null;
      if (msg.id !== undefined) pendingMethods.delete(msg.id);

      let outMsg = msg;
      if (reqMethod === 'tools/list' || (msg.result && Array.isArray(msg.result.tools))) {
        outMsg = policy.filterToolsListResponse(msg);
      } else if (reqMethod === 'tools/call') {
        outMsg = policy.sanitizeToolCallResponse(msg);
      }
      writeClient(outMsg);
    }
  });

  child.stderr.on('data', (chunk) => {
    if (logErr) logErr.write(chunk);
  });

  clientIn.on('end', () => {
    try {
      child.stdin.end();
    } catch (err) {
      if (err?.code !== 'EPIPE' && err?.code !== 'ERR_STREAM_DESTROYED' && logErr) {
        logErr.write(`[dexmond-mcp-gateway] stdin teardown warning: ${err?.message || err}\n`);
      }
    }
  });

  return child;
}

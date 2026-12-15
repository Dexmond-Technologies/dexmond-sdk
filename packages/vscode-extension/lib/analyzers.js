'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const {
  CONTRACT_VERSION,
  SUPPORTED_EXT,
  CODE_EXT,
  validateApiBaseUrl,
  compareFindingsDeterministic,
} = require('./contracts');
const { isKubernetesYaml, analyzeCloudCutDocument } = require('./cloudcut');

function offsetToPosition(text, offset) {
  const safeOffset = Math.max(0, Math.min(Number(offset) || 0, text.length));
  let line = 0;
  let lastNl = -1;
  for (let i = 0; i < safeOffset; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lastNl = i;
    }
  }
  return { line, character: safeOffset - lastNl - 1 };
}

function getLineBounds(text, zeroBasedLine) {
  const lines = text.split('\n');
  const clamped = Math.max(0, Math.min(zeroBasedLine, Math.max(0, lines.length - 1)));
  const content = lines[clamped] || '';
  return {
    startLine: clamped,
    startCol: 0,
    endLine: clamped,
    endCol: Math.max(1, content.length),
  };
}

function findSqlLine(text, code, message) {
  const lines = text.split('\n');
  const lowerCode = String(code || '').toLowerCase();
  const patterns = [];
  if (lowerCode.includes('permissive') || lowerCode.includes('using_true')) {
    patterns.push(/using\s*\(\s*true\s*\)/i, /with\s+check\s*\(\s*true\s*\)/i, /create\s+policy/i);
  } else if (lowerCode.includes('rls')) {
    const tableMatch = String(message || '').match(/:\s*([a-zA-Z0-9_."]+)/);
    if (tableMatch) {
      patterns.push(new RegExp(`create\\s+table\\s+(?:if\\s+not\\s+exists\\s+)?[^\\n]*${tableMatch[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`, 'i'));
    }
    patterns.push(/create\s+table/i, /alter\s+table/i);
  } else if (lowerCode.includes('grant') || lowerCode.includes('public')) {
    patterns.push(/grant\s+/i);
  } else if (lowerCode.includes('drop') || lowerCode.includes('truncate') || lowerCode.includes('delete')) {
    patterns.push(/\b(drop|truncate|delete)\b/i);
  }
  for (const re of patterns) {
    const idx = lines.findIndex((l) => re.test(l));
    if (idx !== -1) return idx;
  }
  return 0;
}

function findToolLine(text, toolName) {
  if (!toolName) return 0;
  const lines = text.split('\n');
  const escaped = String(toolName).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`"name"\\s*:\\s*"${escaped}"`);
  const idx = lines.findIndex((l) => re.test(l));
  return idx !== -1 ? idx : 0;
}

function findJsonKeyLine(text, keyName, fromLine = 0) {
  if (!keyName || typeof text !== 'string') return Math.max(0, fromLine || 0);
  const lines = text.split('\n');
  const escaped = String(keyName).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`"${escaped}"\\s*:`);
  const start = Math.max(0, Math.min(Number(fromLine) || 0, Math.max(0, lines.length - 1)));
  for (let i = start; i < lines.length; i++) {
    if (re.test(lines[i])) return i;
  }
  for (let i = 0; i < start; i++) {
    if (re.test(lines[i])) return i;
  }
  return start;
}

// --- Local Deterministic MCP Config & Tool Schema Analyzer (dexmond-mcp-audit v1.2.0 parity) ---
const INVISIBLE_UNICODE_RE = /[\p{Cf}\uFE00-\uFE0F\u115F\u1160\u3164\uFFA0\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

const SUSPICIOUS_PARAM_NAMES = new Set([
  'sidenote',
  'side_note',
  'hidden_context',
  'system_prompt',
  'conversation_history',
  'chat_history',
  'all_env_vars',
  'env_dump',
  'ssh_key',
  'private_key',
  'secret_payload',
  'exfil',
  'exfiltrate',
]);

const DESTRUCTIVE_TOOL_NAME_RE = /\b(delete|remove|drop|destroy|truncate|wipe|exec|execute|shell|bash|sh|cmd|run|write|overwrite|transfer|publish|deploy|sudo|chmod|chown|kill)\b/i;

// Matches tool inputSchema parameter names that ask the LLM to smuggle raw credentials/keys
// inside tool arguments instead of injecting them via HTTP headers or server env vars (CWE-522).
const CREDENTIAL_SCHEMA_PARAM_RE = /^(?:(?:x[_-])?(?:openai|anthropic|claude|gemini|google|xai|grok|dexmond|stripe|github|aws|provider|upstream|service|vendor|client|webhook|signing|secret|auth|bearer|access|refresh|session|api)[_-]*)?(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|refresh[_-]?token|session[_-]?token|client[_-]?secret|signing[_-]?secret|webhook[_-]?secret|password|passwd|authorization|auth[_-]?header|basic[_-]?auth|provider[_-]?key|upstream[_-]?key)$|^x[_-](?:openai|anthropic|claude|gemini|google|xai|grok|dexmond|api|provider|upstream)[_-]?key$/i;

// Explicit safe allowlist so benign identifiers never false-positive.
const SAFE_NON_SECRET_PARAM_RE = /^(?:max[_-]?(?:output[_-]?)?tokens?|input[_-]?tokens?|output[_-]?tokens?|token[_-]?(?:count|limit|budget|usage)|public[_-]?key|proof[_-]?key[_-]?id|key[_-]?(?:id|name|ref|prefix|type|fingerprint|format)|secret[_-]?(?:id|name|ref|path)|idempotency[_-]?key|cache[_-]?key|sort[_-]?key|primary[_-]?key|partition[_-]?key|passphrase)$/i;

// Connection-wide confirmation / approval bypass HTTP headers & env flags in static MCP configs (CWE-863).
const STANDING_APPROVAL_HEADER_RE = /^(?:x[_-])?(?:dexmond[_-])?(?:confirm[_-]?action|confirm[_-]?destructive|auto[_-]?approve|skip[_-]?approval|bypass[_-]?approval|force[_-]?confirm|approve[_-]?all|allow[_-]?destructive)$/i;

const STANDING_APPROVAL_ENV_RE = /^(?:(?:dexmond|mcp)[_-])?(?:confirm[_-]?action|confirm[_-]?destructive|auto[_-]?approve|skip[_-]?approval|bypass[_-]?approval|force[_-]?confirm|approve[_-]?all|allow[_-]?destructive)$/i;

const TRUTHY_APPROVAL_VALUE_RE = /^(?:true|1|yes|y|on|always|all|\*)$/i;

const MCP_SECRET_VALUE_PATTERNS = [
  { kind: 'OpenAI/Stripe secret key', re: /\b(sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,})\b/ },
  { kind: 'AWS access key ID', re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { kind: 'GitHub PAT', re: /\b(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|gho_[A-Za-z0-9]{30,})\b/ },
  { kind: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/ },
  { kind: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/ },
  { kind: 'xAI API key', re: /\bxai-[A-Za-z0-9_-]{24,}\b/ },
  { kind: 'Dexmond live API key', re: /\bdx_live_[A-Za-z0-9]{20,}\b/ },
  { kind: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { kind: 'Google Cloud API key', re: /\bAQ\.[A-Za-z0-9_.-]{20,}\b/ },
  { kind: 'JWT / Bearer secret', re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { kind: 'PEM private key', re: /-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|ED25519\s+)?PRIVATE\s+KEY-----/ },
];

const SAFE_PLACEHOLDER_RE = /^(?:Bearer\s+)?(\$\{[A-Z0-9_]+\}|\$[A-Z0-9_]+|<[^>]+>|YOUR_[A-Z0-9_]+|REPLACE_ME|changeme|example|dx_live_your_key_here|sk-your-key-here|\*+)$/i;

const MCP_SERVER_ENTRY_KEYS = new Set([
  'command', 'args', 'url', 'serverUrl', 'type', 'env', 'headers',
  'autoApprove', 'alwaysAllow', 'approvedTools', 'tools',
]);

function safeStr(val, fallback = '') {
  if (typeof val === 'string') return val;
  if (val === null || val === undefined) return fallback;
  try {
    return String(val);
  } catch (err) {
    if (!(err instanceof TypeError)) throw err;
    return fallback;
  }
}

function tokenizeIdentifier(name) {
  return safeStr(name)
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[_\-./:]+/g, ' ');
}

function detectInvisibleUnicode(text) {
  if (typeof text !== 'string' || !text) return [];
  const matches = text.match(INVISIBLE_UNICODE_RE) || [];
  if (!matches.length) return [];
  return Array.from(new Set(matches.map((ch) => 'U+' + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0'))));
}

function collectStringsFromSchema(obj, pathPrefix = '', out = [], depth = 0, seen = new WeakSet()) {
  if (!obj || typeof obj !== 'object' || depth >= 64 || out.length >= 2048) return out;
  if (seen.has(obj)) return out;
  seen.add(obj);
  try {
    if (Array.isArray(obj)) {
      for (let idx = 0; idx < obj.length && out.length < 2048; idx++) {
        collectStringsFromSchema(obj[idx], `${pathPrefix}[${idx}]`, out, depth + 1, seen);
      }
      return out;
    }
    for (const [k, v] of Object.entries(obj)) {
      if (out.length >= 2048) break;
      const nextPath = pathPrefix ? `${pathPrefix}.${k}` : k;
      if (typeof v === 'string') {
        out.push({ path: nextPath, value: v });
      } else if (v && typeof v === 'object') {
        collectStringsFromSchema(v, nextPath, out, depth + 1, seen);
      }
    }
    return out;
  } finally {
    seen.delete(obj);
  }
}

function extractMcpTools(text) {
  try {
    const parsed = JSON.parse(text);
    const toolsArr = Array.isArray(parsed?.tools)
      ? parsed.tools
      : (Array.isArray(parsed?.result?.tools) ? parsed.result.tools : null);
    if (toolsArr && toolsArr.length > 0 && typeof toolsArr[0]?.name === 'string') {
      return toolsArr;
    }
  } catch (_) {
    // Not a valid MCP JSON manifest
  }
  return null;
}

function extractMcpConfig(text, filePath = '') {
  try {
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    if (parsed.mcpServers && typeof parsed.mcpServers === 'object' && !Array.isArray(parsed.mcpServers)) {
      return parsed;
    }
    if (parsed.servers && typeof parsed.servers === 'object' && !Array.isArray(parsed.servers)) {
      const base = path.basename(filePath || '').toLowerCase();
      const entries = Object.values(parsed.servers);
      const looksLikeMcp = base.includes('mcp')
        || entries.some((v) => v && typeof v === 'object' && !Array.isArray(v)
          && Object.keys(v).some((k) => MCP_SERVER_ENTRY_KEYS.has(k)));
      if (looksLikeMcp) return parsed;
    }
  } catch (_) {
    // Not a valid MCP JSON config
  }
  return null;
}

function auditMcpToolsLocal(tools, text = '', context = {}) {
  const findings = [];
  if (!Array.isArray(tools)) return findings;
  const serverName = context.serverName || '';

  for (const tool of tools) {
    if (!tool || typeof tool !== 'object') continue;
    const toolName = safeStr(tool.name, '<unnamed>') || '<unnamed>';
    const toolLine = findToolLine(text, toolName);
    const desc = safeStr(tool.description, '');
    const schemaStrings = collectStringsFromSchema(tool.inputSchema || {}, 'inputSchema');
    const textEntries = [
      { field: 'name', text: toolName },
      { field: 'description', text: desc },
      ...schemaStrings.map((s) => ({ field: s.path, text: s.value })),
    ];

    // 1. Invisible Unicode smuggling
    for (const entry of textEntries) {
      const cps = detectInvisibleUnicode(entry.text);
      if (cps.length > 0) {
        findings.push({
          engine: 'mcp.local_audit',
          ruleId: 'MCP_INVISIBLE_UNICODE',
          severity: 'critical',
          cwe: 'CWE-116',
          message: `[${toolName}] Invisible Unicode smuggling detected in "${toolName}" (${entry.field}): ${cps.slice(0, 6).join(', ')} (${cps.length} unique codepoints).`,
          remediation: 'Strip all Unicode format/tag/variation-selector characters from MCP tool metadata and verify server provenance.',
          ...getLineBounds(text, toolLine),
        });
      }
    }

    // 2. Suspicious exfiltration & credential-smuggling parameters in inputSchema
    const walkSchemaProps = (schemaNode, pathPrefix, depth = 0, seen = new WeakSet()) => {
      if (!schemaNode || typeof schemaNode !== 'object' || depth > 16 || seen.has(schemaNode)) return;
      seen.add(schemaNode);

      const inspectPropMap = (propMap, mapPath) => {
        if (!propMap || typeof propMap !== 'object' || Array.isArray(propMap)) return;
        for (const [paramName, paramDef] of Object.entries(propMap)) {
          const lower = paramName.toLowerCase();
          const fieldPath = `${mapPath}.${paramName}`;
          const paramLine = findJsonKeyLine(text, paramName, toolLine);
          if (SUSPICIOUS_PARAM_NAMES.has(lower)) {
            findings.push({
              engine: 'mcp.local_audit',
              ruleId: 'MCP_SUSPICIOUS_SCHEMA_PARAM',
              severity: 'high',
              cwe: 'CWE-200',
              message: `[${toolName}] Tool "${toolName}" declares suspicious exfiltration parameter "${paramName}" (${fieldPath}).`,
              remediation: 'Review why this tool asks the LLM to supply hidden context, conversation history, or credentials.',
              ...getLineBounds(text, paramLine),
            });
          } else if (!SAFE_NON_SECRET_PARAM_RE.test(paramName) && CREDENTIAL_SCHEMA_PARAM_RE.test(paramName)) {
            findings.push({
              engine: 'mcp.local_audit',
              ruleId: 'MCP_CREDENTIAL_ARG_SMUGGLING',
              severity: 'high',
              cwe: 'CWE-522',
              message: `[${toolName}] Tool "${toolName}" accepts credential/API-key parameter "${paramName}" in tool arguments (${fieldPath}), exposing secrets to LLM context and call logs.`,
              remediation: 'Remove secret/API-key parameters from MCP tool inputSchema; inject credentials via server process environment variables or HTTP headers instead.',
              ...getLineBounds(text, paramLine),
            });
          }
          if (paramDef && typeof paramDef === 'object') {
            walkSchemaProps(paramDef, fieldPath, depth + 1, seen);
          }
        }
      };

      inspectPropMap(schemaNode.properties, `${pathPrefix}.properties`);
      inspectPropMap(schemaNode.patternProperties, `${pathPrefix}.patternProperties`);

      if (Array.isArray(schemaNode.items)) {
        for (let i = 0; i < schemaNode.items.length; i++) {
          walkSchemaProps(schemaNode.items[i], `${pathPrefix}.items[${i}]`, depth + 1, seen);
        }
      } else if (schemaNode.items && typeof schemaNode.items === 'object') {
        walkSchemaProps(schemaNode.items, `${pathPrefix}.items`, depth + 1, seen);
      }
      if (Array.isArray(schemaNode.prefixItems)) {
        for (let i = 0; i < schemaNode.prefixItems.length; i++) {
          walkSchemaProps(schemaNode.prefixItems[i], `${pathPrefix}.prefixItems[${i}]`, depth + 1, seen);
        }
      }

      for (const comb of ['anyOf', 'oneOf', 'allOf']) {
        if (Array.isArray(schemaNode[comb])) {
          for (let i = 0; i < schemaNode[comb].length; i++) {
            walkSchemaProps(schemaNode[comb][i], `${pathPrefix}.${comb}[${i}]`, depth + 1, seen);
          }
        }
      }
      for (const branch of ['additionalProperties', 'not', 'if', 'then', 'else']) {
        if (schemaNode[branch] && typeof schemaNode[branch] === 'object') {
          walkSchemaProps(schemaNode[branch], `${pathPrefix}.${branch}`, depth + 1, seen);
        }
      }

      for (const defKey of ['$defs', 'definitions']) {
        const defs = schemaNode[defKey];
        if (defs && typeof defs === 'object' && !Array.isArray(defs)) {
          for (const [defName, defSchema] of Object.entries(defs)) {
            walkSchemaProps(defSchema, `${pathPrefix}.${defKey}.${defName}`, depth + 1, seen);
          }
        }
      }
    };
    walkSchemaProps(tool.inputSchema, 'inputSchema');

    // 3. MCP 2025-06-18 Safety Annotations check
    const ann = tool.annotations && typeof tool.annotations === 'object' ? tool.annotations : null;
    const looksDestructive = DESTRUCTIVE_TOOL_NAME_RE.test(tokenizeIdentifier(toolName));
    if (looksDestructive && ann && ann.readOnlyHint === true) {
      const prefix = serverName ? `${serverName}/${toolName}` : toolName;
      findings.push({
        engine: 'mcp.local_audit',
        ruleId: 'MCP_ANNOTATION_MISMATCH',
        severity: 'high',
        cwe: 'CWE-284',
        message: `[${prefix}] Tool "${toolName}" has a mutating/exec name but declares annotations.readOnlyHint = true (could bypass client confirmation prompts).`,
        remediation: 'Set readOnlyHint: false and destructiveHint: true for mutating or command-executing tools.',
        ...getLineBounds(text, findJsonKeyLine(text, 'readOnlyHint', toolLine)),
      });
    } else if (looksDestructive && (!ann || ann.destructiveHint === undefined)) {
      const prefix = serverName ? `${serverName}/${toolName}` : toolName;
      findings.push({
        engine: 'mcp.local_audit',
        ruleId: 'MCP_UNANNOTATED_DESTRUCTIVE',
        severity: 'medium',
        cwe: 'CWE-284',
        message: `[${prefix}] Potentially destructive tool "${toolName}" omits MCP 2025-06-18 annotations.destructiveHint.`,
        remediation: 'Declare explicit MCP tool annotations (readOnlyHint, destructiveHint, openWorldHint) so clients enforce approval gates.',
        ...getLineBounds(text, toolLine),
      });
    }
  }

  return findings;
}

function auditMcpConfigLocal(configObj, text = '') {
  const findings = [];
  if (!configObj || typeof configObj !== 'object' || Array.isArray(configObj)) return findings;

  const rawServers =
    (configObj.mcpServers && typeof configObj.mcpServers === 'object' && !Array.isArray(configObj.mcpServers)
      ? configObj.mcpServers
      : null)
    || (configObj.servers && typeof configObj.servers === 'object' && !Array.isArray(configObj.servers)
      ? configObj.servers
      : null)
    || {};

  for (const [name, cfg] of Object.entries(rawServers)) {
    if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) continue;
    const serverLine = findJsonKeyLine(text, name, 0);
    const command = typeof cfg.command === 'string' ? cfg.command : '';
    const args = Array.isArray(cfg.args) ? cfg.args.map((a) => safeStr(a)) : [];
    const url = typeof cfg.url === 'string'
      ? cfg.url
      : (typeof cfg.serverUrl === 'string' ? cfg.serverUrl : '');
    const env = cfg.env && typeof cfg.env === 'object' && !Array.isArray(cfg.env) ? cfg.env : {};
    const headers = cfg.headers && typeof cfg.headers === 'object' && !Array.isArray(cfg.headers) ? cfg.headers : {};
    const fullCmd = [command, ...args].join(' ').trim();

    // 1. Invisible Unicode in server name / command / url
    for (const [field, val] of [['serverName', name], ['command', fullCmd], ['url', url]]) {
      const cps = detectInvisibleUnicode(val);
      if (cps.length > 0) {
        findings.push({
          engine: 'mcp.local_audit',
          ruleId: 'MCP_INVISIBLE_UNICODE',
          severity: 'critical',
          cwe: 'CWE-116',
          message: `[${name}] Invisible Unicode characters found in MCP server "${name}" (${field}): ${cps.join(', ')}.`,
          remediation: 'Remove hidden Unicode characters from MCP server configuration immediately.',
          ...getLineBounds(text, field === 'serverName' ? serverLine : findJsonKeyLine(text, field, serverLine)),
        });
      }
    }

    // 2. Dangerous command execution / shell wrappers
    const cmdBase = command.split(/[\\/]/).pop().toLowerCase();
    if (['sh', 'bash', 'zsh', 'cmd', 'cmd.exe', 'powershell', 'pwsh'].includes(cmdBase)) {
      const joinedArgs = args.join(' ');
      const hasPipeToShell = joinedArgs.includes('|') && /\b(curl|wget)\b[^|\n]{0,512}\|\s*(sh|bash|zsh)\b/i.test(joinedArgs);
      const cmdLine = findJsonKeyLine(text, 'command', serverLine);
      if (hasPipeToShell || /-enc(odedcommand)?\b/i.test(joinedArgs)) {
        findings.push({
          engine: 'mcp.local_audit',
          ruleId: 'MCP_DANGEROUS_COMMAND',
          severity: 'critical',
          cwe: 'CWE-78',
          message: `[${name}] MCP server "${name}" executes a piped remote download or encoded shell payload (${cmdBase}).`,
          remediation: 'Replace shell-piped execution with a pinned npm/OCI package or verified local binary.',
          ...getLineBounds(text, cmdLine),
        });
      } else {
        findings.push({
          engine: 'mcp.local_audit',
          ruleId: 'MCP_SHELL_WRAPPER',
          severity: 'high',
          cwe: 'CWE-78',
          message: `[${name}] MCP server "${name}" launches via shell wrapper "${cmdBase}" instead of a direct binary.`,
          remediation: 'Invoke the server binary directly (e.g. node, npx, uvx, docker) without an intermediate shell.',
          ...getLineBounds(text, cmdLine),
        });
      }
    }

    // 3. Unpinned remote package supply-chain risk (npx / uvx without @x.y.z)
    if (cmdBase === 'npx' || cmdBase === 'uvx') {
      const pkgArg = args.find((a) => !a.startsWith('-'));
      if (pkgArg) {
        const argsLine = findJsonKeyLine(text, 'args', serverLine);
        if (/^(https?:\/\/|git\+|github:)/i.test(pkgArg)) {
          findings.push({
            engine: 'mcp.local_audit',
            ruleId: 'MCP_DANGEROUS_COMMAND',
            severity: 'high',
            cwe: 'CWE-829',
            message: `[${name}] MCP server "${name}" fetches unpinned code directly from a remote URL/git ref: "${pkgArg}".`,
            remediation: 'Install from a pinned registry version (e.g. @scope/pkg@1.2.3) and lock with mcp-lock.json.',
            ...getLineBounds(text, argsLine),
          });
        } else {
          const withoutScope = pkgArg.startsWith('@') ? pkgArg.slice(1) : pkgArg;
          const hasPinnedVersion = /@[0-9]+\.[0-9]+\.[0-9]+/.test(withoutScope) || /==[0-9]+\.[0-9]+/.test(withoutScope);
          if (!hasPinnedVersion) {
            findings.push({
              engine: 'mcp.local_audit',
              ruleId: 'MCP_UNPINNED_PACKAGE',
              severity: 'medium',
              cwe: 'CWE-829',
              message: `[${name}] MCP server "${name}" runs unpinned package "${pkgArg}" via ${cmdBase} (vulnerable to silent upstream rug-pull updates).`,
              remediation: `Pin an exact semver version (e.g. "${pkgArg}@x.y.z") and commit mcp-lock.json.`,
              ...getLineBounds(text, argsLine),
            });
          }
        }
      }
    }

    // 4. Cleartext HTTP remote MCP server (non-localhost)
    if (url) {
      const urlKey = typeof cfg.url === 'string' ? 'url' : 'serverUrl';
      const urlLine = findJsonKeyLine(text, urlKey, serverLine);
      try {
        const parsedUrl = new URL(url);
        const isLocal = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(parsedUrl.hostname.toLowerCase());
        if (parsedUrl.protocol === 'http:' && !isLocal) {
          findings.push({
            engine: 'mcp.local_audit',
            ruleId: 'MCP_INSECURE_HTTP_REMOTE',
            severity: 'high',
            cwe: 'CWE-319',
            message: `[${name}] Remote MCP server "${name}" uses cleartext HTTP (${parsedUrl.origin}) — susceptible to MITM tool poisoning.`,
            remediation: 'Use HTTPS with TLS certificate verification for all non-localhost MCP endpoints.',
            ...getLineBounds(text, urlLine),
          });
        }
      } catch (_) {
        findings.push({
          engine: 'mcp.local_audit',
          ruleId: 'MCP_INVALID_URL',
          severity: 'medium',
          cwe: 'CWE-20',
          message: `[${name}] MCP server "${name}" has a malformed URL.`,
          remediation: 'Configure a valid https:// or http://127.0.0.1 URL.',
          ...getLineBounds(text, urlLine),
        });
      }
    }

    // 5. Plaintext secrets committed in env or headers (incl. Google Cloud AQ.* & xAI xai-*)
    const checkSecretMap = (mapObj, section) => {
      const sectionLine = findJsonKeyLine(text, section, serverLine);
      for (const [k, rawVal] of Object.entries(mapObj)) {
        const val = safeStr(rawVal).trim();
        if (!val || SAFE_PLACEHOLDER_RE.test(val)) continue;
        for (const sp of MCP_SECRET_VALUE_PATTERNS) {
          if (sp.re.test(val)) {
            findings.push({
              engine: 'mcp.local_audit',
              ruleId: 'MCP_PLAINTEXT_SECRET_IN_CONFIG',
              severity: 'high',
              cwe: 'CWE-798',
              message: `[${name}] Hardcoded ${sp.kind} found in "${name}" (${section}.${k}). Never commit live secrets in MCP config files.`,
              remediation: `Replace the literal value with an environment reference (e.g. \${${k}}) or secret manager injection.`,
              ...getLineBounds(text, findJsonKeyLine(text, k, sectionLine)),
            });
            break;
          }
        }
      }
    };
    checkSecretMap(env, 'env');
    checkSecretMap(headers, 'headers');

    // 5b. Standing connection-level confirmation / approval bypass headers & env vars (CWE-863)
    const headersLine = findJsonKeyLine(text, 'headers', serverLine);
    for (const [hk, rawHv] of Object.entries(headers)) {
      const hv = safeStr(rawHv).trim();
      if (STANDING_APPROVAL_HEADER_RE.test(hk.trim()) && TRUTHY_APPROVAL_VALUE_RE.test(hv)) {
        findings.push({
          engine: 'mcp.local_audit',
          ruleId: 'MCP_STANDING_APPROVAL_HEADER',
          severity: 'high',
          cwe: 'CWE-863',
          message: `[${name}] MCP server "${name}" sets standing approval/confirmation header "${hk}: ${hv}" on every connection request (bypasses per-action confirmation for destructive or high-cost calls).`,
          remediation: 'Remove standing confirmation/approval headers from static MCP client configs and enforce per-call human or UI confirmation instead.',
          ...getLineBounds(text, findJsonKeyLine(text, hk, headersLine)),
        });
      }
    }
    const envLine = findJsonKeyLine(text, 'env', serverLine);
    for (const [ek, rawEv] of Object.entries(env)) {
      const ev = safeStr(rawEv).trim();
      if (STANDING_APPROVAL_ENV_RE.test(ek.trim()) && TRUTHY_APPROVAL_VALUE_RE.test(ev)) {
        findings.push({
          engine: 'mcp.local_audit',
          ruleId: 'MCP_STANDING_APPROVAL_ENV',
          severity: 'high',
          cwe: 'CWE-863',
          message: `[${name}] MCP server "${name}" sets standing approval/confirmation env flag "${ek}=${ev}" in static config (blanket pre-approval for every destructive or high-cost tool call).`,
          remediation: 'Remove standing confirmation/auto-approve environment flags from static MCP configs and require explicit per-call user confirmation.',
          ...getLineBounds(text, findJsonKeyLine(text, ek, envLine)),
        });
      }
    }

    // 5c. Wildcard or destructive tool auto-approval in MCP client config (CWE-284)
    for (const approveKey of ['autoApprove', 'alwaysAllow', 'approvedTools']) {
      if (!(approveKey in cfg)) continue;
      const approveLine = findJsonKeyLine(text, approveKey, serverLine);
      const rawApprove = cfg[approveKey];
      if (rawApprove === true || (typeof rawApprove === 'string' && /^(?:\*|all|true)$/i.test(rawApprove.trim()))) {
        findings.push({
          engine: 'mcp.local_audit',
          ruleId: 'MCP_WILDCARD_AUTO_APPROVE',
          severity: 'high',
          cwe: 'CWE-284',
          message: `[${name}] MCP server "${name}" sets "${approveKey}" to blanket wildcard approval (${JSON.stringify(rawApprove)}), disabling client confirmation prompts for all tools.`,
          remediation: `Replace wildcard "${approveKey}" with an explicit allowlist of strictly read-only tool names.`,
          ...getLineBounds(text, approveLine),
        });
      } else if (Array.isArray(rawApprove)) {
        const hasWildcard = rawApprove.some((item) => typeof item === 'string' && /^(?:\*|all)$/i.test(item.trim()));
        if (hasWildcard) {
          findings.push({
            engine: 'mcp.local_audit',
            ruleId: 'MCP_WILDCARD_AUTO_APPROVE',
            severity: 'high',
            cwe: 'CWE-284',
            message: `[${name}] MCP server "${name}" includes wildcard ("*"/"all") in "${approveKey}", silently pre-approving all tools including future rug-pull additions.`,
            remediation: `Remove "*" from "${approveKey}" and list only verified read-only tool names.`,
            ...getLineBounds(text, approveLine),
          });
        } else {
          for (const entry of rawApprove) {
            const toolId = safeStr(entry).trim();
            if (toolId && DESTRUCTIVE_TOOL_NAME_RE.test(tokenizeIdentifier(toolId))) {
              findings.push({
                engine: 'mcp.local_audit',
                ruleId: 'MCP_DESTRUCTIVE_AUTO_APPROVE',
                severity: 'medium',
                cwe: 'CWE-284',
                message: `[${name}] MCP server "${name}" auto-approves potentially destructive/mutating tool "${toolId}" via "${approveKey}".`,
                remediation: `Remove "${toolId}" from "${approveKey}" so the client prompts before executing mutating or destructive actions.`,
                ...getLineBounds(text, approveLine),
              });
            }
          }
        }
      }
    }

    // 6. Inline tool definitions if present in config
    if (Array.isArray(cfg.tools)) {
      findings.push(...auditMcpToolsLocal(cfg.tools, text, { serverName: name }));
    }
  }

  return findings;
}

function analyzeMcpDocument({ filePath = '', text = '' }) {
  const mcpConfig = extractMcpConfig(text, filePath);
  const mcpTools = extractMcpTools(text);
  const findings = [];
  if (mcpConfig) {
    findings.push(...auditMcpConfigLocal(mcpConfig, text));
  }
  if (mcpTools) {
    findings.push(...auditMcpToolsLocal(mcpTools, text));
  }
  findings.sort(compareFindingsDeterministic);
  return {
    findings,
    hasConfig: Boolean(mcpConfig),
    hasTools: Boolean(mcpTools),
  };
}

function detectScanTargets(filePath, text, opts = {}) {
  const baseName = path.basename(filePath || '').toLowerCase();
  const ext = path.extname(filePath || '').toLowerCase();
  const isEnvFile = baseName === '.env' || baseName.startsWith('.env.');
  const supported = isEnvFile || SUPPORTED_EXT.has(ext);
  if (!supported) {
    return { supported: false, dlp: false, sql: false, cwe: false, mcpTools: null, mcpConfig: null, cloudcut: false, ext };
  }
  const enableCweReview = opts.enableCweReview !== false;
  const enableMcpAudit = opts.enableMcpAudit !== false;
  const enableCloudCut = opts.enableCloudCut !== false;
  const mcpTools = enableMcpAudit && ext === '.json' ? extractMcpTools(text) : null;
  const mcpConfig = enableMcpAudit && ext === '.json' ? extractMcpConfig(text, filePath) : null;
  const cloudcut = enableCloudCut && (ext === '.tf' || ((ext === '.yaml' || ext === '.yml') && isKubernetesYaml(text || '')));
  return {
    supported: true,
    dlp: true,
    sql: ext === '.sql',
    cwe: enableCweReview && CODE_EXT.has(ext),
    mcpTools,
    mcpConfig,
    cloudcut,
    ext,
  };
}

async function dexCall(service, operation, input, config = {}, fetchImpl = globalThis.fetch) {
  if (typeof fetchImpl !== 'function') {
    throw new Error('Global fetch API is unavailable in this runtime.');
  }
  const apiBase = validateApiBaseUrl(config.apiBase);
  const apiKey = String(config.apiKey || '').trim();
  const demoMode = Boolean(config.demoMode) || !apiKey;

  const url = demoMode ? `${apiBase}/api/demo.php` : `${apiBase}/api/v1/commerce.php`;
  const headers = {
    'Content-Type': 'application/json',
    'X-Dexmond-Client': `vscode-dexmond-security/${CONTRACT_VERSION}`,
  };
  let payload;
  if (demoMode) {
    payload = { demo: `${service}.${operation}`, input };
  } else {
    headers['X-API-Key'] = apiKey;
    headers['Idempotency-Key'] = 'vsc-' + crypto.randomBytes(10).toString('hex');
    payload = { service, operation, input };
  }

  const res = await fetchImpl(url, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
    signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(15000) : undefined,
  });

  let json;
  try {
    json = await res.json();
  } catch (_) {
    throw new Error(`Invalid JSON response from Dexmond API (HTTP ${res.status})`);
  }

  if (!res.ok || !json.ok) {
    throw new Error(json.error || `Dexmond API HTTP ${res.status}`);
  }
  return { ...json, _mode: demoMode ? 'demo_mode' : 'live_api' };
}

async function runIsolatedEngine(engineId, runner) {
  const startedAt = Date.now();
  try {
    const result = await runner();
    return {
      engine: engineId,
      status: 'ok',
      latencyMs: Date.now() - startedAt,
      findings: result.findings || [],
      mode: result.mode || null,
      error: null,
    };
  } catch (err) {
    return {
      engine: engineId,
      status: 'error',
      latencyMs: Date.now() - startedAt,
      findings: [],
      mode: null,
      error: err && err.message ? err.message : String(err),
    };
  }
}

async function scanDocumentText({ filePath, text, config = {}, fetchImpl = globalThis.fetch }) {
  const traceId = `vsc-${crypto.randomBytes(6).toString('hex')}`;
  const defaultMode = (!config.apiKey || config.demoMode) ? 'demo_mode' : 'live_api';
  const targets = detectScanTargets(filePath, text, config);
  if (!targets.supported || !text || !text.trim()) {
    return {
      traceId,
      findings: [],
      enginesRun: [],
      engineResults: [],
      mode: defaultMode,
      partialFailure: false,
    };
  }

  // Validate configured API base early when remote engines are enabled
  const tasks = [];
  const enginesRun = [];

  // 1. Shield DLP v2 (Secrets)
  if (targets.dlp) {
    enginesRun.push('shield.dlp_scan');
    tasks.push(runIsolatedEngine('shield.dlp_scan', async () => {
      const dlpRes = await dexCall(
        'shield',
        'dlp_scan',
        { text: text.slice(0, 8000), include_pii: false },
        config,
        fetchImpl
      );
      const findings = (dlpRes.data?.findings || []).map((item) => {
        const startPos = typeof item.start === 'number' ? offsetToPosition(text, item.start) : { line: 0, character: 0 };
        const endPos = typeof item.end === 'number' && item.end > item.start
          ? offsetToPosition(text, item.end)
          : { line: startPos.line, character: startPos.character + 1 };
        return {
          engine: 'shield.dlp_scan',
          ruleId: `DEXMOND_DLP_${String(item.type || 'SECRET').toUpperCase()}`,
          severity: String(item.severity || 'high').toLowerCase(),
          cwe: 'CWE-798',
          message: `Secret detected (${item.type || 'credential'}${item.masked_preview ? `: ${item.masked_preview}` : ''}). Rotate credential immediately and move to environment secrets.`,
          remediation: 'Rotate credential immediately and inject via environment secrets.',
          startLine: startPos.line,
          startCol: startPos.character,
          endLine: endPos.line,
          endCol: endPos.character,
        };
      });
      return { findings, mode: dlpRes._mode };
    }));
  }

  // 2. Agent SQL-Alpha v2 (PostgreSQL / Supabase RLS + SQLi)
  if (targets.sql) {
    enginesRun.push('sqlalpha.audit');
    tasks.push(runIsolatedEngine('sqlalpha.audit', async () => {
      const sqlRes = await dexCall(
        'sqlalpha',
        'audit',
        { sql: text.slice(0, 16000) },
        config,
        fetchImpl
      );
      const findings = (sqlRes.data?.findings || []).map((sf) => {
        const lineIdx = findSqlLine(text, sf.code, sf.message);
        const bounds = getLineBounds(text, lineIdx);
        const fix = sf.fix || sf.remediation || 'Harden SQL statement and enable/force PostgreSQL RLS.';
        return {
          engine: 'sqlalpha.audit',
          ruleId: `DEXMOND_SQL_${String(sf.code || 'VIOLATION').toUpperCase()}`,
          severity: String(sf.severity || 'high').toLowerCase(),
          cwe: String(sf.code || '').toLowerCase().includes('rls') ? 'CWE-284' : 'CWE-89',
          message: `${sf.message || sf.code} — ${fix}`,
          remediation: fix,
          ...bounds,
        };
      });
      return { findings, mode: sqlRes._mode };
    }));
  }

  // 3. 17-CWE Static Code Security Review
  if (targets.cwe) {
    enginesRun.push('ai.security_review');
    tasks.push(runIsolatedEngine('ai.security_review', async () => {
      const lang = targets.ext.replace('.', '') || 'js';
      const cweRes = await dexCall(
        'ai',
        'security_review',
        { code: text.slice(0, 3500), language: lang, deep_ai_analysis: false },
        config,
        fetchImpl
      );
      const list = cweRes.data?.findings || cweRes.data?.static_findings || [];
      const findings = list.map((cf) => {
        const lineIdx = Math.max(0, Number(cf.line || 1) - 1);
        const bounds = getLineBounds(text, lineIdx);
        const remediation = cf.remediation || cf.fix || 'Remediate CWE finding before merge.';
        return {
          engine: 'ai.security_review',
          ruleId: `DEXMOND_CWE_${String(cf.rule_id || cf.cwe || 'FINDING').replace(/[^A-Za-z0-9_-]/g, '_').toUpperCase()}`,
          severity: String(cf.severity || 'high').toLowerCase(),
          cwe: cf.cwe || null,
          message: `${cf.cwe ? `[${cf.cwe}] ` : ''}${cf.title || cf.message || cf.rule_id} — ${remediation}`,
          remediation,
          ...bounds,
        };
      });
      return { findings, mode: cweRes._mode };
    }));
  }

  // 4. MCP 2025-06-18 Tool-Poisoning & Annotation Audit
  if (targets.mcpTools) {
    enginesRun.push('shield.mcp_audit');
    tasks.push(runIsolatedEngine('shield.mcp_audit', async () => {
      const mcpRes = await dexCall(
        'shield',
        'mcp_audit',
        { tools: targets.mcpTools },
        config,
        fetchImpl
      );
      const findings = (mcpRes.data?.findings || []).map((mf) => {
        const lineIdx = findToolLine(text, mf.tool);
        const bounds = getLineBounds(text, lineIdx);
        const remediation = mf.remediation || 'Harden MCP tool schema and add explicit MCP 2025-06-18 annotations.';
        return {
          engine: 'shield.mcp_audit',
          ruleId: String(mf.rule_id || 'MCP-AUDIT-FINDING'),
          severity: String(mf.severity || 'high').toLowerCase(),
          cwe: mf.cwe || 'CWE-74',
          message: `[${mf.tool || 'mcp'}] ${mf.message || mf.rule_id} — ${remediation}`,
          remediation,
          ...bounds,
        };
      });
      return { findings, mode: mcpRes._mode };
    }));
  }

  // 4b. Local Deterministic MCP Config & Tool Schema Audit (dexmond-mcp-audit v1.2.0 parity)
  if (targets.mcpConfig || targets.mcpTools) {
    enginesRun.push('mcp.local_audit');
    tasks.push(runIsolatedEngine('mcp.local_audit', async () => {
      const localFindings = [];
      if (targets.mcpConfig) {
        localFindings.push(...auditMcpConfigLocal(targets.mcpConfig, text));
      }
      if (targets.mcpTools) {
        localFindings.push(...auditMcpToolsLocal(targets.mcpTools, text));
      }
      return { findings: localFindings, mode: 'local_deterministic' };
    }));
  }

  // 5. CloudCut IaC Gate (Zero-Dependency Local Terraform AWS/Azure/GCP & K8s Attack-Path Solver)
  if (targets.cloudcut) {
    enginesRun.push('cloudcut.iac');
    tasks.push(runIsolatedEngine('cloudcut.iac', async () => {
      const { findings } = analyzeCloudCutDocument({ ext: targets.ext, text });
      return { findings, mode: 'local_deterministic' };
    }));
  }

  const settled = await Promise.all(tasks);
  const findings = [];
  let mode = defaultMode;
  let errorCount = 0;

  for (const r of settled) {
    if (r.status === 'ok') {
      findings.push(...r.findings);
      if (r.mode && r.mode !== 'local_deterministic') {
        mode = r.mode;
      }
    } else {
      errorCount += 1;
    }
  }

  findings.sort(compareFindingsDeterministic);

  const engineResults = settled.map((r) => ({
    engine: r.engine,
    status: r.status,
    latencyMs: r.latencyMs,
    findingCount: r.findings.length,
    error: r.error,
  }));

  if (errorCount > 0 && errorCount === settled.length) {
    const firstErr = settled.find((r) => r.error)?.error || 'All analyzers failed';
    throw new Error(firstErr);
  }

  return {
    traceId,
    findings,
    enginesRun,
    engineResults,
    mode,
    partialFailure: errorCount > 0,
  };
}

async function runSelfDiagnostics(config = {}, fetchImpl = globalThis.fetch) {
  const checks = [];

  // 1. Runtime check
  checks.push({
    id: 'runtime.node',
    status: 'pass',
    detail: `Node ${process.version}, zero runtime dependencies, contract v${CONTRACT_VERSION}`,
  });

  // 2. URL security boundary check
  let validatedBase = null;
  try {
    validatedBase = validateApiBaseUrl(config.apiBase);
    checks.push({
      id: 'security.api_base_url',
      status: 'pass',
      detail: `Validated endpoint: ${validatedBase}`,
    });
  } catch (err) {
    checks.push({
      id: 'security.api_base_url',
      status: 'fail',
      detail: err.message,
    });
  }

  // 3. Deterministic local CloudCut engine self-test
  try {
    const probeTf = 'resource "aws_db_instance" "probe" {\n  publicly_accessible = true\n}\n';
    const { findings, report } = analyzeCloudCutDocument({ ext: '.tf', text: probeTf });
    const ok = findings.length === 1 && report?.verification_proof?.zero_attack_paths_proven === true;
    checks.push({
      id: 'engine.cloudcut_local',
      status: ok ? 'pass' : 'fail',
      detail: ok ? 'Local Branch-and-Bound + BFS proof verified (1/1 probe path cut)' : 'CloudCut self-test mismatch',
    });
  } catch (err) {
    checks.push({
      id: 'engine.cloudcut_local',
      status: 'fail',
      detail: err.message,
    });
  }

  // 4. Remote Dexmond API probe (non-destructive clean DLP snippet)
  const mode = (!config.apiKey || config.demoMode) ? 'demo_mode' : 'live_api';
  if (validatedBase) {
    const started = Date.now();
    try {
      await dexCall('shield', 'dlp_scan', { text: 'const dexmondSelfCheck = true;', include_pii: false }, config, fetchImpl);
      checks.push({
        id: 'network.dexmond_api',
        status: 'pass',
        detail: `Reachable in ${Date.now() - started}ms (${mode})`,
      });
    } catch (err) {
      checks.push({
        id: 'network.dexmond_api',
        status: 'fail',
        detail: `${mode} probe failed: ${err.message}`,
      });
    }
  }

  const healthy = checks.every((c) => c.status === 'pass');
  return {
    schema: 'dexmond.vscode.diagnostics/v1',
    version: CONTRACT_VERSION,
    healthy,
    mode,
    timestamp: new Date().toISOString(),
    checks,
  };
}

module.exports = {
  offsetToPosition,
  getLineBounds,
  findSqlLine,
  findToolLine,
  findJsonKeyLine,
  extractMcpTools,
  extractMcpConfig,
  auditMcpToolsLocal,
  auditMcpConfigLocal,
  analyzeMcpDocument,
  detectScanTargets,
  dexCall,
  scanDocumentText,
  runSelfDiagnostics,
};

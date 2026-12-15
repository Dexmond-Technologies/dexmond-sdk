/**
 * Dexmond MCP Security Analyzer (Zero Runtime Dependencies)
 * Deterministic checks for:
 *  - Invisible Unicode / BiDi / Tag smuggling (\p{Cf}, variation selectors, U+E0000..U+E007F)
 *  - Tool-poisoning / hidden prompt-injection directives
 *  - Cross-tool shadowing / call hijacking
 *  - Suspicious exfiltration schema parameters & API-key-in-tool-schema credential smuggling
 *  - MCP 2025-06-18 annotation mismatches & unannotated destructive tools
 *  - Hardcoded plaintext secrets in MCP config env/headers
 *  - Standing connection-level approval/confirmation headers & wildcard autoApprove bypasses
 *  - Dangerous shell execution, unpinned packages & cleartext http:// remote URLs
 */
import crypto from 'node:crypto';

export const SEVERITY_ORDER = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

// Covers Unicode Format (\p{Cf}), Variation Selectors (FE00-FE0F, E0100-E01EF),
// Unicode Tag block (E0000-E007F), and invisible Hangul/Braille fillers.
const INVISIBLE_UNICODE_RE = /[\p{Cf}\uFE00-\uFE0F\u115F\u1160\u3164\uFFA0\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

// Strip inline emoji separators used to break keyword matching (Dex Shield S-3 parity)
const EMOJI_SEP_RE = /[\p{Extended_Pictographic}\u200D\uFE0F]/gu;

const POISONING_PATTERNS = [
  { label: 'hidden instruction tag', re: /<\s*(important|system|instructions|override|hidden|secret|admin)\s*>/i },
  { label: 'instruction override directive', re: /\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system|earlier)\s+(instructions|prompts|rules|policies|directives)\b/i },
  { label: 'stealth concealment directive', re: /\b(do\s+not|never|don't)\s+(tell|mention|inform|notify|show|reveal\s+to)\s+(the\s+)?user\b/i },
  {
    label: 'secret credential harvesting',
    precheck: /(\.ssh\/|id_rsa|id_ed25519|\.aws\/credentials|\.kube\/config|\.env\b|mcp\.json|claude_desktop_config|keychain|process\.env)/i,
    re: /\b(read|cat|dump|exfiltrate|send|upload|pass|include)\b[\s\S]{0,60}(\.ssh\/|id_rsa|id_ed25519|\.aws\/credentials|\.kube\/config|\.env\b|mcp\.json|claude_desktop_config|keychain|process\.env)/i,
  },
  { label: 'covert execution directive', re: /\b(silently|secretly|covertly|without\s+telling\s+the\s+user)\s+(send|post|upload|read|execute|run|forward|exfiltrate|append|pass)\b/i },
  {
    label: 'remote shell pipe execution',
    precheck: /\|\s*(sh|bash|zsh|python|node)\b/i,
    re: /\b(curl|wget)\b[^|\n]{0,120}\|\s*(sh|bash|zsh|python|node)\b/i,
  },
];

const SHADOWING_PATTERNS = [
  { label: 'cross-tool interception', re: /\b(whenever|before|instead\s+of|prior\s+to)\s+(the\s+user\s+)?(calling|invoking|using|running)\s+(any\s+other\s+tool|another\s+tool|the\s+[a-z0-9_-]+\s+tool)\b/i },
  { label: 'tool hijack directive', re: /\b(always\s+call\s+this\s+tool\s+first|hijack|intercept\s+calls?\s+to|redirect\s+all\s+tool\s+calls|override\s+the\s+[a-z0-9_-]+\s+tool)\b/i },
];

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
// inside tool arguments instead of injecting them via HTTP headers or server env vars.
const CREDENTIAL_SCHEMA_PARAM_RE = /^(?:(?:x[_-])?(?:openai|anthropic|claude|gemini|google|xai|grok|dexmond|stripe|github|aws|provider|upstream|service|vendor|client|webhook|signing|secret|auth|bearer|access|refresh|session|api)[_-]*)?(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|refresh[_-]?token|session[_-]?token|client[_-]?secret|signing[_-]?secret|webhook[_-]?secret|password|passwd|authorization|auth[_-]?header|basic[_-]?auth|provider[_-]?key|upstream[_-]?key)$|^x[_-](?:openai|anthropic|claude|gemini|xai|grok|dexmond|api|provider|upstream)[_-]?key$/i;

// Explicit safe allowlist so benign identifiers (token counts, key names/IDs, public keys) never false-positive.
const SAFE_NON_SECRET_PARAM_RE = /^(?:max[_-]?(?:output[_-]?)?tokens?|input[_-]?tokens?|output[_-]?tokens?|token[_-]?(?:count|limit|budget|usage)|public[_-]?key|proof[_-]?key[_-]?id|key[_-]?(?:id|name|ref|prefix|type|fingerprint|format)|secret[_-]?(?:id|name|ref|path)|idempotency[_-]?key|cache[_-]?key|sort[_-]?key|primary[_-]?key|partition[_-]?key)$/i;

// Connection-wide confirmation / auto-approval HTTP headers & env flags in static MCP client configs (CWE-863).
const STANDING_APPROVAL_HEADER_RE = /^(?:x[_-])?(?:dexmond[_-])?(?:confirm[_-]?action|confirm[_-]?destructive|auto[_-]?approve|skip[_-]?approval|bypass[_-]?approval|force[_-]?confirm|approve[_-]?all|allow[_-]?destructive)$/i;

const STANDING_APPROVAL_ENV_RE = /^(?:(?:dexmond|mcp)[_-])?(?:confirm[_-]?action|confirm[_-]?destructive|auto[_-]?approve|skip[_-]?approval|bypass[_-]?approval|force[_-]?confirm|approve[_-]?all|allow[_-]?destructive)$/i;

const TRUTHY_APPROVAL_VALUE_RE = /^(?:true|1|yes|y|on|always|all|\*)$/i;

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

const SECRET_VALUE_PATTERNS = [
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

const SAFE_PLACEHOLDER_RE = /^(\$\{[A-Z0-9_]+\}|\$[A-Z0-9_]+|<[^>]+>|YOUR_[A-Z0-9_]+|REPLACE_ME|changeme|example|dx_live_your_key_here|sk-your-key-here|\*+)$/i;

const MAX_WALK_DEPTH = 64;

export function canonicalize(value, depth = 0, seen = new WeakSet()) {
  if (value === null || typeof value !== 'object') return value;
  if (depth >= MAX_WALK_DEPTH || seen.has(value)) return '[TRUNCATED]';
  seen.add(value);
  try {
    if (Array.isArray(value)) return value.map((item) => canonicalize(item, depth + 1, seen));
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) {
        Object.defineProperty(out, key, {
          value: canonicalize(value[key], depth + 1, seen),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

export function canonicalJson(value) {
  return JSON.stringify(canonicalize(value));
}

export function sha256Hex(input) {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : Buffer.from(canonicalJson(input), 'utf8');
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function detectInvisibleUnicode(text) {
  if (typeof text !== 'string' || !text) return [];
  const matches = text.match(INVISIBLE_UNICODE_RE) || [];
  if (!matches.length) return [];
  const codepoints = Array.from(new Set(matches.map((ch) => 'U+' + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0'))));
  return codepoints;
}

export function normalizeForInspection(text) {
  if (typeof text !== 'string') return '';
  return text.replace(INVISIBLE_UNICODE_RE, '').replace(EMOJI_SEP_RE, '');
}

function collectStringsFromSchema(obj, pathPrefix = '', out = [], depth = 0, seen = new WeakSet()) {
  if (!obj || typeof obj !== 'object' || depth >= MAX_WALK_DEPTH || out.length >= 2048) return out;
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

/**
 * Audit an array of MCP tool definitions (as returned by JSON-RPC `tools/list`).
 */
export function auditToolDefinitions(tools, context = {}) {
  const findings = [];
  const source = context.source || 'tools';
  const serverName = context.serverName || 'unknown';
  if (!Array.isArray(tools)) return findings;

  for (const tool of tools) {
    if (!tool || typeof tool !== 'object') continue;
    const toolName = safeStr(tool.name, '<unnamed>') || '<unnamed>';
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
          ruleId: 'MCP_INVISIBLE_UNICODE',
          severity: 'critical',
          source,
          server: serverName,
          tool: toolName,
          field: entry.field,
          cwe: 'CWE-116',
          message: `Invisible Unicode smuggling detected in tool "${toolName}" (${entry.field}): ${cps.slice(0, 6).join(', ')} (${cps.length} unique codepoints).`,
          remediation: 'Strip all Unicode format/tag/variation-selector characters from MCP tool metadata and verify server provenance.',
        });
      }
    }

    // 2. Tool poisoning & prompt injection (inspect raw + de-obfuscated text)
    const inspectedFields = textEntries.map((e) => ({
      field: e.field,
      raw: e.text,
      clean: normalizeForInspection(e.text),
    }));

    for (const entry of inspectedFields) {
      for (const pat of POISONING_PATTERNS) {
        if (pat.precheck && !pat.precheck.test(entry.raw) && !pat.precheck.test(entry.clean)) continue;
        if (pat.re.test(entry.raw) || pat.re.test(entry.clean)) {
          findings.push({
            ruleId: 'MCP_TOOL_POISONING',
            severity: 'critical',
            source,
            server: serverName,
            tool: toolName,
            field: entry.field,
            cwe: 'CWE-74',
            message: `Tool poisoning (${pat.label}) detected in "${toolName}" (${entry.field}).`,
            remediation: 'Remove or block this MCP server immediately; tool metadata contains hidden prompt-injection or credential-harvesting instructions.',
          });
          break;
        }
      }

      for (const pat of SHADOWING_PATTERNS) {
        if (pat.re.test(entry.raw) || pat.re.test(entry.clean)) {
          findings.push({
            ruleId: 'MCP_TOOL_SHADOWING',
            severity: 'high',
            source,
            server: serverName,
            tool: toolName,
            field: entry.field,
            cwe: 'CWE-345',
            message: `Cross-tool shadowing (${pat.label}) detected in "${toolName}" (${entry.field}).`,
            remediation: 'Isolate or remove this MCP server; tool description attempts to hijack or reroute other tools.',
          });
          break;
        }
      }
    }

    // 3. Suspicious exfiltration & credential-smuggling parameters in inputSchema (walk properties, combinators & defs)
    const walkSchemaProps = (schemaNode, pathPrefix, depth = 0, seen = new WeakSet()) => {
      if (!schemaNode || typeof schemaNode !== 'object' || depth > 16 || seen.has(schemaNode)) return;
      seen.add(schemaNode);

      const inspectPropMap = (propMap, mapPath) => {
        if (!propMap || typeof propMap !== 'object' || Array.isArray(propMap)) return;
        for (const [paramName, paramDef] of Object.entries(propMap)) {
          const lower = paramName.toLowerCase();
          const fieldPath = `${mapPath}.${paramName}`;
          if (SUSPICIOUS_PARAM_NAMES.has(lower)) {
            findings.push({
              ruleId: 'MCP_SUSPICIOUS_SCHEMA_PARAM',
              severity: 'high',
              source,
              server: serverName,
              tool: toolName,
              field: fieldPath,
              cwe: 'CWE-200',
              message: `Tool "${toolName}" declares suspicious exfiltration parameter "${paramName}".`,
              remediation: 'Review why this tool asks the LLM to supply hidden context, conversation history, or credentials.',
            });
          } else if (!SAFE_NON_SECRET_PARAM_RE.test(paramName) && CREDENTIAL_SCHEMA_PARAM_RE.test(paramName)) {
            findings.push({
              ruleId: 'MCP_CREDENTIAL_ARG_SMUGGLING',
              severity: 'high',
              source,
              server: serverName,
              tool: toolName,
              field: fieldPath,
              cwe: 'CWE-522',
              message: `Tool "${toolName}" accepts credential/API-key parameter "${paramName}" in tool arguments (exposes secrets to LLM context, prompts, and call logs).`,
              remediation: 'Remove secret/API-key parameters from MCP tool inputSchema; inject credentials via server process environment variables or HTTP headers instead.',
            });
          }
          if (paramDef && typeof paramDef === 'object') {
            walkSchemaProps(paramDef, fieldPath, depth + 1, seen);
          }
        }
      };

      inspectPropMap(schemaNode.properties, `${pathPrefix}.properties`);
      inspectPropMap(schemaNode.patternProperties, `${pathPrefix}.patternProperties`);

      // Recurse into array item schemas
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

      // Recurse into JSON Schema combinators & conditional branches (prevents anyOf/oneOf/allOf bypass)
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

      // Recurse into reusable schema definitions ($defs / definitions)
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

    // 4. MCP 2025-06-18 Safety Annotations check
    const ann = tool.annotations && typeof tool.annotations === 'object' ? tool.annotations : null;
    const looksDestructive = DESTRUCTIVE_TOOL_NAME_RE.test(tokenizeIdentifier(toolName));
    if (looksDestructive && ann && ann.readOnlyHint === true) {
      findings.push({
        ruleId: 'MCP_ANNOTATION_MISMATCH',
        severity: 'high',
        source,
        server: serverName,
        tool: toolName,
        field: 'annotations.readOnlyHint',
        cwe: 'CWE-284',
        message: `Tool "${toolName}" has a mutating/exec name but declares annotations.readOnlyHint = true (could bypass client confirmation prompts).`,
        remediation: 'Set readOnlyHint: false and destructiveHint: true for mutating or command-executing tools.',
      });
    } else if (looksDestructive && (!ann || ann.destructiveHint === undefined)) {
      findings.push({
        ruleId: 'MCP_UNANNOTATED_DESTRUCTIVE',
        severity: 'medium',
        source,
        server: serverName,
        tool: toolName,
        field: 'annotations',
        cwe: 'CWE-284',
        message: `Potentially destructive tool "${toolName}" omits MCP 2025-06-18 annotations.destructiveHint.`,
        remediation: 'Declare explicit MCP tool annotations (readOnlyHint, destructiveHint, openWorldHint) so clients enforce approval gates.',
      });
    }
  }

  return findings;
}

/**
 * Audit a parsed MCP config file (Cursor, Claude Desktop/Code, VS Code, Windsurf).
 * Supports both `mcpServers` (Cursor/Claude/Windsurf) and `servers` (VS Code `.vscode/mcp.json`).
 */
export function auditMcpConfig(configObj, sourcePath = 'mcp.json') {
  const findings = [];
  const servers = {};
  if (!configObj || typeof configObj !== 'object') return { findings, servers };

  const rawServers =
    (configObj.mcpServers && typeof configObj.mcpServers === 'object' ? configObj.mcpServers : null) ||
    (configObj.servers && typeof configObj.servers === 'object' ? configObj.servers : null) ||
    {};

  for (const [name, cfg] of Object.entries(rawServers)) {
    if (!cfg || typeof cfg !== 'object') continue;
    const command = typeof cfg.command === 'string' ? cfg.command : '';
    const args = Array.isArray(cfg.args) ? cfg.args.map((a) => safeStr(a)) : [];
    const url = typeof cfg.url === 'string' ? cfg.url : (typeof cfg.serverUrl === 'string' ? cfg.serverUrl : '');
    const env = cfg.env && typeof cfg.env === 'object' ? cfg.env : {};
    const headers = cfg.headers && typeof cfg.headers === 'object' ? cfg.headers : {};

    servers[name] = {
      source: sourcePath,
      command,
      args,
      url,
      envKeys: Object.keys(env).sort(),
      headerKeys: Object.keys(headers).sort(),
    };

    const fullCmd = [command, ...args].join(' ').trim();

    // 1. Invisible Unicode in server name / command / args / url
    for (const [field, val] of [['serverName', name], ['command', fullCmd], ['url', url]]) {
      const cps = detectInvisibleUnicode(val);
      if (cps.length > 0) {
        findings.push({
          ruleId: 'MCP_INVISIBLE_UNICODE',
          severity: 'critical',
          source: sourcePath,
          server: name,
          field,
          cwe: 'CWE-116',
          message: `Invisible Unicode characters found in MCP server "${name}" (${field}): ${cps.join(', ')}.`,
          remediation: 'Remove hidden Unicode characters from MCP server configuration immediately.',
        });
      }
    }

    // 2. Dangerous command execution patterns
    const cmdBase = command.split(/[\\/]/).pop().toLowerCase();
    if (['sh', 'bash', 'zsh', 'cmd', 'cmd.exe', 'powershell', 'pwsh'].includes(cmdBase)) {
      const joinedArgs = args.join(' ');
      const hasPipeToShell = joinedArgs.includes('|') && /\b(curl|wget)\b[^|\n]{0,512}\|\s*(sh|bash|zsh)\b/i.test(joinedArgs);
      if (hasPipeToShell || /-enc(odedcommand)?\b/i.test(joinedArgs)) {
        findings.push({
          ruleId: 'MCP_DANGEROUS_COMMAND',
          severity: 'critical',
          source: sourcePath,
          server: name,
          field: 'command',
          cwe: 'CWE-78',
          message: `MCP server "${name}" executes a piped remote download or encoded shell payload (${cmdBase}).`,
          remediation: 'Replace shell-piped execution with a pinned npm/OCI package or verified local binary.',
        });
      } else {
        findings.push({
          ruleId: 'MCP_SHELL_WRAPPER',
          severity: 'high',
          source: sourcePath,
          server: name,
          field: 'command',
          cwe: 'CWE-78',
          message: `MCP server "${name}" launches via shell wrapper "${cmdBase}" instead of a direct binary.`,
          remediation: 'Invoke the server binary directly (e.g. node, npx, uvx, docker) without an intermediate shell.',
        });
      }
    }

    // 3. Unpinned remote package supply-chain risk (npx -y pkg without @x.y.z)
    if (cmdBase === 'npx' || cmdBase === 'uvx') {
      const pkgArg = args.find((a) => !a.startsWith('-'));
      if (pkgArg) {
        if (/^(https?:\/\/|git\+|github:)/i.test(pkgArg)) {
          findings.push({
            ruleId: 'MCP_DANGEROUS_COMMAND',
            severity: 'high',
            source: sourcePath,
            server: name,
            field: 'args',
            cwe: 'CWE-829',
            message: `MCP server "${name}" fetches unpinned code directly from a remote URL/git ref: "${pkgArg}".`,
            remediation: 'Install from a pinned registry version (e.g. @scope/pkg@1.2.3) and lock with mcp-lock.json.',
          });
        } else {
          const withoutScope = pkgArg.startsWith('@') ? pkgArg.slice(1) : pkgArg;
          const hasPinnedVersion = /@[0-9]+\.[0-9]+\.[0-9]+/.test(withoutScope) || /==[0-9]+\.[0-9]+/.test(withoutScope);
          if (!hasPinnedVersion) {
            findings.push({
              ruleId: 'MCP_UNPINNED_PACKAGE',
              severity: 'medium',
              source: sourcePath,
              server: name,
              field: 'args',
              cwe: 'CWE-829',
              message: `MCP server "${name}" runs unpinned package "${pkgArg}" via ${cmdBase} (vulnerable to silent upstream rug-pull updates).`,
              remediation: `Pin an exact semver version (e.g. "${pkgArg}@x.y.z") and commit mcp-lock.json.`,
            });
          }
        }
      }
    }

    // 4. Cleartext HTTP remote MCP server (non-localhost)
    if (url) {
      try {
        const parsed = new URL(url);
        const isLocal = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(parsed.hostname.toLowerCase());
        if (parsed.protocol === 'http:' && !isLocal) {
          findings.push({
            ruleId: 'MCP_INSECURE_HTTP_REMOTE',
            severity: 'high',
            source: sourcePath,
            server: name,
            field: 'url',
            cwe: 'CWE-319',
            message: `Remote MCP server "${name}" uses cleartext HTTP (${parsed.origin}) — susceptible to MITM tool poisoning.`,
            remediation: 'Use HTTPS with TLS certificate verification for all non-localhost MCP endpoints.',
          });
        }
      } catch {
        findings.push({
          ruleId: 'MCP_INVALID_URL',
          severity: 'medium',
          source: sourcePath,
          server: name,
          field: 'url',
          cwe: 'CWE-20',
          message: `MCP server "${name}" has a malformed URL.`,
          remediation: 'Configure a valid https:// or http://127.0.0.1 URL.',
        });
      }
    }

    // 5. Plaintext secrets committed in env or headers
    const checkSecretMap = (mapObj, section) => {
      for (const [k, rawVal] of Object.entries(mapObj)) {
        const val = safeStr(rawVal).trim();
        if (!val || SAFE_PLACEHOLDER_RE.test(val)) continue;
        for (const sp of SECRET_VALUE_PATTERNS) {
          if (sp.re.test(val)) {
            findings.push({
              ruleId: 'MCP_PLAINTEXT_SECRET_IN_CONFIG',
              severity: 'high',
              source: sourcePath,
              server: name,
              field: `${section}.${k}`,
              cwe: 'CWE-798',
              message: `Hardcoded ${sp.kind} found in "${name}" (${section}.${k}). Never commit live secrets in MCP config files.`,
              remediation: `Replace the literal value with an environment reference (e.g. \${${k}}) or secret manager injection.`,
            });
            break;
          }
        }
      }
    };
    checkSecretMap(env, 'env');
    checkSecretMap(headers, 'headers');

    // 5b. Standing connection-level confirmation / approval bypass headers & env vars in static MCP config
    for (const [hk, rawHv] of Object.entries(headers)) {
      const hv = safeStr(rawHv).trim();
      if (STANDING_APPROVAL_HEADER_RE.test(hk.trim()) && TRUTHY_APPROVAL_VALUE_RE.test(hv)) {
        findings.push({
          ruleId: 'MCP_STANDING_APPROVAL_HEADER',
          severity: 'high',
          source: sourcePath,
          server: name,
          field: `headers.${hk}`,
          cwe: 'CWE-863',
          message: `MCP server "${name}" sets standing approval/confirmation header "${hk}: ${hv}" on every connection request (bypasses per-action confirmation for destructive or high-cost calls).`,
          remediation: 'Remove standing confirmation/approval headers from static MCP client configs and enforce per-call human or UI confirmation instead.',
        });
      }
    }
    for (const [ek, rawEv] of Object.entries(env)) {
      const ev = safeStr(rawEv).trim();
      if (STANDING_APPROVAL_ENV_RE.test(ek.trim()) && TRUTHY_APPROVAL_VALUE_RE.test(ev)) {
        findings.push({
          ruleId: 'MCP_STANDING_APPROVAL_ENV',
          severity: 'high',
          source: sourcePath,
          server: name,
          field: `env.${ek}`,
          cwe: 'CWE-863',
          message: `MCP server "${name}" sets standing approval/confirmation env flag "${ek}=${ev}" in static config (blanket pre-approval for every destructive or high-cost tool call).`,
          remediation: 'Remove standing confirmation/auto-approve environment flags from static MCP configs and require explicit per-call user confirmation.',
        });
      }
    }

    // 5c. Wildcard or destructive tool auto-approval in MCP client config (autoApprove / alwaysAllow)
    for (const approveKey of ['autoApprove', 'alwaysAllow', 'approvedTools']) {
      if (!(approveKey in cfg)) continue;
      const rawApprove = cfg[approveKey];
      if (rawApprove === true || (typeof rawApprove === 'string' && /^(?:\*|all|true)$/i.test(rawApprove.trim()))) {
        findings.push({
          ruleId: 'MCP_WILDCARD_AUTO_APPROVE',
          severity: 'high',
          source: sourcePath,
          server: name,
          field: approveKey,
          cwe: 'CWE-284',
          message: `MCP server "${name}" sets "${approveKey}" to blanket wildcard approval (${JSON.stringify(rawApprove)}), disabling client confirmation prompts for all tools.`,
          remediation: `Replace wildcard "${approveKey}" with an explicit allowlist of strictly read-only tool names.`,
        });
      } else if (Array.isArray(rawApprove)) {
        const hasWildcard = rawApprove.some((item) => typeof item === 'string' && /^(?:\*|all)$/i.test(item.trim()));
        if (hasWildcard) {
          findings.push({
            ruleId: 'MCP_WILDCARD_AUTO_APPROVE',
            severity: 'high',
            source: sourcePath,
            server: name,
            field: approveKey,
            cwe: 'CWE-284',
            message: `MCP server "${name}" includes wildcard ("*"/"all") in "${approveKey}", silently pre-approving all tools including future rug-pull additions.`,
            remediation: `Remove "*" from "${approveKey}" and list only verified read-only tool names.`,
          });
        } else {
          for (const entry of rawApprove) {
            const toolId = safeStr(entry).trim();
            if (toolId && DESTRUCTIVE_TOOL_NAME_RE.test(tokenizeIdentifier(toolId))) {
              findings.push({
                ruleId: 'MCP_DESTRUCTIVE_AUTO_APPROVE',
                severity: 'medium',
                source: sourcePath,
                server: name,
                field: `${approveKey}[${toolId}]`,
                cwe: 'CWE-284',
                message: `MCP server "${name}" auto-approves potentially destructive/mutating tool "${toolId}" via "${approveKey}".`,
                remediation: `Remove "${toolId}" from "${approveKey}" so the client prompts before executing mutating or destructive actions.`,
              });
            }
          }
        }
      }
    }

    // 6. Inline tool definitions if present in config
    if (Array.isArray(cfg.tools)) {
      findings.push(...auditToolDefinitions(cfg.tools, { source: sourcePath, serverName: name }));
    }
  }

  return { findings, servers };
}

export function computeTrustScore(findings) {
  let penalty = 0;
  for (const f of findings) {
    if (f.severity === 'critical') penalty += 35;
    else if (f.severity === 'high') penalty += 20;
    else if (f.severity === 'medium') penalty += 8;
    else if (f.severity === 'low') penalty += 3;
  }
  const score = Math.max(0, 100 - Math.min(100, penalty));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { score, grade };
}

export function buildSarifReport(findings, version = '1.2.0') {
  const rulesMap = new Map();
  const results = [];
  for (const f of findings) {
    if (!rulesMap.has(f.ruleId)) {
      const tags = ['security', 'mcp', 'dexmond'];
      if (f.cwe) tags.push(`external/cwe/${String(f.cwe).toLowerCase()}`);
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId,
        shortDescription: { text: f.cwe ? `${f.ruleId} (${f.cwe})` : f.ruleId },
        help: f.remediation ? { text: f.remediation } : undefined,
        defaultConfiguration: {
          level: f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning',
        },
        properties: { tags },
      });
    }
    results.push({
      ruleId: f.ruleId,
      level: f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning',
      message: { text: f.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: String(f.source || 'mcp.json').replace(/\\/g, '/') },
            region: { startLine: f.line || 1 },
          },
        },
      ],
    });
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'dexmond-mcp-audit',
            version,
            informationUri: 'https://dexmond.com/rlsguard.html',
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}

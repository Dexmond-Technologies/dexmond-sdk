#!/usr/bin/env node
/**
 * Official Dexmond CLI v3.11.0 — Zero-Dependency Wrangler-Grade Terminal Interface
 * Access Dexmond Commercial API, Unified API v1.4, Module Discovery, MCP Init, Model Catalog & Live Probes.
 *
 * Config priority: DEXMOND_API_KEY env -> ~/.dexmond/config.json (chmod 0600, created via `dexmond init`)
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DexmondClient } from '../index.mjs';
import { DexmondUnifiedClient, isLoopbackUrl, validateSafeBaseUrl } from '../unified.mjs';

const CLI_VERSION = '3.11.0';
const CONTROL_CHAR_RE = /[\r\n\x00-\x1f\x7f]/;
const HOSTED_MCP_URL = 'https://api.dexmond.com/mcp';
const PINNED_MCP_SERVER_SPEC = '@dexmond/mcp-server@2.9.0';
const DEFAULT_UNIFIED_URL = 'https://api.dexmond.com';

const MCP_CLIENT_TARGETS = Object.freeze({
  cursor: Object.freeze({ relPath: '.cursor/mcp.json', rootKey: 'mcpServers' }),
  claude: Object.freeze({ relPath: '.mcp.json', rootKey: 'mcpServers' }),
  vscode: Object.freeze({ relPath: '.vscode/mcp.json', rootKey: 'servers' }),
  windsurf: Object.freeze({ relPath: '.windsurf/mcp.json', rootKey: 'mcpServers' }),
});

const VALID_MODEL_PROVIDERS = new Set(['all', 'openai', 'anthropic', 'gemini', 'spacexsi']);
const VALID_ADK_MODES = new Set(['agent_card', 'tool_call', 'a2a_envelope']);
const SECRET_ENV_VARS = [
  'DEXMOND_API_KEY',
  'VERTEX_ACCESS_TOKEN',
  'GOOGLE_VERTEX_ACCESS_TOKEN',
  'X_VERTEX_ACCESS_TOKEN',
  'GEMINI_API_KEY',
  'OPENAI_API_KEY',
  'ANTHROPIC_API_KEY',
  'XAI_API_KEY',
];

function redactSecrets(text, extraValues = []) {
  let outStr = String(text ?? '');
  const literals = new Set();
  for (const envName of SECRET_ENV_VARS) {
    const val = process.env[envName];
    if (typeof val === 'string' && val.trim().length >= 6) literals.add(val.trim());
  }
  for (const v of extraValues) {
    if (typeof v === 'string' && v.trim().length >= 6) literals.add(v.trim());
  }
  for (const secret of literals) {
    outStr = outStr.split(secret).join('[REDACTED]');
  }
  outStr = outStr
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]')
    .replace(/\bX-Vertex-Access-Token\s*[:=]\s*[^\s,'";}\]]+/gi, 'X-Vertex-Access-Token=[REDACTED]')
    .replace(/\bX-API-Key\s*[:=]\s*[^\s,'";}\]]+/gi, 'X-API-Key=[REDACTED]')
    .replace(/\bX-Dexmond-Key\s*[:=]\s*[^\s,'";}\]]+/gi, 'X-Dexmond-Key=[REDACTED]')
    .replace(/\bAuthorization\s*[:=]\s*Bearer\s+[^\s,'";}\]]+/gi, 'Authorization: Bearer [REDACTED]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/g, 'Bearer [REDACTED]')
    .replace(/\bya29\.[A-Za-z0-9._-]{8,}/g, '[REDACTED_VERTEX_TOKEN]')
    .replace(/\bAQ\.[A-Za-z0-9._-]{8,}/g, '[REDACTED_GOOGLE_TOKEN]')
    .replace(/\bdx[mk]_(?:live|test)_[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\bdx_(?:live|test)_[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\bdxk_[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\bAIza[0-9A-Za-z_-]{16,}\b/g, '[REDACTED_GOOGLE_KEY]')
    .replace(/\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g, '[REDACTED_JWT]');
  return outStr;
}

function readJsonFileStrict(filePath, flagName = '--file') {
  if (!filePath || typeof filePath !== 'string' || !filePath.trim()) {
    throw new Error(`Missing required ${flagName} <path>.`);
  }
  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
    throw new Error(`File not found or not a regular file for ${flagName}: "${filePath}".`);
  }
  const raw = fs.readFileSync(filePath, 'utf8');
  try {
    return JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in ${flagName} "${filePath}": ${err.message}`);
  }
}

async function runGoogleVertexModels(rawArgs) {
  const flags = parseFlagArgs(rawArgs, {
    valueFlags: ['--base-url'],
    boolFlags: ['--json'],
  });
  const baseUrl = validateSafeBaseUrl(
    flags['--base-url'] || process.env.DEXMOND_UNIFIED_API_URL || process.env.DEXMOND_UNIFIED_API_BASE || DEFAULT_UNIFIED_URL,
    '--base-url'
  );
  const unified = new DexmondUnifiedClient({ baseUrl });
  const data = await unified.googleVertexModels();
  out(data);
}

async function runGoogleAdkValidate(rawArgs, apiKey) {
  const flags = parseFlagArgs(rawArgs, {
    valueFlags: ['--file', '--mode', '--policy', '--base-url'],
    boolFlags: ['--json', '--sign-receipt'],
  });
  const filePath = flags['--file'];
  const mode = String(flags['--mode'] || '').trim();
  if (!filePath) {
    throw new Error('Usage: dexmond google-adk-validate --file <path> --mode <agent_card|tool_call|a2a_envelope> [--policy <path>] [--base-url <url>]');
  }
  if (!VALID_ADK_MODES.has(mode)) {
    throw new Error(`Invalid or missing --mode "${mode}". Expected one of: agent_card, tool_call, a2a_envelope.`);
  }
  const baseUrl = validateSafeBaseUrl(
    flags['--base-url'] || process.env.DEXMOND_UNIFIED_API_URL || process.env.DEXMOND_UNIFIED_API_BASE || DEFAULT_UNIFIED_URL,
    '--base-url'
  );
  const payloadDoc = readJsonFileStrict(filePath, '--file');
  if (!payloadDoc || typeof payloadDoc !== 'object' || Array.isArray(payloadDoc)) {
    throw new Error(`Expected top-level JSON object in --file "${filePath}".`);
  }
  let policyDoc;
  if (flags['--policy']) {
    policyDoc = readJsonFileStrict(flags['--policy'], '--policy');
    if (!policyDoc || typeof policyDoc !== 'object' || Array.isArray(policyDoc)) {
      throw new Error(`Expected top-level JSON object in --policy "${flags['--policy']}".`);
    }
  }
  const unified = new DexmondUnifiedClient({ apiKey, baseUrl });
  const result = await unified.googleAdkValidate(
    {
      mode,
      payload: payloadDoc,
      ...(policyDoc ? { policy: policyDoc } : {}),
    },
    { signReceipt: Boolean(flags['--sign-receipt']) }
  );
  out(result);
}

async function runGoogleSccExport(rawArgs, apiKey) {
  const flags = parseFlagArgs(rawArgs, {
    valueFlags: ['--file', '--base-url'],
    boolFlags: ['--json', '--sign-receipt'],
  });
  const filePath = flags['--file'];
  if (!filePath) {
    throw new Error('Usage: dexmond google-scc-export --file <path> [--base-url <url>]');
  }
  const baseUrl = validateSafeBaseUrl(
    flags['--base-url'] || process.env.DEXMOND_UNIFIED_API_URL || process.env.DEXMOND_UNIFIED_API_BASE || DEFAULT_UNIFIED_URL,
    '--base-url'
  );
  const doc = readJsonFileStrict(filePath, '--file');
  if (!doc || typeof doc !== 'object') {
    throw new Error(`Expected JSON object or findings array in --file "${filePath}".`);
  }
  const exportPayload = Array.isArray(doc) ? { findings: doc } : doc;
  const unified = new DexmondUnifiedClient({ apiKey, baseUrl });
  const result = await unified.googleSccExport(exportPayload, {
    signReceipt: Boolean(flags['--sign-receipt']),
  });
  out(result);
}

const CLOUDCUT_VALID_SEVERITIES = new Set(['low', 'medium', 'high', 'critical']);
const CLOUDCUT_MAX_FILE_BYTES = 256 * 1024;
const CLOUDCUT_MAX_PROJECT_BYTES = 1024 * 1024;
const CLOUDCUT_MAX_FILES = 128;
const CLOUDCUT_MAX_WALK_DEPTH = 32;
const CLOUDCUT_SKIP_DIRS = new Set(['.git', 'node_modules', '.terraform', 'vendor', 'dist', 'build', '.venv', 'venv']);
const ANSI_ESCAPE_RE = /(?:\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_])/g;

function sanitizeTerminal(value) {
  return String(value ?? '')
    .replace(ANSI_ESCAPE_RE, '')
    .replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, ' ');
}

function parseNumericIpv4Cli(raw) {
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(raw)) {
    const n = raw.toLowerCase().startsWith('0x') ? parseInt(raw, 16) : (/^0[0-7]+$/.test(raw) ? parseInt(raw, 8) : Number(raw));
    if (Number.isInteger(n) && n >= 0 && n <= 0xffffffff) {
      return `${(n >>> 24) & 0xff}.${(n >>> 16) & 0xff}.${(n >>> 8) & 0xff}.${n & 0xff}`;
    }
    return '0.0.0.0';
  }
  const parts = raw.split('.');
  if (parts.length >= 2 && parts.length <= 4 && parts.every((p) => /^(?:0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(p))) {
    const parsePart = (p) => (p.toLowerCase().startsWith('0x') ? parseInt(p, 16) : (p.length > 1 && p.startsWith('0') ? parseInt(p, 8) : Number(p)));
    const nums = parts.map(parsePart);
    if (nums.some((n) => !Number.isInteger(n) || n < 0)) return '0.0.0.0';
    if (nums.length === 4 && nums.every((n) => n <= 255)) return nums.join('.');
    if (nums.length === 3 && nums[0] <= 255 && nums[1] <= 255 && nums[2] <= 0xffff) {
      return `${nums[0]}.${nums[1]}.${(nums[2] >>> 8) & 0xff}.${nums[2] & 0xff}`;
    }
    if (nums.length === 2 && nums[0] <= 255 && nums[1] <= 0xffffff) {
      return `${nums[0]}.${(nums[1] >>> 16) & 0xff}.${(nums[1] >>> 8) & 0xff}.${nums[1] & 0xff}`;
    }
    return '0.0.0.0';
  }
  return null;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONFIG_PATH = process.env.DEXMOND_CONFIG_PATH || path.join(os.homedir(), '.dexmond', 'config.json');
const [, , cmd = 'help', ...args] = process.argv;

function out(obj) {
  process.stdout.write(JSON.stringify(obj, null, 2) + '\n');
}

function readConfig() {
  if (!fs.existsSync(CONFIG_PATH)) return {};
  try {
    return JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
  } catch (err) {
    process.stderr.write(`Warning: ignoring unreadable config ${CONFIG_PATH}: ${err?.message || err}\n`);
    return {};
  }
}

function readFileOrText(arg) {
  if (!arg) return '';
  if (fs.existsSync(arg) && fs.statSync(arg).isFile()) return fs.readFileSync(arg, 'utf8');
  return arg;
}

function parseFlagArgs(rawArgs, { valueFlags = [], boolFlags = [] } = {}) {
  const valueSet = new Set(valueFlags);
  const boolSet = new Set(boolFlags);
  const parsed = {};
  for (let i = 0; i < rawArgs.length; i++) {
    const token = rawArgs[i];
    if (!token.startsWith('--')) {
      throw new Error(`Unexpected argument "${token}". Run "dexmond --help" for usage.`);
    }
    const eqIdx = token.indexOf('=');
    const flag = eqIdx === -1 ? token : token.slice(0, eqIdx);
    if (boolSet.has(flag)) {
      if (eqIdx !== -1) {
        const val = token.slice(eqIdx + 1).toLowerCase();
        if (val === 'true' || val === '1') parsed[flag] = true;
        else if (val === 'false' || val === '0') parsed[flag] = false;
        else throw new Error(`Invalid boolean value for ${flag}: "${token.slice(eqIdx + 1)}".`);
      } else {
        parsed[flag] = true;
      }
      continue;
    }
    if (valueSet.has(flag)) {
      let val;
      if (eqIdx !== -1) {
        val = token.slice(eqIdx + 1);
      } else {
        const next = rawArgs[i + 1];
        if (next === undefined || next.startsWith('--')) {
          throw new Error(`Missing value for ${flag}.`);
        }
        val = rawArgs[++i];
      }
      if (!val.trim()) {
        throw new Error(`Empty value for ${flag}.`);
      }
      parsed[flag] = val;
      continue;
    }
    throw new Error(`Unknown flag "${flag}". Run "dexmond --help" for usage.`);
  }
  return parsed;
}

function formatTable(headers, rows) {
  const safeHeaders = headers.map((h) => sanitizeTerminal(h));
  const strRows = rows.map((r) => safeHeaders.map((_, idx) => sanitizeTerminal(r[idx] ?? '')));
  const widths = safeHeaders.map((h, idx) => Math.max(h.length, ...strRows.map((r) => r[idx].length)));
  const padRow = (cols) => cols.map((c, idx) => c.padEnd(widths[idx])).join('  ').trimEnd();
  const sep = widths.map((w) => '-'.repeat(w)).join('  ');
  return [padRow(safeHeaders), sep, ...strRows.map(padRow)].join('\n');
}

function buildMcpServerEntry(client, mode) {
  if (mode === 'hosted') {
    const baseHeaders = { Authorization: 'Bearer ${DEXMOND_API_KEY}' };
    if (client === 'windsurf') {
      return { serverUrl: HOSTED_MCP_URL, headers: baseHeaders };
    }
    if (client === 'claude' || client === 'vscode') {
      return { type: 'http', url: HOSTED_MCP_URL, headers: baseHeaders };
    }
    return { url: HOSTED_MCP_URL, headers: baseHeaders };
  }
  const stdioEntry = {
    command: 'npx',
    args: ['-y', PINNED_MCP_SERVER_SPEC],
    env: {
      DEXMOND_API_KEY: '${DEXMOND_API_KEY}',
    },
  };
  if (client === 'vscode') {
    return { type: 'stdio', ...stdioEntry };
  }
  return stdioEntry;
}

function lstatOrNull(p) {
  try {
    return fs.lstatSync(p);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

function writeMcpConfigSafely(relPath, rootKey, entry) {
  const cwdReal = fs.realpathSync(process.cwd());
  const segments = relPath.split('/').filter(Boolean);
  if (
    segments.length === 0
    || segments.some((s) => s === '.' || s === '..' || s.includes('\\') || s.includes('/'))
  ) {
    throw new Error(`PATH_TRAVERSAL_BLOCKED: Refusing unsafe MCP config path "${relPath}".`);
  }
  const fullPath = path.resolve(cwdReal, ...segments);
  const relCheck = path.relative(cwdReal, fullPath);
  if (!relCheck || relCheck.startsWith('..') || path.isAbsolute(relCheck)) {
    throw new Error(`PATH_TRAVERSAL_BLOCKED: Target "${relPath}" escapes current working directory.`);
  }

  // Inspect every parent directory component with lstat (catches live AND dangling symlinks)
  let walk = cwdReal;
  for (const dirSeg of segments.slice(0, -1)) {
    walk = path.join(walk, dirSeg);
    const st = lstatOrNull(walk);
    if (st) {
      if (st.isSymbolicLink()) {
        throw new Error(`SYMLINK_REFUSED: Refusing to traverse symlink directory "${dirSeg}".`);
      }
      if (!st.isDirectory()) {
        throw new Error(`INVALID_TARGET: Path component "${dirSeg}" exists and is not a directory.`);
      }
    }
  }

  // Inspect target file itself with lstat (catches live AND dangling symlinks)
  const targetStat = lstatOrNull(fullPath);
  if (targetStat) {
    if (targetStat.isSymbolicLink()) {
      throw new Error(`SYMLINK_REFUSED: Refusing to write to symlink "${relPath}".`);
    }
    if (!targetStat.isFile()) {
      throw new Error(`INVALID_TARGET: "${relPath}" exists and is not a regular file.`);
    }
  }

  const parentDir = path.dirname(fullPath);
  fs.mkdirSync(parentDir, { recursive: true });
  const parentReal = fs.realpathSync(parentDir);
  if (parentReal !== cwdReal && !parentReal.startsWith(cwdReal + path.sep)) {
    throw new Error(`PATH_TRAVERSAL_BLOCKED: Resolved directory for "${relPath}" escapes working directory.`);
  }

  let merged = { [rootKey]: { dexmond: entry } };
  let preservedServers = [];
  const existed = Boolean(targetStat);

  if (existed) {
    const raw = fs.readFileSync(fullPath, 'utf8');
    let existing;
    try {
      existing = raw.trim() ? JSON.parse(raw) : {};
    } catch (err) {
      throw new Error(`INVALID_EXISTING_CONFIG: Cannot merge into unreadable JSON "${relPath}": ${err.message}`);
    }
    if (!existing || typeof existing !== 'object' || Array.isArray(existing)) {
      throw new Error(`INVALID_EXISTING_CONFIG: Expected top-level JSON object in "${relPath}".`);
    }
    const existingSection = existing[rootKey];
    if (existingSection !== undefined && (!existingSection || typeof existingSection !== 'object' || Array.isArray(existingSection))) {
      throw new Error(`INVALID_EXISTING_CONFIG: Expected "${rootKey}" in "${relPath}" to be a JSON object.`);
    }
    const priorMap = existingSection ? { ...existingSection } : {};
    preservedServers = Object.keys(priorMap).filter((k) => k !== 'dexmond');
    merged = {
      ...existing,
      [rootKey]: {
        ...priorMap,
        dexmond: entry,
      },
    };
  }

  const noFollow = typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0;
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | noFollow;
  let fd;
  try {
    fd = fs.openSync(fullPath, flags, 0o644);
    fs.writeFileSync(fd, JSON.stringify(merged, null, 2) + '\n', 'utf8');
  } catch (err) {
    if (err && err.code === 'ELOOP') {
      throw new Error(`SYMLINK_REFUSED: Refusing to write to symlink "${relPath}".`);
    }
    throw err;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }

  return { merged, existed, preservedServers };
}

function runInitMcp(rawArgs) {
  const flags = parseFlagArgs(rawArgs, {
    valueFlags: ['--client', '--mode'],
    boolFlags: ['--write'],
  });
  const client = String(flags['--client'] || 'cursor').toLowerCase();
  const mode = String(flags['--mode'] || 'hosted').toLowerCase();
  const shouldWrite = Boolean(flags['--write']);

  const target = MCP_CLIENT_TARGETS[client];
  if (!target) {
    throw new Error(`Invalid --client "${client}". Expected one of: cursor, claude, vscode, windsurf.`);
  }
  if (mode !== 'hosted' && mode !== 'stdio') {
    throw new Error(`Invalid --mode "${mode}". Expected one of: hosted, stdio.`);
  }

  const entry = buildMcpServerEntry(client, mode);
  if (!shouldWrite) {
    out({ [target.rootKey]: { dexmond: entry } });
    return;
  }

  const { merged, existed, preservedServers } = writeMcpConfigSafely(target.relPath, target.rootKey, entry);
  out({
    ok: true,
    action: 'written',
    client,
    mode,
    path: target.relPath,
    merged: existed,
    preserved_servers: preservedServers,
    config: merged,
  });
}

function normalizeOpenAiModels(json) {
  const rows = [];
  const source = json?.source || '';
  if (json?.models && typeof json.models === 'object' && !Array.isArray(json.models)) {
    for (const [category, list] of Object.entries(json.models)) {
      if (!Array.isArray(list)) continue;
      for (const item of list) {
        const id = typeof item === 'string' ? item : String(item?.id || item?.name || '');
        if (!id) continue;
        rows.push({
          provider: 'openai',
          id,
          category,
          details: source || 'allowlist',
        });
      }
    }
    return rows;
  }
  const arr = Array.isArray(json?.models) ? json.models : (Array.isArray(json?.data) ? json.data : []);
  for (const item of arr) {
    if (typeof item === 'string') {
      rows.push({ provider: 'openai', id: item, category: 'default', details: source || '' });
    } else if (item && typeof item === 'object' && (item.id || item.name)) {
      rows.push({
        provider: 'openai',
        id: String(item.id || item.name),
        category: String(item.category || item.modality || item.tier || 'default'),
        details: String(item.status || source || ''),
      });
    }
  }
  return rows;
}

function formatContextDetails(item) {
  const parts = [];
  if (typeof item.context_window === 'number' && item.context_window > 0) {
    parts.push(`ctx=${Math.round(item.context_window / 1000)}k`);
  }
  if (typeof item.max_output_tokens === 'number' && item.max_output_tokens > 0) {
    parts.push(`out=${Math.round(item.max_output_tokens / 1000)}k`);
  }
  if (item.status) parts.push(String(item.status));
  return parts.join(' ');
}

function normalizeStructuredProviderModels(provider, json, defaultCategory) {
  const arr = Array.isArray(json?.models) ? json.models : (Array.isArray(json?.data) ? json.data : []);
  const rows = [];
  for (const item of arr) {
    if (typeof item === 'string') {
      rows.push({ provider, id: item, category: defaultCategory, details: '' });
    } else if (item && typeof item === 'object' && (item.id || item.name)) {
      rows.push({
        provider,
        id: String(item.id || item.name),
        category: String(item.modality || item.tier || item.family || defaultCategory),
        context_window: typeof item.context_window === 'number' ? item.context_window : null,
        max_output_tokens: typeof item.max_output_tokens === 'number' ? item.max_output_tokens : null,
        status: item.status ? String(item.status) : null,
        details: formatContextDetails(item),
      });
    }
  }
  return rows;
}

function normalizeSpaceXsiModels(json) {
  const modules = Array.isArray(json?.modules) ? json.modules : [];
  const mod = modules.find((m) => String(m?.module_id || '').toLowerCase() === 'spacexsi');
  const ops = Array.isArray(mod?.operations)
    ? mod.operations
    : modules.flatMap((m) => (Array.isArray(m?.operations) ? m.operations : [])).filter((op) => /^spacexsi/i.test(String(op?.slug || '')));
  return ops.map((op) => {
    const id = String(op.slug || op.service_id || '');
    const parts = [];
    if (op.service_id) parts.push(String(op.service_id));
    if (typeof op.credits === 'number') parts.push(`${op.credits} cr`);
    if (op.tool_name) parts.push(String(op.tool_name));
    return {
      provider: 'spacexsi',
      id,
      service_id: op.service_id || null,
      category: String(op.mode || op.tier || 'sync'),
      name: op.name || null,
      credits: typeof op.credits === 'number' ? op.credits : null,
      tool_name: op.tool_name || null,
      details: parts.join(' | '),
    };
  });
}

async function runModels(rawArgs) {
  const flags = parseFlagArgs(rawArgs, {
    valueFlags: ['--provider', '--base-url'],
    boolFlags: ['--json'],
  });
  const providerFilter = String(flags['--provider'] || 'all').toLowerCase();
  if (!VALID_MODEL_PROVIDERS.has(providerFilter)) {
    throw new Error(`Invalid --provider "${providerFilter}". Expected one of: all, openai, anthropic, gemini, spacexsi.`);
  }
  const baseUrl = validateSafeBaseUrl(
    flags['--base-url'] || process.env.DEXMOND_UNIFIED_API_URL || DEFAULT_UNIFIED_URL,
    '--base-url'
  );
  const asJson = Boolean(flags['--json']);

  const selected = providerFilter === 'all'
    ? ['openai', 'anthropic', 'gemini', 'spacexsi']
    : [providerFilter];

  const endpointMap = {
    openai: { path: '/v1/openai/models', parse: normalizeOpenAiModels },
    anthropic: { path: '/v1/anthropic/models', parse: (j) => normalizeStructuredProviderModels('anthropic', j, 'messages') },
    gemini: { path: '/v1/gemini/models', parse: (j) => normalizeStructuredProviderModels('gemini', j, 'generate') },
    spacexsi: { path: '/v1/modules', parse: normalizeSpaceXsiModels },
  };

  const results = await Promise.all(
    selected.map(async (prov) => {
      const ep = endpointMap[prov];
      const probe = await probeUrl(`${baseUrl}${ep.path}`, 8000);
      const ok = probe.ok && probe.json !== null && typeof probe.json === 'object';
      const models = ok ? ep.parse(probe.json) : [];
      return [
        prov,
        {
          ok,
          endpoint: ep.path,
          status: probe.status,
          latency_ms: probe.latency_ms,
          count: models.length,
          ...(ok ? {} : { error: probe.error || `HTTP ${probe.status || 0}` }),
          models,
        },
      ];
    })
  );

  const providers = Object.fromEntries(results);
  const allModels = results.flatMap(([, r]) => r.models);
  const ok = results.every(([, r]) => r.ok);

  const payload = {
    ok,
    cli_version: CLI_VERSION,
    base_url: baseUrl,
    provider_filter: providerFilter,
    total_count: allModels.length,
    providers,
    models: allModels,
  };

  if (asJson) {
    out(payload);
  } else {
    const tableRows = allModels.map((m) => [m.provider, m.id, m.category || '-', m.details || '-']);
    if (tableRows.length > 0) {
      process.stdout.write(formatTable(['PROVIDER', 'MODEL / OPERATION', 'CATEGORY', 'DETAILS'], tableRows) + '\n');
    } else {
      process.stdout.write('No models discovered.\n');
    }
    const failed = results.filter(([, r]) => !r.ok).map(([p, r]) => `${p} (${r.error || `HTTP ${r.status}`})`);
    process.stdout.write(`\nTotal: ${allModels.length} entries across ${selected.length} provider(s) from ${baseUrl}\n`);
    if (failed.length > 0) {
      process.stdout.write(`Errors: ${failed.join(', ')}\n`);
    }
  }
  return ok;
}

async function probeMcpRpc(url, method, params, timeoutMs = 8000) {
  const t0 = Date.now();
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'MCP-Protocol-Version': '2025-06-18',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method,
        params,
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
      json = null;
    }
    const rpcErr = json?.error ? (json.error.message || JSON.stringify(json.error)) : null;
    return {
      reachable: true,
      status: res.status,
      ok: res.ok && json !== null && !rpcErr,
      latency_ms: Date.now() - t0,
      json,
      ...(rpcErr ? { error: rpcErr } : {}),
    };
  } catch (err) {
    return {
      reachable: false,
      status: 0,
      ok: false,
      latency_ms: Date.now() - t0,
      json: null,
      error: String(err.message || err),
    };
  }
}

async function runProbe(rawArgs) {
  const flags = parseFlagArgs(rawArgs, {
    valueFlags: ['--base-url'],
    boolFlags: ['--json'],
  });
  const baseUrl = validateSafeBaseUrl(
    flags['--base-url'] || process.env.DEXMOND_UNIFIED_API_URL || DEFAULT_UNIFIED_URL,
    '--base-url'
  );
  const asJson = Boolean(flags['--json']);
  const t0 = Date.now();

  const [health, catalog, modules, mcpSeq] = await Promise.all([
    probeUrl(`${baseUrl}/v1/health`, 8000),
    probeUrl(`${baseUrl}/v1/catalog`, 8000),
    probeUrl(`${baseUrl}/v1/modules`, 8000),
    (async () => {
      const init = await probeMcpRpc(`${baseUrl}/mcp`, 'initialize', {
        protocolVersion: '2025-06-18',
        capabilities: {},
        clientInfo: { name: 'dexmond-cli', version: CLI_VERSION },
      }, 8000);
      const tools = await probeMcpRpc(`${baseUrl}/mcp`, 'tools/list', {}, 8000);
      return { init, tools };
    })(),
  ]);

  const totalLatencyMs = Date.now() - t0;
  const hJson = health.json && typeof health.json === 'object' ? health.json : null;
  const cJson = catalog.json && typeof catalog.json === 'object' ? catalog.json : null;
  const mJson = modules.json && typeof modules.json === 'object' ? modules.json : null;
  const initRes = mcpSeq.init.json?.result && typeof mcpSeq.init.json.result === 'object' ? mcpSeq.init.json.result : null;
  const toolsList = Array.isArray(mcpSeq.tools.json?.result?.tools) ? mcpSeq.tools.json.result.tools : null;

  const providers = {
    openai: Boolean(hJson?.openai_provider_enabled ?? hJson?.providers?.openai ?? false),
    anthropic: Boolean(hJson?.anthropic_provider_enabled ?? hJson?.providers?.anthropic ?? false),
    gemini: Boolean(hJson?.gemini_provider_enabled ?? hJson?.providers?.gemini ?? false),
  };

  const serviceCount = typeof cJson?.published_service_count === 'number'
    ? cJson.published_service_count
    : (typeof cJson?.total_catalog_services === 'number'
      ? cJson.total_catalog_services
      : (Array.isArray(cJson?.services) ? cJson.services.length : null));
  const totalCatalogServices = typeof cJson?.total_catalog_services === 'number' ? cJson.total_catalog_services : serviceCount;
  const moduleCount = typeof mJson?.module_count === 'number'
    ? mJson.module_count
    : (Array.isArray(mJson?.modules) ? mJson.modules.length : null);
  const mcpToolCount = toolsList ? toolsList.length : null;

  const healthOk = health.ok && Boolean(hJson) && (hJson.status === 'ok' || hJson.ok === true);
  const catalogOk = catalog.ok && typeof serviceCount === 'number';
  const modulesOk = modules.ok && Boolean(mJson) && mJson.ok !== false && typeof moduleCount === 'number';
  const mcpInitOk = mcpSeq.init.ok && Boolean(initRes);
  const mcpToolsOk = mcpSeq.tools.ok && typeof mcpToolCount === 'number';

  const healthy = healthOk && catalogOk && modulesOk && mcpInitOk && mcpToolsOk;

  const report = {
    ok: healthy,
    status: healthy ? 'healthy' : 'degraded',
    cli_version: CLI_VERSION,
    base_url: baseUrl,
    total_latency_ms: totalLatencyMs,
    providers,
    service_count: serviceCount,
    total_catalog_services: totalCatalogServices,
    module_count: moduleCount,
    mcp_tool_count: mcpToolCount,
    mcp: {
      protocol_version: initRes?.protocolVersion || null,
      server_info: initRes?.serverInfo || null,
      tool_count: mcpToolCount,
    },
    checks: {
      health: {
        ok: healthOk,
        status: health.status,
        latency_ms: health.latency_ms,
        version: hJson?.version || null,
        service: hJson?.service || null,
        ...(health.error ? { error: health.error } : {}),
      },
      catalog: {
        ok: catalogOk,
        status: catalog.status,
        latency_ms: catalog.latency_ms,
        service_count: serviceCount,
        total_catalog_services: totalCatalogServices,
        ...(catalog.error ? { error: catalog.error } : {}),
      },
      modules: {
        ok: modulesOk,
        status: modules.status,
        latency_ms: modules.latency_ms,
        module_count: moduleCount,
        ...(modules.error ? { error: modules.error } : {}),
      },
      mcp_initialize: {
        ok: mcpInitOk,
        status: mcpSeq.init.status,
        latency_ms: mcpSeq.init.latency_ms,
        protocol_version: initRes?.protocolVersion || null,
        ...(mcpSeq.init.error ? { error: mcpSeq.init.error } : {}),
      },
      mcp_tools_list: {
        ok: mcpToolsOk,
        status: mcpSeq.tools.status,
        latency_ms: mcpSeq.tools.latency_ms,
        tool_count: mcpToolCount,
        ...(mcpSeq.tools.error ? { error: mcpSeq.tools.error } : {}),
      },
    },
  };

  if (asJson) {
    out(report);
  } else {
    process.stdout.write(`Dexmond Unified API Probe — ${baseUrl} [${healthy ? 'HEALTHY' : 'DEGRADED'}] (${totalLatencyMs}ms)\n\n`);
    const rows = [
      ['GET /v1/health', healthOk ? 'PASS' : 'FAIL', String(health.status), `${health.latency_ms}ms`, hJson?.version || health.error || '-'],
      ['GET /v1/catalog', catalogOk ? 'PASS' : 'FAIL', String(catalog.status), `${catalog.latency_ms}ms`, serviceCount !== null ? `${serviceCount} published services` : (catalog.error || '-')],
      ['GET /v1/modules', modulesOk ? 'PASS' : 'FAIL', String(modules.status), `${modules.latency_ms}ms`, moduleCount !== null ? `${moduleCount} modules` : (modules.error || '-')],
      ['POST /mcp (initialize)', mcpInitOk ? 'PASS' : 'FAIL', String(mcpSeq.init.status), `${mcpSeq.init.latency_ms}ms`, initRes?.protocolVersion ? `MCP ${initRes.protocolVersion}` : (mcpSeq.init.error || '-')],
      ['POST /mcp (tools/list)', mcpToolsOk ? 'PASS' : 'FAIL', String(mcpSeq.tools.status), `${mcpSeq.tools.latency_ms}ms`, mcpToolCount !== null ? `${mcpToolCount} tools` : (mcpSeq.tools.error || '-')],
    ];
    process.stdout.write(formatTable(['ENDPOINT', 'STATUS', 'HTTP', 'LATENCY', 'SUMMARY'], rows) + '\n\n');
    process.stdout.write(
      `Providers: openai=${providers.openai ? 'enabled' : 'disabled'}, anthropic=${providers.anthropic ? 'enabled' : 'disabled'}, gemini=${providers.gemini ? 'enabled' : 'disabled'}\n`
    );
    process.stdout.write(
      `Counts: services=${serviceCount ?? 'n/a'}, modules=${moduleCount ?? 'n/a'}, mcp_tools=${mcpToolCount ?? 'n/a'}\n`
    );
  }
  return healthy;
}

async function probeUrl(url, timeoutMs = 4000) {
  const t0 = Date.now();
  try {
    const res = await fetch(url, {
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
      json = null;
    }
    return { reachable: true, status: res.status, ok: res.ok, latency_ms: Date.now() - t0, json };
  } catch (err) {
    return { reachable: false, status: 0, ok: false, latency_ms: Date.now() - t0, error: String(err.message || err) };
  }
}

async function runDoctor(client) {
  const checks = [];
  const nodeMajor = Number(process.versions.node.split('.')[0] || 0);
  checks.push({
    check: 'node_runtime',
    status: nodeMajor >= 18 ? 'pass' : 'fail',
    version: process.version,
    note: nodeMajor >= 24 ? 'Node 24+ native FIPS-203/204 OpenSSL 3.5 ready' : 'Node 18+ OK (upgrade to Node 24+ for native PQ crypto in Unified API)',
  });

  // Credential check (NEVER prints any secret value)
  let configPerms = null;
  if (fs.existsSync(CONFIG_PATH)) {
    try {
      const mode = fs.statSync(CONFIG_PATH).mode & 0o777;
      configPerms = '0' + mode.toString(8);
    } catch (err) {
      configPerms = `unreadable(${err?.code || 'error'})`;
    }
  }
  const hasKey = Boolean(client.apiKey);
  const validFormat = hasKey && client.apiKey.startsWith('dx_live_');
  checks.push({
    check: 'api_key_config',
    status: validFormat ? 'pass' : 'warn',
    configured: hasKey,
    source: process.env.DEXMOND_API_KEY ? 'env:DEXMOND_API_KEY' : (fs.existsSync(CONFIG_PATH) ? CONFIG_PATH : 'none'),
    config_permissions: configPerms,
    note: validFormat
      ? (configPerms && configPerms !== '0600' ? `Key present; tighten ${CONFIG_PATH} to chmod 0600` : 'API key configured (prefix dx_live_)')
      : 'Not set — run `dexmond init --key dx_live_...` or register free at https://dexmond.com/register.php',
  });

  // Live public module discovery probe
  const modulesUrl = `${client.baseUrl.replace(/\/+$/, '')}/api/v1/modules.php`;
  const modProbe = await probeUrl(modulesUrl, 6000);
  checks.push({
    check: 'commercial_module_discovery',
    status: modProbe.ok && modProbe.json?.ok ? 'pass' : 'fail',
    url: modulesUrl,
    http_status: modProbe.status,
    latency_ms: modProbe.latency_ms,
    module_count: modProbe.json?.module_count ?? null,
    latest_mcp: modProbe.json?.mcp_package ?? null,
    latest_sdks: modProbe.json?.sdk_packages ?? null,
  });

  // Optional Unified API probe
  const unifiedBase = (process.env.DEXMOND_UNIFIED_API_URL || 'https://api.dexmond.com').replace(/\/+$/, '');
  const unifiedProbe = await probeUrl(`${unifiedBase}/v1/health`, 5000);
  checks.push({
    check: 'unified_api_health',
    status: unifiedProbe.ok ? 'pass' : 'warn',
    url: `${unifiedBase}/v1/health`,
    http_status: unifiedProbe.status,
    latency_ms: unifiedProbe.latency_ms,
    api_version: unifiedProbe.json?.version ?? unifiedProbe.json?.api_version ?? null,
    note: unifiedProbe.ok ? 'Unified API v1.4 reachable' : 'Optional Unified API /v1/health not active at this endpoint (Commerce Gateway remains primary)',
  });

  // Optional loopback edge bridges (SSRF-safe: strictly 127.0.0.1 / localhost / [::1])
  for (const [label, envVar, defaultUrl] of [
    ['prolab_local_bridge', 'PROLAB_BRIDGE_URL', 'http://127.0.0.1:18765'],
    ['sentinel_edge_bridge', 'SENTINEL_BRIDGE_URL', 'http://127.0.0.1:18766'],
  ]) {
    const raw = (process.env[envVar] || defaultUrl).replace(/\/+$/, '');
    if (!isLoopbackUrl(raw)) {
      checks.push({ check: label, status: 'fail', url: raw, note: `SSRF_BLOCKED: ${envVar} must target loopback only (127.0.0.1/localhost/[::1])` });
      continue;
    }
    const p = await probeUrl(`${raw}/v1/health`, 1500);
    checks.push({
      check: label,
      status: p.ok ? 'pass' : 'info',
      url: `${raw}/v1/health`,
      running: p.ok,
      latency_ms: p.latency_ms,
      version: p.json?.version ?? null,
      mutations_enabled: p.json?.mutations_enabled ?? p.json?.enforce_enabled ?? null,
      note: p.ok ? 'Local loopback bridge online' : 'Not running locally (optional — start when using local hardware/firewall edge tools)',
    });
  }

  // Optional live authenticated echo if key present
  if (validFormat) {
    try {
      const echo = await client.echo();
      checks.push({
        check: 'authenticated_balance',
        status: echo?.ok ? 'pass' : 'fail',
        plan: echo?.plan ?? echo?.data?.plan ?? null,
        available_credits: echo?.available_credits ?? echo?.data?.available_credits ?? null,
      });
    } catch (err) {
      checks.push({ check: 'authenticated_balance', status: 'fail', error: String(err.message || err), http_status: err.status || 0 });
    }
  }

  const failed = checks.filter((c) => c.status === 'fail').length;
  return {
    ok: failed === 0,
    cli_version: CLI_VERSION,
    passed: checks.filter((c) => c.status === 'pass').length,
    warnings: checks.filter((c) => c.status === 'warn').length,
    failed,
    checks,
  };
}

async function runMcpCheck(targetUrl, apiKey) {
  const rawBase = String(targetUrl || process.env.DEXMOND_UNIFIED_API_URL || 'https://api.dexmond.com')
    .trim()
    .replace(/\/+$/, '')
    .replace(/\/v1\/mcp$|\/mcp$/, '');
  const u = new DexmondUnifiedClient({ baseUrl: rawBase, apiKey });
  const t0 = Date.now();
  const init = await u.mcpInitialize({ name: 'dexmond-cli', version: CLI_VERSION });
  const tools = await u.mcpListTools();
  const secretArgRe = /^(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|private[_-]?key)$/i;
  const missingAnnotations = [];
  const credentialArgWarnings = [];
  let readOnlyCount = 0;
  let mutatingCount = 0;
  for (const t of tools) {
    const ann = t && t.annotations;
    if (!ann || typeof ann.readOnlyHint !== 'boolean' || typeof ann.destructiveHint !== 'boolean') {
      missingAnnotations.push(t?.name || '(unnamed)');
    } else if (ann.readOnlyHint) {
      readOnlyCount += 1;
    } else {
      mutatingCount += 1;
    }
    const props = t?.inputSchema?.properties || {};
    for (const k of Object.keys(props)) {
      if (secretArgRe.test(k)) credentialArgWarnings.push(`${t?.name || '(unnamed)'}.${k}`);
    }
  }
  return {
    ok: missingAnnotations.length === 0 && credentialArgWarnings.length === 0,
    endpoint: `${rawBase}/v1/mcp`,
    latency_ms: Date.now() - t0,
    protocol_version: init?.protocolVersion || null,
    server_info: init?.serverInfo || null,
    tool_count: tools.length,
    annotated_count: tools.length - missingAnnotations.length,
    read_only_count: readOnlyCount,
    mutating_count: mutatingCount,
    missing_annotations: missingAnnotations,
    credential_arg_warnings: credentialArgWarnings,
  };
}

function isCloudcutTerraformFile(fileName) {
  const lower = String(fileName || '').toLowerCase();
  return (
    lower.endsWith('.tf')
    || lower.endsWith('.tf.json')
    || lower.endsWith('.tfvars')
    || lower.endsWith('.tfvars.json')
  );
}

function readRegularFileNoFollow(filePath, label, maxBytes) {
  const noFollow = typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0;
  const nonBlock = typeof fs.constants.O_NONBLOCK === 'number' ? fs.constants.O_NONBLOCK : 0;
  let fd;
  try {
    fd = fs.openSync(filePath, fs.constants.O_RDONLY | noFollow | nonBlock);
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile()) {
      throw new Error(`INVALID_TARGET: "${label}" is not a regular file.`);
    }
    if (fstat.size > maxBytes) {
      throw new Error(`FILE_TOO_LARGE: "${label}" (${fstat.size} bytes) exceeds per-file 256 KiB (${maxBytes} bytes) cap.`);
    }
    const chunks = [];
    let total = 0;
    const chunkBuf = Buffer.alloc(16384);
    while (true) {
      const remaining = (maxBytes + 1) - total;
      const toRead = Math.min(chunkBuf.length, remaining);
      const n = fs.readSync(fd, chunkBuf, 0, toRead, null);
      if (n === 0) break;
      total += n;
      if (total > maxBytes) {
        throw new Error(`FILE_TOO_LARGE: "${label}" (${total} bytes) exceeds per-file 256 KiB (${maxBytes} bytes) cap.`);
      }
      chunks.push(Buffer.from(chunkBuf.subarray(0, n)));
    }
    const buf = Buffer.concat(chunks, total);
    return { content: buf.toString('utf8'), bytes: buf.length };
  } catch (err) {
    if (err && err.code === 'ELOOP') {
      throw new Error(`SYMLINK_REFUSED: Refusing to read symlink "${label}".`);
    }
    throw err;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function collectCloudcutTerraformFiles(targetArg) {
  const rawTarget = String(targetArg || '').trim();
  if (!rawTarget || CONTROL_CHAR_RE.test(rawTarget)) {
    throw new Error('Usage: dexmond cloudcut-scan <dir-or-file> [--severity low|medium|high|critical] [--sign-receipt] [--base-url <url>] [--json]');
  }
  const rawSegments = rawTarget.split(/[\\/]/);
  if (rawSegments.includes('..')) {
    throw new Error(`PATH_TRAVERSAL_BLOCKED: Refusing parent traversal ".." in path "${rawTarget}".`);
  }

  let absTarget;
  if (path.isAbsolute(rawTarget)) {
    absTarget = path.resolve(rawTarget);
    const parsedAbs = path.parse(absTarget);
    const parts = absTarget.slice(parsedAbs.root.length).split(path.sep).filter(Boolean);
    const darwinSysLinks = process.platform === 'darwin' ? new Set(['/tmp', '/var', '/etc']) : new Set();
    let walkPath = parsedAbs.root;
    for (const seg of parts) {
      walkPath = path.join(walkPath, seg);
      if (darwinSysLinks.has(walkPath)) continue;
      const st = lstatOrNull(walkPath);
      if (st && st.isSymbolicLink()) {
        throw new Error(`SYMLINK_REFUSED: Refusing to traverse symlink "${seg}" in "${rawTarget}".`);
      }
    }
  } else {
    const cwdReal = fs.realpathSync(process.cwd());
    absTarget = path.resolve(cwdReal, rawTarget);
    const relFromCwd = path.relative(cwdReal, absTarget);
    if (relFromCwd.startsWith('..') || path.isAbsolute(relFromCwd)) {
      throw new Error(`PATH_TRAVERSAL_BLOCKED: Target "${rawTarget}" escapes current working directory.`);
    }
    // Check intermediate components from cwd to target for symlinks
    if (relFromCwd) {
      let walkPath = cwdReal;
      for (const seg of relFromCwd.split(path.sep).filter(Boolean)) {
        walkPath = path.join(walkPath, seg);
        const st = lstatOrNull(walkPath);
        if (st && st.isSymbolicLink()) {
          throw new Error(`SYMLINK_REFUSED: Refusing to traverse symlink "${seg}" in "${rawTarget}".`);
        }
      }
    }
  }

  const targetStat = lstatOrNull(absTarget);
  if (!targetStat) {
    throw new Error(`NOT_FOUND: Target path "${rawTarget}" does not exist.`);
  }
  if (targetStat.isSymbolicLink()) {
    throw new Error(`SYMLINK_REFUSED: Refusing to scan symlink "${rawTarget}".`);
  }

  const files = [];
  let totalBytes = 0;

  if (targetStat.isFile()) {
    const baseName = path.basename(absTarget);
    if (!isCloudcutTerraformFile(baseName)) {
      throw new Error(`INVALID_TARGET: Unsupported file "${baseName}". Expected .tf, .tf.json, .tfvars, or .tfvars.json.`);
    }
    const { content, bytes } = readRegularFileNoFollow(absTarget, baseName, CLOUDCUT_MAX_FILE_BYTES);
    totalBytes += bytes;
    files.push({ path: baseName, content });
    return { files, totalBytes };
  }

  if (!targetStat.isDirectory()) {
    throw new Error(`INVALID_TARGET: "${rawTarget}" is neither a regular file nor a directory.`);
  }

  const rootReal = fs.realpathSync(absTarget);

  function walkDir(curDir, depth = 0) {
    if (depth > CLOUDCUT_MAX_WALK_DEPTH) {
      throw new Error(`MAX_DEPTH_EXCEEDED: Directory tree exceeds maximum walk depth (${CLOUDCUT_MAX_WALK_DEPTH}).`);
    }
    const entries = fs.readdirSync(curDir).sort();
    for (const name of entries) {
      const full = path.join(curDir, name);
      const rel = path.relative(absTarget, full).split(path.sep).join('/');
      if (!rel || rel.split('/').includes('..') || path.isAbsolute(rel)) {
        throw new Error(`PATH_TRAVERSAL_BLOCKED: Refusing path escaping scan root: "${rel}".`);
      }
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) {
        throw new Error(`SYMLINK_REFUSED: Refusing symlink "${rel}" encountered during CloudCut Terraform scan.`);
      }
      if (st.isDirectory()) {
        if (CLOUDCUT_SKIP_DIRS.has(name)) continue;
        const dirReal = fs.realpathSync(full);
        if (dirReal !== rootReal && !dirReal.startsWith(rootReal + path.sep)) {
          throw new Error(`PATH_TRAVERSAL_BLOCKED: Directory "${rel}" resolves outside scan root.`);
        }
        walkDir(full, depth + 1);
        continue;
      }
      if (st.isFile() && isCloudcutTerraformFile(name)) {
        if (files.length >= CLOUDCUT_MAX_FILES) {
          throw new Error(`TOO_MANY_FILES: Terraform project exceeds maximum ${CLOUDCUT_MAX_FILES} files cap.`);
        }
        const fileReal = fs.realpathSync(full);
        if (fileReal !== rootReal && !fileReal.startsWith(rootReal + path.sep)) {
          throw new Error(`PATH_TRAVERSAL_BLOCKED: File "${rel}" resolves outside scan root.`);
        }
        const { content, bytes } = readRegularFileNoFollow(full, rel, CLOUDCUT_MAX_FILE_BYTES);
        if (totalBytes + bytes > CLOUDCUT_MAX_PROJECT_BYTES) {
          throw new Error(
            `PROJECT_TOO_LARGE: Terraform project exceeds 1 MiB (${CLOUDCUT_MAX_PROJECT_BYTES} bytes) aggregate cap at "${rel}".`
          );
        }
        totalBytes += bytes;
        files.push({ path: rel, content });
      }
    }
  }

  walkDir(absTarget, 0);

  if (files.length === 0) {
    throw new Error(`NO_TERRAFORM_FILES: No .tf, .tf.json, .tfvars, or .tfvars.json files found in "${rawTarget}".`);
  }

  return { files, totalBytes };
}

function parseCloudcutScanArgs(rawArgs) {
  let target = '';
  const flagTokens = [];
  for (let i = 0; i < rawArgs.length; i++) {
    const tok = rawArgs[i];
    if (tok.startsWith('--')) {
      flagTokens.push(tok);
      const eqIdx = tok.indexOf('=');
      if (eqIdx === -1 && (tok === '--severity' || tok === '--base-url')) {
        if (i + 1 < rawArgs.length) {
          flagTokens.push(rawArgs[++i]);
        }
      }
    } else if (!target) {
      target = tok;
    } else {
      throw new Error(`Unexpected argument "${tok}". Usage: dexmond cloudcut-scan <dir-or-file> [--severity low|medium|high|critical] [--sign-receipt] [--base-url <url>] [--json]`);
    }
  }
  const flags = parseFlagArgs(flagTokens, {
    valueFlags: ['--severity', '--base-url'],
    boolFlags: ['--sign-receipt', '--json'],
  });
  const severity = String(flags['--severity'] || 'low').trim().toLowerCase();
  if (!CLOUDCUT_VALID_SEVERITIES.has(severity)) {
    throw new Error(`Invalid --severity "${severity}". Expected one of: low, medium, high, critical.`);
  }
  const baseUrl = validateSafeBaseUrl(
    flags['--base-url'] || process.env.DEXMOND_UNIFIED_API_URL || process.env.DEXMOND_UNIFIED_API_BASE || DEFAULT_UNIFIED_URL,
    '--base-url'
  );
  return {
    target,
    severity,
    signReceipt: Boolean(flags['--sign-receipt']),
    asJson: Boolean(flags['--json']),
    baseUrl,
  };
}

async function runCloudcutScan(rawArgs, apiKey) {
  const opts = parseCloudcutScanArgs(rawArgs);
  const { files, totalBytes } = collectCloudcutTerraformFiles(opts.target);
  const unified = new DexmondUnifiedClient({
    apiKey,
    baseUrl: opts.baseUrl,
  });
  const result = await unified.cloudcutTerraformScan(
    {
      terraform_files: files,
      severity_threshold: opts.severity,
      include_remediation_diffs: true,
      sign_receipt: opts.signReceipt,
    },
    { signReceipt: opts.signReceipt }
  );

  if (opts.asJson) {
    out(result);
    return;
  }

  const summary = result?.summary || {};
  const bySev = summary.by_severity || {};
  process.stdout.write(
    `Dexmond CloudCut Terraform v2 Scan — ${sanitizeTerminal(result?.scan_id || '(unknown)')} (${files.length} file(s), ${totalBytes} bytes)\n`
  );
  process.stdout.write(
    `Findings: ${Number(summary.total_findings ?? 0)} `
    + `(critical=${Number(bySev.critical ?? 0)}, high=${Number(bySev.high ?? 0)}, medium=${Number(bySev.medium ?? 0)}, low=${Number(bySev.low ?? 0)}) | `
    + `Active Attack Paths: ${Number(summary.active_attack_paths ?? 0)} | `
    + `Threshold (${sanitizeTerminal(summary.severity_threshold || opts.severity)}): ${summary.threshold_exceeded ? 'EXCEEDED' : 'PASS'}\n`
  );
  if (result?.proof_receipt?.signature_alg) {
    process.stdout.write(`Proof Receipt: ${sanitizeTerminal(result.proof_receipt.signature_alg)} (${sanitizeTerminal(result.proof_receipt.proof_key_id || 'signed')})\n`);
  }
  const findings = Array.isArray(result?.findings) ? result.findings : [];
  if (findings.length > 0) {
    const rows = findings.map((f) => [
      String(f.severity || '-').toUpperCase(),
      String(f.rule_id || f.id || '-'),
      String(f.resource || f.file || '-'),
      String(f.title || f.message || '-'),
    ]);
    process.stdout.write('\n' + formatTable(['SEVERITY', 'RULE', 'RESOURCE', 'TITLE'], rows) + '\n');
  }
}

async function runDnssec(rawArgs) {
  const [sub, ...rest] = rawArgs;
  if (!sub || !['check', 'benchmark', 'badge', 'monitors'].includes(sub)) {
    throw new Error('Usage: dexmond dnssec <check|benchmark|badge|monitors> [args...] (reads DEXMOND_API_KEY from env only — never CLI flag)');
  }
  for (const tok of rest) {
    if (
      tok === '--key' || tok.startsWith('--key=')
      || tok === '--api-key' || tok.startsWith('--api-key=')
      || tok === '--token' || tok.startsWith('--token=')
      || tok === '--dexmond-key' || tok.startsWith('--dexmond-key=')
      || tok === '-k'
    ) {
      throw new Error('API_KEY_FLAG_FORBIDDEN: Set DEXMOND_API_KEY in the environment; never pass API keys via CLI flags.');
    }
  }
  const envKey = process.env.DEXMOND_API_KEY || '';
  if (sub === 'check') {
    const flags = [];
    let domain = '';
    for (let i = 0; i < rest.length; i++) {
      const tok = rest[i];
      if (tok.startsWith('--')) {
        flags.push(tok);
        if (!tok.includes('=') && (tok === '--rrtype' || tok === '--base-url') && i + 1 < rest.length) {
          flags.push(rest[++i]);
        }
      } else if (!domain) {
        domain = tok;
      } else {
        throw new Error(`Unexpected argument "${tok}". Usage: dexmond dnssec check <domain> [--rrtype <type>] [--base-url <url>] [--json]`);
      }
    }
    if (!domain) throw new Error('Usage: dexmond dnssec check <domain> [--rrtype <type>] [--base-url <url>] [--json]');
    const parsed = parseFlagArgs(flags, { valueFlags: ['--rrtype', '--base-url'], boolFlags: ['--json'] });
    const baseUrl = validateSafeBaseUrl(
      parsed['--base-url'] || process.env.DEXMOND_UNIFIED_API_URL || process.env.DEXMOND_UNIFIED_API_BASE || DEFAULT_UNIFIED_URL,
      '--base-url'
    );
    const unified = new DexmondUnifiedClient({ apiKey: envKey, baseUrl });
    const res = await unified.dnssec.check(domain, parsed['--rrtype'] ? { rrtype: parsed['--rrtype'] } : {});
    out(res);
    return;
  }
  if (sub === 'benchmark') {
    const parsed = parseFlagArgs(rest, { valueFlags: ['--cohort', '--base-url'], boolFlags: ['--json'] });
    const baseUrl = validateSafeBaseUrl(
      parsed['--base-url'] || process.env.DEXMOND_UNIFIED_API_URL || process.env.DEXMOND_UNIFIED_API_BASE || DEFAULT_UNIFIED_URL,
      '--base-url'
    );
    const unified = new DexmondUnifiedClient({ baseUrl });
    out(await unified.dnssec.benchmark(parsed['--cohort']));
    return;
  }
  if (sub === 'badge') {
    const flags = [];
    let domain = '';
    for (let i = 0; i < rest.length; i++) {
      const tok = rest[i];
      if (tok.startsWith('--')) {
        flags.push(tok);
        if (!tok.includes('=') && (tok === '--format' || tok === '--base-url') && i + 1 < rest.length) {
          flags.push(rest[++i]);
        }
      } else if (!domain) {
        domain = tok;
      } else {
        throw new Error(`Unexpected argument "${tok}". Usage: dexmond dnssec badge <domain> [--format json|shields|svg] [--show-domain] [--base-url <url>]`);
      }
    }
    if (!domain) throw new Error('Usage: dexmond dnssec badge <domain> [--format json|shields|svg] [--show-domain] [--base-url <url>]');
    const parsed = parseFlagArgs(flags, { valueFlags: ['--format', '--base-url'], boolFlags: ['--show-domain', '--json'] });
    const baseUrl = validateSafeBaseUrl(
      parsed['--base-url'] || process.env.DEXMOND_UNIFIED_API_URL || process.env.DEXMOND_UNIFIED_API_BASE || DEFAULT_UNIFIED_URL,
      '--base-url'
    );
    const fmt = String(parsed['--format'] || 'json').trim().toLowerCase();
    const unified = new DexmondUnifiedClient({ baseUrl });
    const res = await unified.dnssec.badge(domain, {
      format: fmt,
      ...(parsed['--show-domain'] ? { showDomain: true } : {}),
    });
    if (fmt === 'svg') {
      const svgOut = String(res);
      process.stdout.write(process.stdout.isTTY ? sanitizeTerminal(svgOut) : svgOut);
      return;
    }
    out(res);
    return;
  }
  // monitors
  const parsed = parseFlagArgs(rest, { valueFlags: ['--base-url'], boolFlags: ['--json'] });
  if (!envKey) {
    throw new Error('Missing DEXMOND_API_KEY environment variable (required for dexmond dnssec monitors; never pass via CLI flag).');
  }
  const baseUrl = validateSafeBaseUrl(
    parsed['--base-url'] || process.env.DEXMOND_UNIFIED_API_URL || process.env.DEXMOND_UNIFIED_API_BASE || DEFAULT_UNIFIED_URL,
    '--base-url'
  );
  const unified = new DexmondUnifiedClient({ apiKey: envKey, baseUrl });
  out(await unified.dnssec.listMonitors());
}

async function main() {
  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    console.log(`Dexmond CLI v${CLI_VERSION} — Operational Infrastructure for AI Agents
Setup & Diagnostics:
  dexmond init --key dx_live_... [--base https://dexmond.com]
  dexmond init-mcp [--client cursor|claude|vscode|windsurf] [--mode hosted|stdio] [--write]
                                   Generate (or safely merge) Grade-A MCP config (zero literal keys)
  dexmond models [--provider all|openai|anthropic|gemini|spacexsi] [--base-url <url>] [--json]
                                   List public AI provider models & SpaceXSI operations (no key needed)
  dexmond probe [--base-url <url>] [--json]
                                   Probe Unified API health, catalog, modules & Streamable-HTTP MCP
  dexmond doctor                   Verify Node runtime, API key, live modules & loopback bridges
  dexmond modules [module_id]      Discover verified commercial modules & safety classifications
  dexmond mcp-check [url]          Verify a Streamable-HTTP MCP server (annotations & key-leak audit)
  dexmond mcp-audit <file.json>    Audit an MCP tools/list JSON manifest via shield.mcp_audit
  dexmond balance                  Check plan & available prepaid credits
  dexmond status                   Check live platform & feed telemetry
  dexmond catalog                  List all active Dexmond API products
  dexmond install-mcp              Print Claude / Cursor / Antigravity MCP JSON

Security & Forensics:
  dexmond cloudcut-scan <dir|file> [--severity low|medium|high|critical] [--sign-receipt] [--base-url <url>] [--json]
                                   CloudCut Terraform Security Engine v2 multi-file IaC & attack-path scanner
  dexmond dnssec <check|benchmark|badge|monitors> [--base-url <url>] [--json]
                                   DNSSEC Guardian checks, benchmarks, badges & monitors (env DEXMOND_API_KEY only)
  dexmond dlp "<text|file>"        Shield DLP & GDPR PII secret scanner
  dexmond prompt-guard "<text>"    Shield AI prompt injection firewall
  dexmond domain <example.com>     External TLS / DNS / security header grader
  dexmond mie <file-path>          DEXMOND MIE V1.0 static malware scan
  dexmond hash <md5|sha1|sha256>   MIE hash reputation lookup
  dexmond apk <apk-path>           Android ProLab static APK security audit
  dexmond encrypt "<text>" "<pw>"  CypherNight zero-persistence AES-256-GCM
  dexmond decrypt '<env>' "<pw>"   CypherNight envelope decryption
  dexmond sign "<message>"         CypherNight Ed25519 detached signature

Engineering, Compliance & Analytics:
  dexmond sql-audit "<sql|file>"   Agent SQL-Alpha SQLi & PostgreSQL RLS audit
  dexmond gdpr "<text|file>"       Agent Law EU GDPR & EU AI Act screener
  dexmond elysium <alt> [kg] [m2]  Project Elysium LEO orbital decay forecast
  dexmond sentinel '<rules-json>'  Sentinel 2.0 UFW/nftables/WAF compiler
  dexmond intellidex <SYM> <p,...> IntelliDex quant analytics [Analysis Only]

Google Cloud Ecosystem (EU Sovereign M4):
  dexmond google-vertex-models [--base-url <url>] [--json]
                                   List supported EU-sovereign Vertex AI models (no key needed)
  dexmond google-adk-validate --file <path> --mode <agent_card|tool_call|a2a_envelope> [--policy <path>] [--base-url <url>]
                                   Validate a local ADK Agent Card, tool_call, or a2a_envelope JSON via Unified API
  dexmond google-scc-export --file <path> [--base-url <url>]
                                   Export findings JSON to Google Cloud SCC v2 payload

Jobs & Universal Caller:
  dexmond jobs [job-uuid]          List or inspect Tier-B async worker jobs
  dexmond call <svc> <op> '<json>' Invoke any Dexmond commercial API operation`);
    return;
  }

  if (cmd === 'init-mcp') {
    runInitMcp(args);
    return;
  }

  if (cmd === 'models') {
    const ok = await runModels(args);
    if (!ok) process.exitCode = 1;
    return;
  }

  if (cmd === 'probe') {
    const healthy = await runProbe(args);
    if (!healthy) process.exitCode = 1;
    return;
  }

  if (cmd === 'google-vertex-models') {
    await runGoogleVertexModels(args);
    return;
  }

  if (cmd === 'dnssec') {
    await runDnssec(args);
    return;
  }

  if (cmd === 'cloudcut-scan') {
    const savedCfg = readConfig();
    const apiKey = process.env.DEXMOND_API_KEY || savedCfg.apiKey || '';
    await runCloudcutScan(args, apiKey);
    return;
  }

  if (cmd === 'init') {
    let key = '';
    let base = '';
    for (let i = 0; i < args.length; i++) {
      if ((args[i] === '--key' || args[i] === '-k') && args[i + 1]) key = args[++i];
      else if ((args[i] === '--base' || args[i] === '-b') && args[i + 1]) base = args[++i];
      else if (!key && args[i].startsWith('dx_live_')) key = args[i];
    }
    if (!key || !key.startsWith('dx_live_')) {
      throw new Error('Provide a valid key: dexmond init --key dx_live_... (create one at https://dexmond.com/dashboard.html#developer)');
    }
    const dir = path.dirname(CONFIG_PATH);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const cfg = { apiKey: key, baseUrl: base || 'https://dexmond.com', savedAt: new Date().toISOString() };
    fs.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2) + '\n', { mode: 0o600 });
    fs.chmodSync(CONFIG_PATH, 0o600);
    return out({ ok: true, config_path: CONFIG_PATH, base_url: cfg.baseUrl, note: 'Saved with chmod 0600. Run "dexmond doctor" or "dexmond balance" to verify.' });
  }

  const saved = readConfig();
  const client = new DexmondClient({
    apiKey: process.env.DEXMOND_API_KEY || saved.apiKey || '',
    baseUrl: process.env.DEXMOND_API_BASE || saved.baseUrl || 'https://dexmond.com',
  });

  if (cmd === 'doctor') {
    const report = await runDoctor(client);
    out(report);
    process.exit(report.ok ? 0 : 1);
  }

  if (cmd === 'modules') {
    return out(args[0] ? await client.modules.get(args[0]) : await client.modules.list());
  }

  if (cmd === 'mcp-check') {
    const report = await runMcpCheck(args[0], client.apiKey);
    out(report);
    process.exit(report.ok ? 0 : 1);
  }
  if (cmd === 'mcp-audit') {
    const raw = readFileOrText(args.join(' '));
    return out(await client.shield.mcpAudit(raw));
  }

  if (cmd === 'google-adk-validate') {
    await runGoogleAdkValidate(args, client.apiKey);
    return;
  }

  if (cmd === 'google-scc-export') {
    await runGoogleSccExport(args, client.apiKey);
    return;
  }

  if (cmd === 'install-mcp') {
    const mcpPath = path.resolve(__dirname, '../../../mcp/dexmond-mcp/index.mjs');
    return out({
      mcpServers: {
        dexmond: {
          command: 'node',
          args: [mcpPath],
          env: {
            DEXMOND_API_KEY: client.apiKey || 'dx_live_REPLACE_WITH_YOUR_KEY',
            DEXMOND_API_URL: `${client.baseUrl}/api/v1/commerce.php`,
          },
        },
      },
    });
  }

  if (cmd === 'status') return out(await client.status());
  if (cmd === 'echo' || cmd === 'balance') return out(await client.echo());
  if (cmd === 'catalog') return out(await client.catalog());
  if (cmd === 'dlp') return out(await client.shield.dlpScan(readFileOrText(args.join(' '))));
  if (cmd === 'prompt-guard') return out(await client.shield.promptGuard(readFileOrText(args.join(' '))));
  if (cmd === 'domain') return out(await client.shield.domainAudit(args[0] || ''));
  if (cmd === 'hash') return out(await client.mie.hashReputation(args[0] || ''));
  if (cmd === 'mie') {
    const fp = args[0];
    if (!fp || !fs.existsSync(fp)) throw new Error('File path required.');
    return out(await client.mie.scanStatic({ filename: path.basename(fp), content_base64: fs.readFileSync(fp).toString('base64') }));
  }
  if (cmd === 'apk') {
    const fp = args[0];
    if (!fp || !fs.existsSync(fp)) throw new Error('APK/ZIP file path required.');
    return out(await client.prolab.apkInspect(fs.readFileSync(fp).toString('base64')));
  }
  if (cmd === 'encrypt') return out(await client.cyphernight.encrypt({ plaintext: args[0] || '', passphrase: args[1] || '' }));
  if (cmd === 'decrypt') return out(await client.cyphernight.decrypt({ envelope: JSON.parse(args[0] || '{}'), passphrase: args[1] || '' }));
  if (cmd === 'sign') return out(await client.cyphernight.sign({ message: readFileOrText(args.join(' ')) }));
  if (cmd === 'sql-audit') return out(await client.sqlalpha.audit(readFileOrText(args.join(' '))));
  if (cmd === 'gdpr') return out(await client.law.gdprScreen(readFileOrText(args.join(' '))));
  if (cmd === 'elysium') {
    return out(await client.elysium.decayForecast({
      altitude_km: Number(args[0] || 410),
      mass_kg: Number(args[1] || 260),
      area_m2: Number(args[2] || 2.2),
    }));
  }
  if (cmd === 'sentinel') return out(await client.sentinel.policyCompile(JSON.parse(args.join(' ') || '{}')));
  if (cmd === 'intellidex') {
    const symbol = args[0] || 'SERIES';
    const prices = String(args[1] || '').split(',').map(Number).filter((n) => Number.isFinite(n) && n > 0);
    return out(await client.intellidex.analyze({ symbol, prices }));
  }
  if (cmd === 'jobs') return out(args[0] ? await client.jobs.get(args[0]) : await client.jobs.list());
  if (cmd === 'call') {
    const [svc, op, rawJson] = args;
    if (!svc || !op) throw new Error('Usage: dexmond call <service> <operation> [json]');
    return out(await client.call(svc, op, rawJson ? JSON.parse(rawJson) : {}));
  }
  throw new Error(`Unknown command: ${cmd}. Run "dexmond --help".`);
}

main().catch((err) => {
  const savedCfg = fs.existsSync(CONFIG_PATH) ? readConfig() : {};
  const safeMsg = sanitizeTerminal(redactSecrets(err?.message || String(err), [savedCfg.apiKey, process.env.DEXMOND_API_KEY || '']));
  console.error(JSON.stringify({ ok: false, error: safeMsg, status: err?.status || 1 }, null, 2));
  process.exit(1);
});

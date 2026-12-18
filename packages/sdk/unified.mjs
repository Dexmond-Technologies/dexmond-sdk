/**
 * @dexmond/sdk/unified — First-Class Client & Discovery Helpers for Dexmond Unified Commercial API v1.4
 *
 * Supports:
 *   - GET  /v1/modules (and backward-compatible /api/v1/modules.php via discoverModules)
 *   - GET  /v1/tools?format=openai|claude|gemini|mcp (fetchTools)
 *   - GET  /v1/billing/economics (getBillingEconomics)
 *   - POST /v1/execute, POST /v1/jobs, GET /v1/jobs/:id, POST /v1/execute/pipeline
 *   - OpenAI Provider & Shield Responses (/v1/openai/*, /v1/shield/responses; I-21..I-26)
 *   - Anthropic Claude BYOK Provider (/v1/anthropic/*; I-27..I-28)
 *   - Google Gemini BYOK Provider (/v1/gemini/*; I-29..I-30)
 *   - SpaceXSI BYOK Connectors (I-11..I-20 via /v1/execute with X-XAI-Key / X-Upstream-Api-Key)
 *   - Typed v1.4 helpers:
 *       B-12 pilot-release-verify      (verifyPilotRelease)
 *       B-13 android-apk-inspect       (inspectApk)
 *       I-05 drone-mission-validate    (validateDroneMission)
 *       I-06 drone-route-plan          (planDroneRoute)
 *       I-08 sentinel-policy-compile   (compileSentinelPolicy)
 */
import crypto from 'node:crypto';
import { DexmondError } from './errors.mjs';

export const DEFAULT_UNIFIED_BASE_URL = 'https://api.dexmond.com';
export const DEFAULT_COMMERCE_BASE_URL = 'https://dexmond.com';
export const VALID_TOOL_FORMATS = new Set(['openai', 'claude', 'gemini', 'mcp']);
const OPENAI_DATA_PREFIXES = new Set([
  'files',
  'vector-stores',
  'batches',
  'fine-tuning',
  'evals',
  'containers',
  'conversations',
]);
const OPENAI_DATA_METHODS = new Set(['GET', 'POST', 'DELETE']);
const CONTROL_CHAR_RE = /[\r\n\x00-\x1f\x7f]/;
export const CLOUDCUT_SCAN_ID_RE = /^cc_tf_[0-9a-f]{16}$/;
export const CLOUDCUT_VALID_SEVERITIES = new Set(['low', 'medium', 'high', 'critical']);

function validateCloudcutScanId(scanId) {
  if (typeof scanId !== 'string' || !CLOUDCUT_SCAN_ID_RE.test(scanId)) {
    throw new DexmondError(
      'Invalid CloudCut scanId: expected exact format cc_tf_<16 lowercase hex chars>.',
      {
        status: 400,
        code: 'INVALID_SCAN_ID',
      }
    );
  }
  return scanId;
}

function buildCloudcutTerraformPayload(params, opts = {}) {
  if (!params || typeof params !== 'object' || Array.isArray(params)) {
    throw new DexmondError(
      'CloudCut Terraform scan params must be an object with terraform_hcl, terraform_json, or terraform_files.',
      {
        status: 400,
        code: 'INVALID_CLOUDCUT_PARAMS',
      }
    );
  }

  const payload = {};
  let hasTerraformInput = false;

  if (params.terraform_hcl !== undefined && params.terraform_hcl !== null) {
    if (typeof params.terraform_hcl !== 'string') {
      throw new DexmondError('terraform_hcl must be a string.', { status: 400, code: 'INVALID_CLOUDCUT_PARAMS' });
    }
    if (params.terraform_hcl.trim().length > 0) {
      payload.terraform_hcl = params.terraform_hcl;
      hasTerraformInput = true;
    }
  }

  if (params.terraform_json !== undefined && params.terraform_json !== null) {
    if (typeof params.terraform_json === 'string') {
      if (params.terraform_json.trim().length > 0) {
        payload.terraform_json = params.terraform_json;
        hasTerraformInput = true;
      }
    } else if (typeof params.terraform_json === 'object' && !Array.isArray(params.terraform_json)) {
      if (Object.keys(params.terraform_json).length > 0) {
        payload.terraform_json = params.terraform_json;
        hasTerraformInput = true;
      }
    } else {
      throw new DexmondError('terraform_json must be a JSON string or plain object.', {
        status: 400,
        code: 'INVALID_CLOUDCUT_PARAMS',
      });
    }
  }

  if (params.terraform_files !== undefined && params.terraform_files !== null) {
    if (!Array.isArray(params.terraform_files)) {
      throw new DexmondError('terraform_files must be an array of { path, content } objects.', {
        status: 400,
        code: 'INVALID_CLOUDCUT_PARAMS',
      });
    }
    const cleanFiles = [];
    for (const entry of params.terraform_files) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        throw new DexmondError('Each terraform_files entry must be a { path, content } object.', {
          status: 400,
          code: 'INVALID_CLOUDCUT_PARAMS',
        });
      }
      if (typeof entry.path !== 'string' || !entry.path.trim() || typeof entry.content !== 'string') {
        throw new DexmondError('Each terraform_files entry requires string path and string content.', {
          status: 400,
          code: 'INVALID_CLOUDCUT_PARAMS',
        });
      }
      const p = entry.path.trim();
      const segs = p.split(/[\\/]/);
      if (
        CONTROL_CHAR_RE.test(p)
        || p.startsWith('/')
        || p.startsWith('\\')
        || /^[A-Za-z]:/.test(p)
        || segs.includes('..')
      ) {
        throw new DexmondError(`Invalid terraform_files path "${p}": path traversal or absolute path rejected.`, {
          status: 400,
          code: 'INVALID_PATH_PARAM',
        });
      }
      cleanFiles.push({ path: p, content: entry.content });
    }
    if (cleanFiles.length > 0) {
      payload.terraform_files = cleanFiles;
      hasTerraformInput = true;
    }
  }

  if (!hasTerraformInput) {
    throw new DexmondError(
      'CloudCut Terraform scan requires at least one Terraform input: terraform_hcl, terraform_json, or terraform_files.',
      {
        status: 400,
        code: 'MISSING_TERRAFORM_INPUT',
      }
    );
  }

  if (params.variables !== undefined) {
    if (!params.variables || typeof params.variables !== 'object' || Array.isArray(params.variables)) {
      throw new DexmondError('variables must be a plain object.', { status: 400, code: 'INVALID_CLOUDCUT_PARAMS' });
    }
    payload.variables = params.variables;
  }

  if (params.include_remediation_diffs !== undefined) {
    payload.include_remediation_diffs = Boolean(params.include_remediation_diffs);
  }

  if (params.severity_threshold !== undefined && params.severity_threshold !== null) {
    const sev = String(params.severity_threshold).trim().toLowerCase();
    if (!CLOUDCUT_VALID_SEVERITIES.has(sev)) {
      throw new DexmondError(
        `Invalid severity_threshold "${params.severity_threshold}". Expected one of: low, medium, high, critical.`,
        {
          status: 400,
          code: 'INVALID_SEVERITY_THRESHOLD',
        }
      );
    }
    payload.severity_threshold = sev;
  }

  if (params.max_paths !== undefined && params.max_paths !== null) {
    if (!Number.isInteger(params.max_paths) || params.max_paths <= 0) {
      throw new DexmondError('max_paths must be a positive integer.', { status: 400, code: 'INVALID_CLOUDCUT_PARAMS' });
    }
    payload.max_paths = params.max_paths;
  }

  if (params.max_budget !== undefined && params.max_budget !== null) {
    if (typeof params.max_budget !== 'number' || !Number.isFinite(params.max_budget) || params.max_budget < 0) {
      throw new DexmondError('max_budget must be a non-negative finite number.', {
        status: 400,
        code: 'INVALID_CLOUDCUT_PARAMS',
      });
    }
    payload.max_budget = params.max_budget;
  }

  if (params.kubernetes_yaml !== undefined && params.kubernetes_yaml !== null) {
    if (typeof params.kubernetes_yaml !== 'string') {
      throw new DexmondError('kubernetes_yaml must be a string.', { status: 400, code: 'INVALID_CLOUDCUT_PARAMS' });
    }
    if (params.kubernetes_yaml.trim().length > 0) {
      payload.kubernetes_yaml = params.kubernetes_yaml;
    }
  }

  const signReceipt = params.sign_receipt !== undefined ? Boolean(params.sign_receipt) : Boolean(opts.signReceipt);
  if (signReceipt) {
    payload.sign_receipt = true;
  } else if (params.sign_receipt === false) {
    payload.sign_receipt = false;
  }

  return payload;
}

function validateHeaderString(value, label) {
  const s = String(value);
  if (CONTROL_CHAR_RE.test(s)) {
    throw new DexmondError(`Invalid ${label} header value (control characters rejected).`, {
      status: 400,
      code: 'INVALID_HEADER',
    });
  }
  return s;
}

const RESERVED_AUTH_HEADERS = new Set(['x-dexmond-key', 'x-api-key', 'content-type']);

function isBlockedIpv4Octets(a, b) {
  if (a === 127) return false;
  if (a === 0 || a === 10) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

function parseNumericIpv4(raw) {
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(raw)) {
    const n = raw.toLowerCase().startsWith('0x') ? parseInt(raw, 16) : (/^0[0-7]+$/.test(raw) ? parseInt(raw, 8) : Number(raw));
    if (Number.isInteger(n) && n >= 0 && n <= 0xffffffff) {
      return [(n >>> 24) & 0xff, (n >>> 16) & 0xff];
    }
    return [0, 0];
  }
  const parts = raw.split('.');
  if (parts.length >= 2 && parts.length <= 4 && parts.every((p) => /^(?:0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(p))) {
    const parsePart = (p) => (p.toLowerCase().startsWith('0x') ? parseInt(p, 16) : (p.length > 1 && p.startsWith('0') ? parseInt(p, 8) : Number(p)));
    const nums = parts.map(parsePart);
    if (nums.some((n) => !Number.isInteger(n) || n < 0)) return [0, 0];
    if (nums.length === 4 && nums.every((n) => n <= 255)) return [nums[0], nums[1]];
    if (nums.length === 3 && nums[0] <= 255 && nums[1] <= 255 && nums[2] <= 0xffff) return [nums[0], nums[1]];
    if (nums.length === 2 && nums[0] <= 255 && nums[1] <= 0xffffff) return [nums[0], (nums[1] >>> 16) & 0xff];
    return [0, 0];
  }
  return null;
}

function isBlockedUnifiedHost(hostname) {
  const raw = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!raw) return true;
  if (
    raw === 'metadata.google.internal'
    || raw === 'metadata.goog'
    || raw === 'metadata'
    || raw === 'instance-data'
    || raw.endsWith('.internal')
    || raw.endsWith('.local')
  ) {
    return true;
  }
  if (raw.startsWith('::ffff:')) {
    const tail = raw.slice(7);
    const parsed = parseNumericIpv4(tail);
    if (parsed) return isBlockedIpv4Octets(parsed[0], parsed[1]);
    const hexParts = tail.split(':');
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      if (Number.isFinite(hi)) return isBlockedIpv4Octets((hi >> 8) & 0xff, hi & 0xff);
    }
    return true;
  }
  if (raw.includes(':')) {
    if (raw === '::1') return false;
    if (raw === '::' || raw === '0:0:0:0:0:0:0:0') return true;
    if (/^(fe[89ab]|fc|fd)/i.test(raw)) return true;
    return false;
  }
  const parsed = parseNumericIpv4(raw);
  if (parsed) return isBlockedIpv4Octets(parsed[0], parsed[1]);
  return false;
}

export function validateUnifiedBaseUrl(rawUrl) {
  const cleaned = String(rawUrl || '').trim();
  if (!cleaned || CONTROL_CHAR_RE.test(cleaned)) {
    throw new DexmondError('Invalid baseUrl: must be a valid https:// URL (or http:// loopback).', {
      status: 400,
      code: 'INVALID_BASE_URL',
    });
  }
  let u;
  try {
    u = new URL(cleaned);
  } catch {
    throw new DexmondError(`Invalid baseUrl: malformed URL.`, {
      status: 400,
      code: 'INVALID_BASE_URL',
    });
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    throw new DexmondError(`Invalid baseUrl scheme "${u.protocol}": only https:// (or http:// loopback) is permitted.`, {
      status: 400,
      code: 'INVALID_BASE_URL',
    });
  }
  if (u.username || u.password) {
    throw new DexmondError('Invalid baseUrl: embedded credentials are forbidden.', {
      status: 400,
      code: 'INVALID_BASE_URL',
    });
  }
  if (u.search || u.hash) {
    throw new DexmondError('Invalid baseUrl: query parameters and fragments are forbidden.', {
      status: 400,
      code: 'INVALID_BASE_URL',
    });
  }
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (isBlockedUnifiedHost(host)) {
    throw new DexmondError(`SSRF_BLOCKED: Refusing private, link-local, or cloud metadata host "${host}".`, {
      status: 400,
      code: 'SSRF_BLOCKED',
    });
  }
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1';
  if (u.protocol === 'http:' && !isLoopback) {
    throw new DexmondError(`INSECURE_URL: Non-loopback baseUrl must use https:// (got "${u.origin}").`, {
      status: 400,
      code: 'INSECURE_URL',
    });
  }
  const cleanPath = u.pathname === '/' ? '' : u.pathname.replace(/\/+$/, '');
  return `${u.origin}${cleanPath}`;
}

function scrubSecretValue(val, apiKey) {
  if (typeof val === 'string') {
    let s = val;
    if (apiKey && apiKey.length >= 8 && s.includes(apiKey)) {
      s = s.split(apiKey).join('[REDACTED]');
    }
    return s.replace(/\b(dx_(?:live|test)_[A-Za-z0-9_-]{8,})\b/g, '[REDACTED]');
  }
  if (Array.isArray(val)) return val.map((x) => scrubSecretValue(x, apiKey));
  if (val && typeof val === 'object') {
    const copy = {};
    for (const [k, v] of Object.entries(val)) {
      copy[k] = scrubSecretValue(v, apiKey);
    }
    return copy;
  }
  return val;
}

function sanitizeExtraHeaders(extraHeaders) {
  const out = {};
  if (!extraHeaders || typeof extraHeaders !== 'object') return out;
  for (const [k, v] of Object.entries(extraHeaders)) {
    if (v === undefined || v === null || v === '') continue;
    const cleanName = validateHeaderString(k, 'header name').trim();
    if (!cleanName || !/^[A-Za-z0-9-]+$/.test(cleanName)) {
      throw new DexmondError(`Invalid HTTP header name: ${cleanName}`, {
        status: 400,
        code: 'INVALID_HEADER',
      });
    }
    if (RESERVED_AUTH_HEADERS.has(cleanName.toLowerCase())) continue;
    out[cleanName] = validateHeaderString(v, cleanName);
  }
  return out;
}

function validatePathSegment(value, fieldName) {
  if (typeof value !== 'string') {
    throw new DexmondError(`${fieldName} must be a non-empty string.`, {
      status: 400,
      code: 'INVALID_PATH_PARAM',
    });
  }
  const s = value.trim();
  if (
    !s
    || s.length > 256
    || CONTROL_CHAR_RE.test(s)
    || s.includes('/')
    || s.includes('\\')
    || s === '.'
    || s === '..'
    || s.includes('..')
    || /%2e|%2f|%5c/i.test(s)
  ) {
    throw new DexmondError(`Invalid ${fieldName}: path traversal or illegal characters rejected.`, {
      status: 400,
      code: 'INVALID_PATH_PARAM',
    });
  }
  return s;
}

function validateOpenAiDataPath(resourcePath) {
  if (typeof resourcePath !== 'string' || !resourcePath.trim()) {
    throw new DexmondError('resourcePath must be a non-empty string.', {
      status: 400,
      code: 'INVALID_RESOURCE_PATH',
    });
  }
  const raw = resourcePath.trim();
  if (
    CONTROL_CHAR_RE.test(raw)
    || raw.includes('://')
    || raw.startsWith('//')
    || raw.includes('\\')
    || raw.includes('..')
    || /%2e%2e|%2f|%5c/i.test(raw)
  ) {
    throw new DexmondError('Invalid OpenAI data resourcePath: path traversal or protocol prefix rejected.', {
      status: 400,
      code: 'INVALID_RESOURCE_PATH',
    });
  }
  const normalized = raw.startsWith('/') ? raw.slice(1) : raw;
  const qIdx = normalized.indexOf('?');
  const pathPart = qIdx === -1 ? normalized : normalized.slice(0, qIdx);
  const queryPart = qIdx === -1 ? '' : normalized.slice(qIdx + 1);
  if (!pathPart || pathPart.includes('//')) {
    throw new DexmondError('Invalid OpenAI data resourcePath: empty or malformed path segments.', {
      status: 400,
      code: 'INVALID_RESOURCE_PATH',
    });
  }
  const segments = pathPart.split('/');
  if (segments.some((seg) => !seg || seg === '.' || seg === '..')) {
    throw new DexmondError('Invalid OpenAI data resourcePath: illegal path segment.', {
      status: 400,
      code: 'INVALID_RESOURCE_PATH',
    });
  }
  if (!OPENAI_DATA_PREFIXES.has(segments[0])) {
    throw new DexmondError(
      `Unsupported OpenAI data resource prefix "${segments[0]}". Allowed: ${Array.from(OPENAI_DATA_PREFIXES).join(', ')}.`,
      {
        status: 400,
        code: 'INVALID_RESOURCE_PATH',
      }
    );
  }
  return { pathPart, queryPart };
}

async function fetchJsonWithTimeout(url, init = {}, timeoutMs = 30000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, redirect: 'error', signal: controller.signal });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
      json = null;
    }
    return { res, text, json };
  } finally {
    clearTimeout(timer);
  }
}

function buildQuery(entries) {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(entries)) {
    if (v !== undefined && v !== null && String(v).trim() !== '') {
      qs.set(k, String(v).trim());
    }
  }
  const s = qs.toString();
  return s ? `?${s}` : '';
}

function isLegacyCommerceHost(baseUrl) {
  try {
    const host = new URL(baseUrl).hostname.toLowerCase();
    return host === 'dexmond.com' || host === 'www.dexmond.com';
  } catch (_) {
    return false;
  }
}

/**
 * Discover Dexmond operational modules from EITHER:
 *   - Unified API v1.4:  https://api.dexmond.com/v1/modules
 *   - Commerce Gateway:  https://dexmond.com/api/v1/modules.php
 *
 * Works with zero API key required.
 */
export async function discoverModules(opts = {}) {
  const gateway = opts.gateway ? String(opts.gateway).toLowerCase() : 'auto';
  const defaultBase = (gateway === 'commerce' || gateway === 'php')
    ? DEFAULT_COMMERCE_BASE_URL
    : DEFAULT_UNIFIED_BASE_URL;
  const rawBase = String(opts.baseUrl || defaultBase).replace(/\/+$/, '');
  const timeoutMs = opts.timeoutMs ?? 30000;

  const suffix = buildQuery({
    module: opts.module,
    category: opts.category,
    maturity: opts.maturity,
    access_class: opts.access_class ?? opts.accessClass,
  });

  const candidates = [];
  if (rawBase.endsWith('/v1/modules') || rawBase.endsWith('/api/v1/modules.php')) {
    candidates.push(`${rawBase}${suffix}`);
  } else if (gateway === 'commerce' || gateway === 'php') {
    candidates.push(`${rawBase}/api/v1/modules.php${suffix}`);
  } else if (gateway === 'unified') {
    candidates.push(`${rawBase}/v1/modules${suffix}`);
  } else if (isLegacyCommerceHost(rawBase)) {
    candidates.push(`${rawBase}/api/v1/modules.php${suffix}`);
  } else {
    candidates.push(`${rawBase}/v1/modules${suffix}`, `${rawBase}/api/v1/modules.php${suffix}`);
  }

  let lastRes = null;
  let lastJson = null;
  let lastText = '';
  for (let i = 0; i < candidates.length; i += 1) {
    const { res, json, text } = await fetchJsonWithTimeout(
      candidates[i],
      { method: 'GET', headers: { Accept: 'application/json' } },
      timeoutMs
    );
    lastRes = res;
    lastJson = json;
    lastText = text;
    if (res.status === 404 && i + 1 < candidates.length) {
      continue;
    }
    if (!res.ok || (json && json.ok === false)) {
      throw new DexmondError(json?.message || json?.error || `Dexmond modules discovery HTTP ${res.status}`, {
        status: res.status,
        code: json?.error || `http_${res.status}`,
        payload: json || text,
      });
    }
    return json;
  }

  throw new DexmondError(lastJson?.message || lastJson?.error || `Dexmond modules discovery HTTP ${lastRes?.status || 0}`, {
    status: lastRes?.status || 0,
    code: lastJson?.error || `http_${lastRes?.status || 0}`,
    payload: lastJson || lastText,
  });
}

/**
 * Fetch model-agnostic agent tool schemas from Unified API v1.4 (`GET /v1/tools`).
 * Supports format: 'openai' | 'claude' | 'gemini' | 'mcp', plus optional `module` and `tier` filters.
 */
export async function fetchTools(opts = {}) {
  const format = String(opts.format || 'openai').trim().toLowerCase();
  if (!VALID_TOOL_FORMATS.has(format)) {
    throw new DexmondError(`format must be one of: openai, claude, gemini, mcp (received "${opts.format}").`, {
      status: 400,
      code: 'INVALID_TOOL_FORMAT',
    });
  }
  const envBase = typeof process !== 'undefined' ? process.env.DEXMOND_UNIFIED_API_BASE : '';
  const rawBase = String(opts.baseUrl || envBase || DEFAULT_UNIFIED_BASE_URL).replace(/\/+$/, '');
  const endpoint = rawBase.endsWith('/v1/tools') ? rawBase : `${rawBase}/v1/tools`;
  const suffix = buildQuery({
    format,
    module: opts.module,
    tier: opts.tier,
  });
  const timeoutMs = opts.timeoutMs ?? 30000;

  const { res, json, text } = await fetchJsonWithTimeout(
    `${endpoint}${suffix}`,
    { method: 'GET', headers: { Accept: 'application/json' } },
    timeoutMs
  );
  if (!res.ok || (json && json.ok === false)) {
    throw new DexmondError(json?.message || json?.error || `Dexmond tools discovery HTTP ${res.status}`, {
      status: res.status,
      code: json?.error || `http_${res.status}`,
      payload: json || text,
    });
  }
  return json;
}

/**
 * Fetch public unit economics & per-plan credit pricing (`GET /v1/billing/economics`).
 */
export async function getBillingEconomics(opts = {}) {
  const envBase = typeof process !== 'undefined' ? process.env.DEXMOND_UNIFIED_API_BASE : '';
  const rawBase = String(opts.baseUrl || envBase || DEFAULT_UNIFIED_BASE_URL).replace(/\/+$/, '');
  const endpoint = rawBase.endsWith('/v1/billing/economics') ? rawBase : `${rawBase}/v1/billing/economics`;
  const timeoutMs = opts.timeoutMs ?? 30000;

  const { res, json, text } = await fetchJsonWithTimeout(
    endpoint,
    { method: 'GET', headers: { Accept: 'application/json' } },
    timeoutMs
  );
  if (!res.ok) {
    throw new DexmondError(json?.message || json?.error || `Dexmond billing economics HTTP ${res.status}`, {
      status: res.status,
      code: json?.error || `http_${res.status}`,
      payload: json || text,
    });
  }
  return json;
}

export class DexmondUnifiedClient {
  /**
   * @param {object} [opts]
   * @param {string} [opts.apiKey]     Dexmond API key (defaults to process.env.DEXMOND_API_KEY)
   * @param {string} [opts.baseUrl]    Unified API base URL (defaults to https://api.dexmond.com)
   * @param {number} [opts.timeoutMs]  Request timeout in ms (default 30000)
   * @param {number} [opts.maxRetries] Retries on 429/503 with same Idempotency-Key (default 2)
   */
  constructor(opts = {}) {
    this.apiKey = opts.apiKey ?? (typeof process !== 'undefined' ? process.env.DEXMOND_API_KEY || '' : '');
    const rawBase = (
      opts.baseUrl
      || (typeof process !== 'undefined' ? process.env.DEXMOND_UNIFIED_API_BASE : '')
      || DEFAULT_UNIFIED_BASE_URL
    );
    this.baseUrl = validateUnifiedBaseUrl(rawBase);
    this.timeoutMs = opts.timeoutMs ?? 30000;
    this.maxRetries = opts.maxRetries ?? 2;
  }

  async health() {
    return this._publicGet('/v1/health');
  }

  async catalog() {
    return this._publicGet('/v1/catalog');
  }

  async getProofPublicKey() {
    return this._publicGet('/v1/proof/public-key');
  }

  async getBillingEconomics() {
    return getBillingEconomics({ baseUrl: this.baseUrl, timeoutMs: this.timeoutMs });
  }

  async discoverModules(filters = {}) {
    return discoverModules({
      baseUrl: this.baseUrl,
      gateway: filters.gateway || 'unified',
      timeoutMs: this.timeoutMs,
      ...filters,
    });
  }

  async fetchTools(opts = {}) {
    return fetchTools({
      baseUrl: this.baseUrl,
      timeoutMs: this.timeoutMs,
      ...opts,
    });
  }

  async usage() {
    return this._fetchJson(`${this.baseUrl}/v1/billing/usage`, { method: 'GET' });
  }

  async x402Catalog() {
    return this._publicGet('/v1/x402/catalog');
  }

  async createMcpScorecard({ serverName, version, tools, signReceipt = false }) {
    const endpoint = `${this.baseUrl}/v1/mcp/scorecard`;
    const { res, json, text } = await fetchJsonWithTimeout(
      endpoint,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          server_name: serverName,
          ...(version ? { version } : {}),
          tools,
          ...(signReceipt ? { sign_receipt: true } : {}),
        }),
      },
      this.timeoutMs
    );
    if (!res.ok) {
      throw new DexmondError(json?.message || json?.error || `MCP scorecard HTTP ${res.status}`, {
        status: res.status,
        code: json?.error || `http_${res.status}`,
        payload: json || text,
      });
    }
    return json;
  }

  async getMcpScorecard(token) {
    return this._publicGet(`/v1/mcp/scorecard?token=${encodeURIComponent(token)}`);
  }

  async proxyChatCompletions({
    provider = 'openai',
    model,
    messages,
    upstreamApiKey = '',
    restorePii = true,
    blockSecrets = false,
    dryRun = false,
    signReceipt = false,
    maxTokens,
    temperature,
  }) {
    const cleanProvider = String(provider || '').toLowerCase();
    if (!['openai', 'anthropic', 'gemini'].includes(cleanProvider)) {
      throw new DexmondError(`Unsupported EU PII proxy provider: ${cleanProvider}. Allowed: openai, anthropic, gemini.`, {
        status: 400,
        code: 'INVALID_PROVIDER',
      });
    }
    const cleanModel = String(model || '').trim();
    if (!cleanModel || /[\r\n\x00-\x1f\x7f]/.test(cleanModel) || cleanModel.length > 128) {
      throw new DexmondError('Invalid model identifier for EU PII proxy (must be 1-128 printable characters).', {
        status: 400,
        code: 'INVALID_MODEL',
      });
    }
    if (!Array.isArray(messages) || messages.length === 0) {
      throw new DexmondError('EU PII proxy requires a non-empty messages array.', {
        status: 400,
        code: 'INVALID_MESSAGES',
      });
    }
    const headers = {};
    if (upstreamApiKey && !dryRun) {
      const cleanKey = String(upstreamApiKey);
      if (/[\r\n\x00-\x1f\x7f]/.test(cleanKey)) {
        throw new DexmondError('Invalid X-Upstream-Api-Key header value (control characters rejected).', {
          status: 400,
          code: 'INVALID_UPSTREAM_KEY',
        });
      }
      headers['X-Upstream-Api-Key'] = cleanKey;
    }
    return this._fetchJson(`${this.baseUrl}/v1/proxy/chat/completions`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        provider: cleanProvider,
        model: cleanModel,
        messages,
        restore_pii: restorePii,
        block_secrets: blockSecrets,
        dry_run: dryRun,
        ...(signReceipt ? { sign_receipt: true } : {}),
        ...(maxTokens !== undefined ? { max_tokens: maxTokens } : {}),
        ...(temperature !== undefined ? { temperature } : {}),
      }),
    });
  }

  async proxyOpenAI({
    model = 'gpt-4o-mini',
    messages,
    upstreamApiKey = (typeof process !== 'undefined' ? process.env.OPENAI_API_KEY || '' : ''),
    restorePii = true,
    blockSecrets = true,
    dryRun = false,
    signReceipt = false,
    maxTokens,
    temperature,
  }) {
    return this.proxyChatCompletions({
      provider: 'openai',
      model,
      messages,
      upstreamApiKey,
      restorePii,
      blockSecrets,
      dryRun,
      signReceipt,
      maxTokens,
      temperature,
    });
  }

  async proxyAnthropic({
    model = 'claude-3-5-sonnet-latest',
    messages,
    upstreamApiKey = (typeof process !== 'undefined' ? process.env.ANTHROPIC_API_KEY || '' : ''),
    restorePii = true,
    blockSecrets = true,
    dryRun = false,
    signReceipt = false,
    maxTokens,
    temperature,
  }) {
    return this.proxyChatCompletions({
      provider: 'anthropic',
      model,
      messages,
      upstreamApiKey,
      restorePii,
      blockSecrets,
      dryRun,
      signReceipt,
      maxTokens,
      temperature,
    });
  }

  async proxyGemini({
    model = 'gemini-2.5-flash',
    messages,
    upstreamApiKey = (typeof process !== 'undefined' ? process.env.GEMINI_API_KEY || '' : ''),
    restorePii = true,
    blockSecrets = true,
    dryRun = false,
    signReceipt = false,
    maxTokens,
    temperature,
  }) {
    return this.proxyChatCompletions({
      provider: 'gemini',
      model,
      messages,
      upstreamApiKey,
      restorePii,
      blockSecrets,
      dryRun,
      signReceipt,
      maxTokens,
      temperature,
    });
  }

  async previewPiiRedaction({
    messages,
    provider = 'openai',
    model = 'gpt-4o-mini',
    blockSecrets = true,
    signReceipt = false,
  }) {
    return this.proxyChatCompletions({
      provider,
      model,
      messages,
      upstreamApiKey: '',
      restorePii: true,
      blockSecrets,
      dryRun: true,
      signReceipt,
    });
  }

  async remediateIac({ terraformHcl, kubernetesYaml, maxBudget, signReceipt = false } = {}) {
    const params = {};
    if (terraformHcl) params.terraform_hcl = terraformHcl;
    if (kubernetesYaml) params.kubernetes_yaml = kubernetesYaml;
    if (maxBudget !== undefined) params.max_budget = maxBudget;
    return this.execute('E-04', params, { signReceipt });
  }

  /**
   * Run the CloudCut Multi-Cloud Terraform Security Engine v2 (`POST /v1/cloudcut/terraform/scan`).
   * Validates at least one Terraform input (`terraform_hcl`, `terraform_json`, or `terraform_files`) before sending.
   */
  async cloudcutTerraformScan(params, opts = {}) {
    const payload = buildCloudcutTerraformPayload(params, opts);
    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    headers['Idempotency-Key'] = opts.idempotencyKey
      ? validateHeaderString(opts.idempotencyKey, 'Idempotency-Key')
      : ('cc-' + crypto.randomBytes(12).toString('hex'));
    return this._fetchJson(`${this.baseUrl}/v1/cloudcut/terraform/scan`, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
  }

  /**
   * Retrieve a tenant-isolated CloudCut Terraform v2 scan by ID (`GET /v1/cloudcut/scans/:scanId`).
   * Strictly validates `^cc_tf_[0-9a-f]{16}$` client-side to prevent path injection.
   */
  async getCloudcutScan(scanId, opts = {}) {
    const validId = validateCloudcutScanId(scanId);
    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    return this._fetchJson(`${this.baseUrl}/v1/cloudcut/scans/${encodeURIComponent(validId)}`, {
      method: 'GET',
      headers,
    });
  }

  async execute(serviceId, params = {}, opts = {}) {
    const idemKey = opts.idempotencyKey
      ? validateHeaderString(opts.idempotencyKey, 'Idempotency-Key')
      : ('dxu-' + crypto.randomBytes(12).toString('hex'));
    const payload = {
      service_id: serviceId,
      params: params || {},
    };
    if (opts.signReceipt === true) payload.sign_receipt = true;
    if (opts.dryRun === true) payload.dry_run = true;
    if (opts.async === true) payload.async = true;

    const headers = {
      ...sanitizeExtraHeaders(opts.extraHeaders),
      'Idempotency-Key': idemKey,
    };
    if (opts.confirmAction === true) {
      headers['X-Dexmond-Confirm-Action'] = 'true';
    }
    if (opts.confirmCall) {
      headers['X-Dexmond-Confirm-Call'] = validateHeaderString(opts.confirmCall, 'X-Dexmond-Confirm-Call');
    }

    return this._fetchJson(`${this.baseUrl}/v1/execute`, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
  }

  async submitJob(serviceId, params = {}, opts = {}) {
    const payload = {
      service_id: serviceId,
      params: params || {},
    };
    if (opts.signReceipt === true) payload.sign_receipt = true;
    return this._fetchJson(`${this.baseUrl}/v1/jobs`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async getJob(jobId) {
    return this._fetchJson(`${this.baseUrl}/v1/jobs/${encodeURIComponent(jobId)}`, { method: 'GET' });
  }

  async listJobs(limit = 25) {
    return this._fetchJson(`${this.baseUrl}/v1/jobs?limit=${encodeURIComponent(String(limit))}`, { method: 'GET' });
  }

  async waitForJob(jobId, { pollIntervalMs = 150, timeoutMs = 60000 } = {}) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() <= deadline) {
      const job = await this.getJob(jobId);
      if (job.status === 'completed' || job.status === 'failed') {
        return job;
      }
      await new Promise((r) => setTimeout(r, pollIntervalMs));
    }
    throw new DexmondError(`Timed out waiting for async job ${jobId} after ${timeoutMs}ms`, {
      status: 408,
      code: 'JOB_POLL_TIMEOUT',
    });
  }

  async executePipeline(steps, opts = {}) {
    const payload = { steps };
    if (opts.dryRun === true) payload.dry_run = true;
    if (opts.signReceipt === true) payload.sign_receipt = true;
    return this._fetchJson(`${this.baseUrl}/v1/execute/pipeline`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  // --- Typed v1.4 Service Convenience Helpers ---

  /** B-12 (`pilot-release-verify`): AUTODRONE pilot release stage-gate & telemetry chain verifier. */
  async verifyPilotRelease(params, opts = {}) {
    return this.execute('B-12', params, opts);
  }

  /** B-13 (`android-apk-inspect` / `prolab.apk_inspect`): Pure-memory static Android APK security audit. */
  async inspectApk(input, opts = {}) {
    let params;
    if (typeof input === 'string') {
      params = { apk_b64: input };
    } else {
      const src = input && typeof input === 'object' ? { ...input } : {};
      if (!src.apk_b64 && (src.content_base64 || src.apk_base64)) {
        src.apk_b64 = src.content_base64 || src.apk_base64;
        delete src.content_base64;
        delete src.apk_base64;
      }
      params = src;
    }
    return this.execute('B-13', params, opts);
  }

  /** I-05 (`drone-mission-validate`): AUTODRONE pre-flight geofence, obstacle, battery RTH & failsafe auditor. */
  async validateDroneMission(params, opts = {}) {
    return this.execute('I-05', params, opts);
  }

  /** I-06 (`drone-route-plan`): AUTODRONE bounded 3D A* obstacle-aware waypoint planner. */
  async planDroneRoute(params, opts = {}) {
    return this.execute('I-06', params, opts);
  }

  /** I-08 (`sentinel-policy-compile` / `sentinel.policy_compile`): Sentinel 2.0 firewall & K8s NetworkPolicy compiler. */
  async compileSentinelPolicy(params, opts = {}) {
    return this.execute('I-08', params, opts);
  }

  // --- SpaceXSI BYOK Connectors (I-11..I-20 via POST /v1/execute) ---

  _executeSpacexsi(serviceId, params = {}, opts = {}) {
    const {
      xaiKey,
      upstreamApiKey,
      extraHeaders,
      dryRun = false,
      signReceipt = false,
      async: asyncMode = false,
      idempotencyKey,
      confirmAction = false,
    } = opts || {};

    const headers = sanitizeExtraHeaders(extraHeaders);
    if (!dryRun) {
      if (xaiKey) {
        headers['X-XAI-Key'] = validateHeaderString(xaiKey, 'X-XAI-Key');
      } else if (upstreamApiKey) {
        headers['X-Upstream-Api-Key'] = validateHeaderString(upstreamApiKey, 'X-Upstream-Api-Key');
      }
    }

    return this.execute(serviceId, params || {}, {
      signReceipt,
      dryRun,
      async: asyncMode,
      idempotencyKey,
      confirmAction,
      extraHeaders: headers,
    });
  }

  /** I-11 (`spacexsi-text`): SpaceXSI Text & Tools BYOK Responses (`grok-4.7` default, `store: false`). */
  async spacexsiText(params, opts = {}) {
    return this._executeSpacexsi('I-11', params, opts);
  }

  /** I-12 (`spacexsi-x-search`): SpaceXSI X Search BYOK Responses. */
  async spacexsiXSearch(params, opts = {}) {
    return this._executeSpacexsi('I-12', params, opts);
  }

  /** I-13 (`spacexsi-image`): SpaceXSI Imagine image generation, edit, or deferred status poll (BYOK). */
  async spacexsiImage(params, opts = {}) {
    return this._executeSpacexsi('I-13', params, opts);
  }

  /** I-14 (`spacexsi-video`): SpaceXSI Imagine video start, status, edit, or extend (BYOK). */
  async spacexsiVideo(params, opts = {}) {
    return this._executeSpacexsi('I-14', params, opts);
  }

  /** I-15 (`spacexsi-stt`): SpaceXSI batch Speech-to-Text transcription (BYOK). */
  async spacexsiStt(params, opts = {}) {
    return this._executeSpacexsi('I-15', params, opts);
  }

  /** I-16 (`spacexsi-tts`): SpaceXSI Text-to-Speech synthesis or voice listing (BYOK). */
  async spacexsiTts(params, opts = {}) {
    return this._executeSpacexsi('I-16', params, opts);
  }

  /** I-17 (`spacexsi-realtime`): Mint ephemeral SpaceXSI Realtime Voice client secret (BYOK). */
  async spacexsiRealtime(params = {}, opts = {}) {
    return this._executeSpacexsi('I-17', params, opts);
  }

  /** I-18 (`spacexsi-stt-stream`): Validate BYOK key & return SpaceXSI streaming STT websocket metadata. */
  async spacexsiSttStream(params = {}, opts = {}) {
    return this._executeSpacexsi('I-18', params, opts);
  }

  /** I-19 (`spacexsi-code`): SpaceXSI sandboxed Python code_interpreter BYOK Responses call. */
  async spacexsiCode(params, opts = {}) {
    return this._executeSpacexsi('I-19', params, opts);
  }

  /** I-20 (`spacexsi-collections`): SpaceXSI Collections file_search BYOK Responses call. */
  async spacexsiCollections(params, opts = {}) {
    return this._executeSpacexsi('I-20', params, opts);
  }

  // --- First-Class OpenAI Provider & Shield Responses (/v1/openai/*, /v1/shield/responses) ---

  _buildOpenAiHeaders(opts = {}, { includeKey = true } = {}) {
    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    if (includeKey && opts.openaiKey) {
      headers['X-OpenAI-Key'] = validateHeaderString(opts.openaiKey, 'X-OpenAI-Key');
    }
    if (opts.openaiProject) {
      headers['X-OpenAI-Project'] = validateHeaderString(opts.openaiProject, 'X-OpenAI-Project');
    }
    if (opts.openaiOrganization) {
      headers['X-OpenAI-Organization'] = validateHeaderString(opts.openaiOrganization, 'X-OpenAI-Organization');
    }
    if (opts.confirmAction === true) {
      headers['X-Dexmond-Confirm-Action'] = 'true';
    }
    if (opts.confirmCall) {
      headers['X-Dexmond-Confirm-Call'] = validateHeaderString(opts.confirmCall, 'X-Dexmond-Confirm-Call');
    }
    if (opts.idempotencyKey) {
      headers['Idempotency-Key'] = validateHeaderString(opts.idempotencyKey, 'Idempotency-Key');
    }
    return headers;
  }

  _openaiPost(path, params = {}, opts = {}) {
    const payload = { ...(params && typeof params === 'object' ? params : {}) };
    if (opts.signReceipt === true) payload.sign_receipt = true;
    if (opts.dryRun === true) payload.dry_run = true;
    if (opts.async === true) payload.async = true;
    const headers = this._buildOpenAiHeaders(opts, { includeKey: opts.dryRun !== true });
    return this._fetchJson(`${this.baseUrl}${path}`, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
  }

  /** Public discovery of OpenAI provider capabilities (`GET /v1/openai/capabilities`). */
  async openaiCapabilities() {
    return this._publicGet('/v1/openai/capabilities');
  }

  /** List supported OpenAI models (`GET /v1/openai/models`). Pass `{ live: true }` for authenticated live probe. */
  async openaiModels(opts = {}) {
    const qs = buildQuery({
      live: opts.live === true ? 'true' : undefined,
      data_region: opts.dataRegion ?? opts.data_region,
    });
    const path = `/v1/openai/models${qs}`;
    if (opts.live === true) {
      const headers = this._buildOpenAiHeaders(opts);
      return this._fetchJson(`${this.baseUrl}${path}`, { method: 'GET', headers });
    }
    return this._publicGet(path);
  }

  /** Check OpenAI provider health (`GET /v1/openai/health`). Pass `{ live: true }` for authenticated live probe. */
  async openaiHealth(opts = {}) {
    const qs = buildQuery({ live: opts.live === true ? 'true' : undefined });
    const path = `/v1/openai/health${qs}`;
    if (opts.live === true) {
      const headers = this._buildOpenAiHeaders(opts);
      return this._fetchJson(`${this.baseUrl}${path}`, { method: 'GET', headers });
    }
    return this._publicGet(path);
  }

  /** Create an OpenAI response (`POST /v1/openai/responses`, sync / background / async / dry_run). */
  async openaiResponses(params, opts = {}) {
    return this._openaiPost('/v1/openai/responses', params, opts);
  }

  /** Stream OpenAI Responses SSE events (`POST /v1/openai/responses`, `stream: true`). */
  async *openaiResponsesStream(params, opts = {}) {
    const payload = { ...(params && typeof params === 'object' ? params : {}), stream: true };
    if (opts.signReceipt === true) payload.sign_receipt = true;
    const headers = this._buildOpenAiHeaders(opts);
    yield* this._streamSsePost(`${this.baseUrl}/v1/openai/responses`, payload, headers, 'Dexmond OpenAI Stream');
  }

  /** Retrieve an OpenAI response by ID (`GET /v1/openai/responses/:id`). */
  async openaiGetResponse(responseId, opts = {}) {
    const id = encodeURIComponent(validatePathSegment(responseId, 'responseId'));
    const headers = this._buildOpenAiHeaders(opts);
    return this._fetchJson(`${this.baseUrl}/v1/openai/responses/${id}`, { method: 'GET', headers });
  }

  /** Cancel an in-progress OpenAI background response (`POST /v1/openai/responses/:id/cancel`). */
  async openaiCancelResponse(responseId, opts = {}) {
    const id = encodeURIComponent(validatePathSegment(responseId, 'responseId'));
    const headers = this._buildOpenAiHeaders(opts);
    return this._fetchJson(`${this.baseUrl}/v1/openai/responses/${id}/cancel`, { method: 'POST', headers });
  }

  /** Delete an OpenAI response (`DELETE /v1/openai/responses/:id`). Supports `{ confirmAction: true }`. */
  async openaiDeleteResponse(responseId, opts = {}) {
    const id = encodeURIComponent(validatePathSegment(responseId, 'responseId'));
    const headers = this._buildOpenAiHeaders(opts);
    return this._fetchJson(`${this.baseUrl}/v1/openai/responses/${id}`, { method: 'DELETE', headers });
  }

  /** EU Sovereign Zero-Retention Shielded OpenAI Responses (`POST /v1/shield/responses`). */
  async shieldResponses(params, opts = {}) {
    return this._openaiPost('/v1/shield/responses', params, opts);
  }

  /** Stream EU Sovereign Shielded OpenAI Responses SSE events (`POST /v1/shield/responses`, `stream: true`). */
  async *shieldResponsesStream(params, opts = {}) {
    const payload = { ...(params && typeof params === 'object' ? params : {}), stream: true };
    if (opts.signReceipt === true) payload.sign_receipt = true;
    const headers = this._buildOpenAiHeaders(opts);
    yield* this._streamSsePost(`${this.baseUrl}/v1/shield/responses`, payload, headers, 'Dexmond Shield Responses Stream');
  }

  /** OpenAI image generation (`POST /v1/openai/images/generations`). */
  async openaiGenerateImage(params, opts = {}) {
    return this._openaiPost('/v1/openai/images/generations', params, opts);
  }

  /** OpenAI image editing (`POST /v1/openai/images/edits`). */
  async openaiEditImage(params, opts = {}) {
    return this._openaiPost('/v1/openai/images/edits', params, opts);
  }

  /** OpenAI speech-to-text transcription (`POST /v1/openai/audio/transcriptions`). */
  async openaiTranscribeAudio(params, opts = {}) {
    return this._openaiPost('/v1/openai/audio/transcriptions', params, opts);
  }

  /** OpenAI audio translation (`POST /v1/openai/audio/translations`). */
  async openaiTranslateAudio(params, opts = {}) {
    return this._openaiPost('/v1/openai/audio/translations', params, opts);
  }

  /** OpenAI text-to-speech synthesis (`POST /v1/openai/audio/speech`). */
  async openaiSpeakAudio(params, opts = {}) {
    return this._openaiPost('/v1/openai/audio/speech', params, opts);
  }

  /** Mint an ephemeral OpenAI Realtime Voice session secret (`POST /v1/openai/realtime/sessions`). */
  async openaiRealtimeSession(params = {}, opts = {}) {
    return this._openaiPost('/v1/openai/realtime/sessions', params, opts);
  }

  /** OpenAI vector embeddings (`POST /v1/openai/embeddings`). */
  async openaiEmbeddings(params, opts = {}) {
    return this._openaiPost('/v1/openai/embeddings', params, opts);
  }

  /** OpenAI omni content moderation (`POST /v1/openai/moderations`). */
  async openaiModerations(params, opts = {}) {
    return this._openaiPost('/v1/openai/moderations', params, opts);
  }

  /**
   * Tenant-isolated OpenAI Data & Developer APIs (`files`, `vector-stores`, `batches`,
   * `fine-tuning/jobs`, `evals`, `containers`, `conversations`) under `/v1/openai/{resourcePath}`.
   * Rejects path traversal (`..`) and protocol prefixes before any network call.
   */
  async openaiData(resourcePath, opts = {}) {
    const { pathPart, queryPart } = validateOpenAiDataPath(resourcePath);
    const method = String(opts.method || 'GET').trim().toUpperCase();
    if (!OPENAI_DATA_METHODS.has(method)) {
      throw new DexmondError(`Unsupported HTTP method "${method}" for openaiData. Allowed: GET, POST, DELETE.`, {
        status: 400,
        code: 'INVALID_METHOD',
      });
    }

    const qs = new URLSearchParams(queryPart);
    if (opts.query && typeof opts.query === 'object') {
      for (const [k, v] of Object.entries(opts.query)) {
        if (v !== undefined && v !== null && String(v).trim() !== '') {
          qs.set(k, String(v).trim());
        }
      }
    }
    const qsStr = qs.toString();
    const url = `${this.baseUrl}/v1/openai/${pathPart}${qsStr ? `?${qsStr}` : ''}`;

    const headers = this._buildOpenAiHeaders(opts, { includeKey: opts.dryRun !== true });
    const init = { method, headers };
    if (method === 'POST') {
      const payload = { ...(opts.body && typeof opts.body === 'object' ? opts.body : {}) };
      if (opts.signReceipt === true) payload.sign_receipt = true;
      if (opts.dryRun === true) payload.dry_run = true;
      init.body = JSON.stringify(payload);
    }
    return this._fetchJson(url, init);
  }

  // --- First-Class BYOK-Only Anthropic Claude Provider (/v1/anthropic/*; I-27..I-28) ---

  _buildAnthropicHeaders(opts = {}, { includeKey = true } = {}) {
    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    if (includeKey && opts.anthropicKey) {
      headers['X-Anthropic-Key'] = validateHeaderString(opts.anthropicKey, 'X-Anthropic-Key');
    }
    if (opts.confirmAction === true) {
      headers['X-Dexmond-Confirm-Action'] = 'true';
    }
    if (opts.confirmCall) {
      headers['X-Dexmond-Confirm-Call'] = validateHeaderString(opts.confirmCall, 'X-Dexmond-Confirm-Call');
    }
    if (opts.idempotencyKey) {
      headers['Idempotency-Key'] = validateHeaderString(opts.idempotencyKey, 'Idempotency-Key');
    }
    return headers;
  }

  _anthropicPost(path, params = {}, opts = {}) {
    const payload = { ...(params && typeof params === 'object' ? params : {}) };
    if (opts.signReceipt === true) payload.sign_receipt = true;
    if (opts.dryRun === true) payload.dry_run = true;
    const headers = this._buildAnthropicHeaders(opts, { includeKey: opts.dryRun !== true });
    return this._fetchJson(`${this.baseUrl}${path}`, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
  }

  /** Public discovery of Anthropic Claude provider capabilities (`GET /v1/anthropic/capabilities`). */
  async anthropicCapabilities() {
    return this._publicGet('/v1/anthropic/capabilities');
  }

  /** Public list of verified Anthropic Claude models (`GET /v1/anthropic/models`). */
  async anthropicModels() {
    return this._publicGet('/v1/anthropic/models');
  }

  /** Public Anthropic Claude provider health check (`GET /v1/anthropic/health`). */
  async anthropicHealth() {
    return this._publicGet('/v1/anthropic/health');
  }

  /** Anthropic Claude Messages API (BYOK-only via `X-Anthropic-Key`, `POST /v1/anthropic/messages`, I-27). */
  async anthropicMessages(params, opts = {}) {
    return this._anthropicPost('/v1/anthropic/messages', params, opts);
  }

  /** Stream Anthropic Claude Messages SSE events (`POST /v1/anthropic/messages`, `stream: true`, I-27). */
  async *anthropicMessagesStream(params, opts = {}) {
    const payload = { ...(params && typeof params === 'object' ? params : {}), stream: true };
    if (opts.signReceipt === true) payload.sign_receipt = true;
    const headers = this._buildAnthropicHeaders(opts);
    yield* this._streamSsePost(`${this.baseUrl}/v1/anthropic/messages`, payload, headers, 'Dexmond Anthropic Stream');
  }

  /** Anthropic Claude message token counter (BYOK-only via `X-Anthropic-Key`, `POST /v1/anthropic/messages/count_tokens`, I-28). */
  async anthropicCountTokens(params, opts = {}) {
    return this._anthropicPost('/v1/anthropic/messages/count_tokens', params, opts);
  }

  // --- First-Class BYOK-Only Google Gemini Provider (/v1/gemini/*; I-29..I-30) ---

  _buildGeminiHeaders(opts = {}, { includeKey = true } = {}) {
    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    if (includeKey && opts.geminiKey) {
      headers['X-Gemini-Key'] = validateHeaderString(opts.geminiKey, 'X-Gemini-Key');
    }
    if (opts.confirmAction === true) {
      headers['X-Dexmond-Confirm-Action'] = 'true';
    }
    if (opts.confirmCall) {
      headers['X-Dexmond-Confirm-Call'] = validateHeaderString(opts.confirmCall, 'X-Dexmond-Confirm-Call');
    }
    if (opts.idempotencyKey) {
      headers['Idempotency-Key'] = validateHeaderString(opts.idempotencyKey, 'Idempotency-Key');
    }
    return headers;
  }

  _geminiPost(path, params = {}, opts = {}) {
    const payload = { ...(params && typeof params === 'object' ? params : {}) };
    if (opts.signReceipt === true) payload.sign_receipt = true;
    if (opts.dryRun === true) payload.dry_run = true;
    const headers = this._buildGeminiHeaders(opts, { includeKey: opts.dryRun !== true });
    return this._fetchJson(`${this.baseUrl}${path}`, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
  }

  /** Public discovery of Google Gemini provider capabilities (`GET /v1/gemini/capabilities`). */
  async geminiCapabilities() {
    return this._publicGet('/v1/gemini/capabilities');
  }

  /** Public list of verified Google Gemini models (`GET /v1/gemini/models`). */
  async geminiModels() {
    return this._publicGet('/v1/gemini/models');
  }

  /** Public Google Gemini provider health check (`GET /v1/gemini/health`). */
  async geminiHealth() {
    return this._publicGet('/v1/gemini/health');
  }

  /** Google Gemini GenerateContent API (BYOK-only via `X-Gemini-Key`, `POST /v1/gemini/generate`, I-29). */
  async geminiGenerate(params, opts = {}) {
    return this._geminiPost('/v1/gemini/generate', params, opts);
  }

  /** Stream Google Gemini GenerateContent SSE events (`POST /v1/gemini/generate`, `stream: true`, I-29). */
  async *geminiGenerateStream(params, opts = {}) {
    const payload = { ...(params && typeof params === 'object' ? params : {}), stream: true };
    if (opts.signReceipt === true) payload.sign_receipt = true;
    const headers = this._buildGeminiHeaders(opts);
    yield* this._streamSsePost(`${this.baseUrl}/v1/gemini/generate`, payload, headers, 'Dexmond Gemini Stream');
  }

  /** Google Gemini vector embeddings (single or batch, BYOK-only via `X-Gemini-Key`, `POST /v1/gemini/embeddings`, I-30). */
  async geminiEmbeddings(params, opts = {}) {
    return this._geminiPost('/v1/gemini/embeddings', params, opts);
  }

  /**
   * Send a stateless Streamable-HTTP MCP JSON-RPC 2.0 request to `POST /mcp` (MCP 2025-06-18).
   * Credentials travel strictly in HTTP headers (`Authorization: Bearer`), never in tool arguments.
   */
  async mcpRequest(method, params = {}, { requireAuth = false, signReceipt = false, protocolVersion = '2025-06-18' } = {}) {
    if (requireAuth && !this.apiKey) {
      throw new DexmondError('Missing Dexmond API key. Set DEXMOND_API_KEY or pass { apiKey }.', {
        status: 401,
        code: 'missing_api_key',
      });
    }
    const headers = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'MCP-Protocol-Version': protocolVersion,
    };
    if (this.apiKey) {
      headers.Authorization = `Bearer ${this.apiKey}`;
    }
    if (signReceipt) {
      headers['X-Dexmond-Sign-Receipt'] = 'true';
    }
    const payload = {
      jsonrpc: '2.0',
      id: crypto.randomUUID(),
      method,
      ...(params !== undefined ? { params } : {}),
    };
    const { res, json, text } = await fetchJsonWithTimeout(
      `${this.baseUrl}/v1/mcp`,
      { method: 'POST', headers, body: JSON.stringify(payload) },
      this.timeoutMs
    );
    if (!res.ok) {
      throw new DexmondError(json?.error?.message || json?.message || `Dexmond MCP HTTP ${res.status}`, {
        status: res.status,
        code: json?.error?.code ? String(json.error.code) : `http_${res.status}`,
        payload: json || text,
      });
    }
    if (json?.error) {
      throw new DexmondError(json.error.message || 'MCP JSON-RPC error', {
        status: 400,
        code: String(json.error.code ?? 'mcp_error'),
        payload: json,
      });
    }
    return json?.result ?? json;
  }

  /** Perform an unauthenticated MCP `initialize` handshake against `POST /mcp`. */
  async mcpInitialize(clientInfo = { name: '@dexmond/sdk', version: '3.10.0' }, protocolVersion = '2025-06-18') {
    return this.mcpRequest('initialize', { protocolVersion, capabilities: {}, clientInfo }, { requireAuth: false, protocolVersion });
  }

  /** List all annotated MCP tools exposed by `POST /mcp` (works without an API key). */
  async mcpListTools() {
    const res = await this.mcpRequest('tools/list', {}, { requireAuth: false });
    return Array.isArray(res?.tools) ? res.tools : [];
  }

  /**
   * Call a tool via Streamable-HTTP `POST /mcp`. Throws `DexmondError` when `isError` is true.
   * Free meta-tools (e.g. `dexmond_discover_modules`) can be called without an API key.
   */
  async mcpCallTool(name, args = {}, { signReceipt = false } = {}) {
    const requireAuth = name !== 'dexmond_discover_modules';
    const result = await this.mcpRequest('tools/call', { name, arguments: args || {} }, { requireAuth, signReceipt });
    if (result?.isError) {
      const sc = result.structuredContent;
      throw new DexmondError(sc?.message || sc?.error || `MCP tool ${name} returned error`, {
        status: sc?.error === 'UNAUTHORIZED' ? 401 : (sc?.error === 'PLAN_UPGRADE_REQUIRED' || sc?.error === 'SERVICE_INTERNAL_ONLY' ? 403 : 400),
        code: sc?.error || 'mcp_tool_error',
        payload: result,
      });
    }
    return result?.structuredContent ?? result;
  }

  /**
   * EU Sovereign Zero-Retention AI Shield Proxy (`POST /v1/shield/chat/completions`, JSON mode).
   * Auto-infers provider from model (`gpt-*`, `claude-*`, `gemini-*`, `grok-*`), redacts EU PII/secrets
   * before upstream BYOK transmission, blocks OWASP LLM01 prompt injections when enabled, and restores PII on return.
   */
  async shieldChat({
    model,
    messages,
    provider,
    providerKey = '',
    blockPromptInjection = true,
    blockSecrets = false,
    restorePii = true,
    signReceipt = false,
    dryRun = false,
    maxTokens,
    temperature,
    customPatterns,
  } = {}) {
    const payload = {
      model,
      messages,
      ...(provider ? { provider } : {}),
      block_prompt_injection: Boolean(blockPromptInjection),
      block_secrets: Boolean(blockSecrets),
      restore_pii: restorePii !== false,
      sign_receipt: Boolean(signReceipt),
      dry_run: Boolean(dryRun),
      ...(Number.isInteger(maxTokens) ? { max_tokens: maxTokens } : {}),
      ...(typeof temperature === 'number' ? { temperature } : {}),
      ...(Array.isArray(customPatterns) ? { custom_patterns: customPatterns } : {}),
    };
    const headers = providerKey ? { 'X-Provider-Key': String(providerKey) } : {};
    return this._fetchJson(`${this.baseUrl}/v1/shield/chat/completions`, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
  }

  /**
   * EU Sovereign Streaming SSE AI Shield Proxy (`POST /v1/shield/chat/completions`, `stream: true`).
   * Yields parsed OpenAI-compatible SSE chunk objects with PII placeholders deterministically
   * rehydrated across chunk boundaries in AWS `eu-north-1`.
   */
  async *shieldChatStream({
    model,
    messages,
    provider,
    providerKey = '',
    blockPromptInjection = true,
    blockSecrets = false,
    restorePii = true,
    signReceipt = false,
    maxTokens,
    temperature,
    customPatterns,
  } = {}) {
    if (!this.apiKey) {
      throw new DexmondError('Missing Dexmond API key. Set DEXMOND_API_KEY or pass { apiKey }.', {
        status: 401,
        code: 'missing_api_key',
      });
    }
    const payload = {
      model,
      messages,
      stream: true,
      ...(provider ? { provider } : {}),
      block_prompt_injection: Boolean(blockPromptInjection),
      block_secrets: Boolean(blockSecrets),
      restore_pii: restorePii !== false,
      sign_receipt: Boolean(signReceipt),
      ...(Number.isInteger(maxTokens) ? { max_tokens: maxTokens } : {}),
      ...(typeof temperature === 'number' ? { temperature } : {}),
      ...(Array.isArray(customPatterns) ? { custom_patterns: customPatterns } : {}),
    };
    const extraHeaders = providerKey ? { 'X-Provider-Key': String(providerKey) } : {};
    yield* this._streamSsePost(`${this.baseUrl}/v1/shield/chat/completions`, payload, extraHeaders, 'Dexmond Shield Stream');
  }

  async *_streamSsePost(url, payload, extraHeaders = {}, errorPrefix = 'Dexmond Stream') {
    if (!this.apiKey) {
      throw new DexmondError('Missing Dexmond API key. Set DEXMOND_API_KEY or pass { apiKey }.', {
        status: 401,
        code: 'missing_api_key',
      });
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
    let res;
    try {
      res = await fetch(url, {
        method: 'POST',
        redirect: 'error',
        headers: {
          ...sanitizeExtraHeaders(extraHeaders),
          'Content-Type': 'application/json',
          Accept: 'text/event-stream',
          'X-Dexmond-Key': this.apiKey,
          'X-API-Key': this.apiKey,
        },
        body: JSON.stringify(payload),
        signal: ctrl.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      throw err;
    }

    if (!res.ok || !res.body) {
      clearTimeout(timer);
      const text = await res.text().catch(() => '');
      let json = null;
      try { json = JSON.parse(text); } catch { json = null; }
      throw new DexmondError(json?.message || json?.error || `${errorPrefix} HTTP ${res.status}`, {
        status: res.status,
        code: json?.error || `http_${res.status}`,
        payload: json || text,
      });
    }

    const decoder = new TextDecoder('utf-8');
    let buf = '';
    try {
      const reader = res.body.getReader();
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        let nl = buf.indexOf('\n');
        while (nl !== -1) {
          const line = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          if (line.startsWith('data:')) {
            const data = line.slice(5).trim();
            if (data === '[DONE]') return;
            if (data) {
              try { yield JSON.parse(data); } catch { /* ignore non-JSON SSE keepalive */ }
            }
          }
          nl = buf.indexOf('\n');
        }
      }
      const tail = (buf + decoder.decode()).trim();
      if (tail.startsWith('data:')) {
        const data = tail.slice(5).trim();
        if (data && data !== '[DONE]') {
          try { yield JSON.parse(data); } catch { /* ignore */ }
        }
      }
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * EU Sovereign Transparent MCP Security Gateway (`POST /v1/shield/mcp`).
   * Enforces SSRF protection, runtime `mcp-lock.json` rug-pull pinning, tool allowlists,
   * bidirectional DLP scrubbing, and optional hybrid ML-DSA-65 proof receipts.
   */
  async shieldMcp({
    upstreamUrl,
    rpc,
    lockfile,
    policy,
    signReceipt = false,
    alertEmail,
    upstreamAuthorization = '',
    upstreamHeaders,
  } = {}) {
    const payload = {
      upstream_url: upstreamUrl,
      rpc,
      ...(lockfile ? { lockfile } : {}),
      ...(policy ? { policy } : {}),
      sign_receipt: Boolean(signReceipt),
      ...(alertEmail ? { alert_email: alertEmail } : {}),
      ...(upstreamHeaders ? { upstream_headers: upstreamHeaders } : {}),
    };
    const headers = upstreamAuthorization ? { 'X-Upstream-Authorization': String(upstreamAuthorization) } : {};
    return this._fetchJson(`${this.baseUrl}/v1/shield/mcp`, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
  }

  async _publicGet(path) {
    const { res, json, text } = await fetchJsonWithTimeout(
      `${this.baseUrl}${path}`,
      { method: 'GET', headers: { Accept: 'application/json' } },
      this.timeoutMs
    );
    if (!res.ok) {
      throw new DexmondError(json?.message || json?.error || `Dexmond Unified API HTTP ${res.status}`, {
        status: res.status,
        code: json?.error || `http_${res.status}`,
        payload: json || text,
      });
    }
    return json;
  }

  async _fetchJson(url, init = {}) {
    if (!this.apiKey) {
      throw new DexmondError('Missing Dexmond API key. Set DEXMOND_API_KEY or pass { apiKey }.', {
        status: 401,
        code: 'missing_api_key',
      });
    }
    const headers = {
      ...sanitizeExtraHeaders(init.headers),
      'Content-Type': 'application/json',
      'X-Dexmond-Key': this.apiKey,
      'X-API-Key': this.apiKey,
    };

    let lastErr = null;
    for (let attempt = 0; attempt <= this.maxRetries; attempt += 1) {
      try {
        const { res, json, text } = await fetchJsonWithTimeout(url, { ...init, headers }, this.timeoutMs);
        if ((res.status === 429 || res.status === 503) && attempt < this.maxRetries) {
          const waitSec = Math.min(5, Number(json?.retry_after || (attempt + 1)));
          await new Promise((r) => setTimeout(r, waitSec * 1000));
          continue;
        }
        if (!res.ok || (json && json.ok === false)) {
          const rawMsg = json?.message || json?.error || `Dexmond Unified API HTTP ${res.status}`;
          throw new DexmondError(scrubSecretValue(rawMsg, this.apiKey), {
            status: res.status,
            code: json?.error || `http_${res.status}`,
            payload: scrubSecretValue(json || text, this.apiKey),
          });
        }
        return json;
      } catch (err) {
        if (err instanceof DexmondError) {
          lastErr = err;
          if (err.status !== 429 && err.status !== 503) throw err;
        } else {
          const safeMsg = scrubSecretValue(err?.message || String(err), this.apiKey);
          const wrapped = new Error(safeMsg);
          wrapped.name = err?.name || 'Error';
          if (err?.code) wrapped.code = err.code;
          lastErr = wrapped;
        }
        if (attempt >= this.maxRetries) throw lastErr;
      }
    }
    throw lastErr;
  }
}

export default DexmondUnifiedClient;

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
 *   - Google Cloud Ecosystem M4 Connectors (/v1/google/vertex/*, /v1/google/adk/validate, /v1/google/exports/*)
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
export const GOOGLE_VERTEX_EU_LOCATIONS = Object.freeze([
  'europe-west1',
  'europe-west3',
  'europe-west4',
  'europe-west9',
  'europe-north1',
]);
const GOOGLE_VERTEX_EU_LOCATION_SET = new Set(GOOGLE_VERTEX_EU_LOCATIONS);
const VALID_GOOGLE_ADK_MODES = new Set(['agent_card', 'tool_call', 'a2a_envelope']);
const PUBLIC_MCP_TOOLS = new Set(['dexmond_discover_modules', 'dexmond_google_vertex_models']);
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
const PEM_PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const SA_JSON_STR_RE = /"type"\s*:\s*"service_account"/i;
const SA_PRIVATE_KEY_JSON_RE = /"private_key"\s*:\s*"/i;
const SA_KEY_FIELD_RE = /^(?:private[_-]?key|private[_-]?key[_-]?id|service[_-]?account(?:[_-]?(?:key|json|credentials?))?|google[_-]?application[_-]?credentials|credentials?[_-]?json|gcp[_-]?credentials)$/i;
const EMBEDDED_CREDENTIAL_KEY_RE = /^(?:access[_-]?token|vertex[_-]?access[_-]?token|x[_-]?vertex[_-]?access[_-]?token|oauth[_-]?token|bearer[_-]?token|id[_-]?token|refresh[_-]?token|auth[_-]?token|wif[_-]?token|oidc[_-]?token|session[_-]?token|claim[_-]?token|token|jwt|api[_-]?key|x[_-]?api[_-]?key|dexmond[_-]?key|x[_-]?dexmond[_-]?key|google[_-]?api[_-]?key|x[_-]?goog[_-]?api[_-]?key|gemini[_-]?(?:api[_-]?)?key|x[_-]?gemini[_-]?key|openai[_-]?(?:api[_-]?)?key|x[_-]?openai[_-]?key|anthropic[_-]?(?:api[_-]?)?key|x[_-]?anthropic[_-]?key|xai[_-]?(?:api[_-]?)?key|x[_-]?xai[_-]?key|upstream[_-]?api[_-]?key|client[_-]?secret|webhook[_-]?secret|x[_-]?webhook[_-]?secret|origin[_-]?secret|aws[_-]?secret[_-]?access[_-]?key|secret[_-]?access[_-]?key|connector[_-]?credentials|x[_-]?connector[_-]?credentials|authorization|credentials|password|passwd|pat|secret)$/i;
const FORBIDDEN_QUERY_CREDENTIAL_RE = /^(?:access[_-]?token|key|api[_-]?key|token|auth|secret|x[_-]?vertex[_-]?access[_-]?token|private[_-]?key)$/i;
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const EMBEDDED_SECRET_VALUE_RE = /(?:\bya29\.[A-Za-z0-9._-]{8,}|\bAIza[0-9A-Za-z_-]{16,}|\bAQ\.[A-Za-z0-9._-]{8,}|\bdx[mk]_(?:live|test)_[A-Za-z0-9_-]{8,}\b|\bdx_(?:live|test)_[A-Za-z0-9_-]{8,}\b|\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b)/;
const BASE64_CHUNK_RE = /[A-Za-z0-9+/_-]{32,}={0,2}/g;

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function decodeUnicodeEscapes(str) {
  if (typeof str !== 'string' || !str.includes('\\u')) return str;
  return str.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function isLoopbackHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

export function isLoopbackUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || '').trim());
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    if (u.username || u.password || u.search || u.hash) return false;
    return isLoopbackHost(u.hostname);
  } catch {
    return false;
  }
}

function isBlockedIpv4(ip) {
  const parts = String(ip || '').split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c, d] = parts;
  if (a === 127) {
    // Allow ONLY exact 127.0.0.1 for local dev loopback; block all other 127.0.0.0/8 addresses.
    return !(b === 0 && c === 0 && d === 1);
  }
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // RFC1918 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 169 && b === 254) return true; // Link-local / Cloud IMDS 169.254.0.0/16
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918 172.16.0.0/12
  if (a === 192 && b === 168) return true; // RFC1918 192.168.0.0/16
  if (a >= 224) return true; // Multicast 224.0.0.0/4 & Reserved 240.0.0.0/4
  return false;
}

function parseIpv6Hextets(rawIpv6) {
  const noZone = String(rawIpv6 || '').split('%')[0].toLowerCase();
  if (!noZone || !noZone.includes(':')) return null;
  const doubleColonParts = noZone.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side) => {
    if (!side) return [];
    const tokens = side.split(':');
    const out = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (!tok) return null;
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const octets = tok.split('.').map(Number);
        if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  const left = parseSide(doubleColonParts[0]);
  if (left === null) return null;
  if (doubleColonParts.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = parseSide(doubleColonParts[1]);
  if (right === null) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

function isBlockedIpv6(rawIpv6) {
  const h = parseIpv6Hextets(rawIpv6);
  if (!h) return true; // Fail closed on unparseable IPv6
  const isLoopback = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0
    && h[4] === 0 && h[5] === 0 && h[6] === 0 && h[7] === 1;
  if (isLoopback) return false;
  // Block all reserved 0000::/16 (::, ::/96 IPv4-compatible, ::ffff:0:0/96 IPv4-mapped, ::ffff:0:0:0/96 IPv4-translated SIIT)
  if (h[0] === 0) return true;
  // 64:ff9b::/96 (NAT64 well-known prefix)
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) return true;
  // 64:ff9b:1::/48 (NAT64 local-use prefix)
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001) return true;
  // 2002::/16 (6to4)
  if (h[0] === 0x2002) return true;
  // ff00::/8 (multicast)
  if ((h[0] & 0xff00) === 0xff00) return true;
  // fe80::/10 (link-local) & fec0::/10 (deprecated site-local)
  if ((h[0] & 0xffc0) === 0xfe80 || (h[0] & 0xffc0) === 0xfec0) return true;
  // fc00::/7 (ULA)
  if ((h[0] & 0xfe00) === 0xfc00) return true;
  // 2001:db8::/32 (documentation) & 2001::/32 (Teredo)
  if (h[0] === 0x2001 && (h[1] === 0x0db8 || h[1] === 0x0000)) return true;
  // 100::/64 (discard-only)
  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;
  return false;
}

function isBlockedSsrfHost(hostname) {
  const raw = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!raw) return true;
  if (
    raw === 'metadata.google.internal'
    || raw === 'metadata.goog'
    || raw.endsWith('.metadata.goog')
    || raw === 'metadata'
    || raw === 'instance-data'
    || raw.endsWith('.internal')
    || raw.endsWith('.local')
    || raw.endsWith('.localhost')
    || raw.endsWith('.lan')
    || raw.endsWith('.arpa')
  ) {
    return true;
  }
  if (raw.includes(':')) {
    return isBlockedIpv6(raw);
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(raw)) {
    return isBlockedIpv4(raw);
  }
  return false;
}

function _parseValidatedBaseUrl(rawUrl, flagName = 'baseUrl') {
  if (typeof rawUrl !== 'string') {
    throw new DexmondError(`INVALID_URL: ${flagName} must be a valid https:// URL (or http:// loopback).`, {
      status: 400,
      code: 'INVALID_BASE_URL',
    });
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) {
    throw new DexmondError(`INVALID_URL: ${flagName} is empty or contains illegal control characters.`, {
      status: 400,
      code: 'INVALID_BASE_URL',
    });
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new DexmondError(`INVALID_URL: ${flagName} is not a valid URL: "${trimmed}".`, {
      status: 400,
      code: 'INVALID_BASE_URL',
    });
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new DexmondError(`INVALID_URL: ${flagName} only allows https:// (or http:// for loopback), got "${parsed.protocol}".`, {
      status: 400,
      code: 'INVALID_BASE_URL',
    });
  }
  if (parsed.username || parsed.password) {
    throw new DexmondError(`INVALID_URL: ${flagName} must not embed credentials.`, {
      status: 400,
      code: 'INVALID_BASE_URL',
    });
  }
  if (parsed.search || parsed.hash) {
    throw new DexmondError(`INVALID_URL: ${flagName} must not contain query parameters or fragments.`, {
      status: 400,
      code: 'INVALID_BASE_URL',
    });
  }
  const host = parsed.hostname.toLowerCase();
  if (isBlockedSsrfHost(host)) {
    throw new DexmondError(`SSRF_BLOCKED: Refusing private, link-local, or cloud metadata host "${host}" for ${flagName}.`, {
      status: 400,
      code: 'SSRF_BLOCKED',
    });
  }
  if (parsed.protocol === 'http:' && !isLoopbackHost(host)) {
    throw new DexmondError(`INSECURE_URL: ${flagName} requires https:// for non-loopback hosts (got "${parsed.origin}").`, {
      status: 400,
      code: 'INSECURE_URL',
    });
  }
  const cleanPath = parsed.pathname === '/' ? '' : parsed.pathname.replace(/\/+$/, '');
  return { origin: parsed.origin, protocol: parsed.protocol, cleanPath, normalized: `${parsed.origin}${cleanPath}` };
}

/**
 * Validate a base URL (https:// remote or exact http://127.0.0.1 / localhost / [::1] loopback)
 * with strict IPv4/IPv6/hostname SSRF protections. Shared by SDK and CLI.
 */
export function validateSafeBaseUrl(rawUrl, flagName = 'baseUrl') {
  return _parseValidatedBaseUrl(rawUrl, flagName).normalized;
}

/**
 * Resolve a relative API path against a validated baseUrl while strictly pinning origin,
 * scheme, and path hierarchy (rejects SSRF, scheme injection, protocol-relative //, fragments,
 * traversal, and credential query parameters).
 */
export function resolvePinnedUrl(baseUrl, requestPath, { allowScorecardToken = false } = {}) {
  const base = _parseValidatedBaseUrl(baseUrl, 'baseUrl');
  if (typeof requestPath !== 'string' || !requestPath) {
    throw new DexmondError('Invalid request path: must be a non-empty string starting with "/".', {
      status: 400,
      code: 'INVALID_PATH',
    });
  }
  if (CONTROL_CHAR_RE.test(requestPath)) {
    throw new DexmondError('Invalid request path: control characters rejected.', {
      status: 400,
      code: 'INVALID_PATH',
    });
  }
  if (requestPath.includes('#')) {
    throw new DexmondError('Invalid request path: URL fragments (#) are forbidden.', {
      status: 400,
      code: 'INVALID_PATH',
    });
  }
  if (!requestPath.startsWith('/') || requestPath.startsWith('//')) {
    throw new DexmondError('Invalid request path: must be a relative path starting with a single "/".', {
      status: 400,
      code: 'INVALID_PATH',
    });
  }
  const qIdx = requestPath.indexOf('?');
  const pathOnly = qIdx === -1 ? requestPath : requestPath.slice(0, qIdx);
  if (
    pathOnly.includes('://')
    || pathOnly.includes('//')
    || pathOnly.includes('\\')
    || pathOnly.includes('..')
    || pathOnly.includes('@')
    || /%2e|%2f|%5c/i.test(pathOnly)
  ) {
    throw new DexmondError('Invalid request path: path traversal, scheme injection, or illegal characters rejected.', {
      status: 400,
      code: 'INVALID_PATH',
    });
  }
  const segments = pathOnly.slice(1).split('/');
  if (segments.some((seg) => !seg || seg === '.' || seg === '..')) {
    throw new DexmondError('Invalid request path: illegal path segment.', {
      status: 400,
      code: 'INVALID_PATH',
    });
  }
  let resolved;
  try {
    resolved = new URL(`${base.normalized}${requestPath}`);
  } catch {
    throw new DexmondError('Invalid resolved API URL.', {
      status: 400,
      code: 'INVALID_PATH',
    });
  }
  if (
    resolved.origin !== base.origin
    || resolved.protocol !== base.protocol
    || resolved.username
    || resolved.password
    || resolved.hash
  ) {
    throw new DexmondError('SSRF_BLOCKED: Resolved URL origin mismatch or fragment rejected.', {
      status: 400,
      code: 'SSRF_BLOCKED',
    });
  }
  if (base.cleanPath && resolved.pathname !== base.cleanPath && !resolved.pathname.startsWith(`${base.cleanPath}/`)) {
    throw new DexmondError('SSRF_BLOCKED: Resolved URL escaped base path.', {
      status: 400,
      code: 'SSRF_BLOCKED',
    });
  }
  for (const [paramKey] of resolved.searchParams.entries()) {
    if (allowScorecardToken && pathOnly === '/v1/mcp/scorecard' && paramKey.toLowerCase() === 'token') {
      continue;
    }
    if (FORBIDDEN_QUERY_CREDENTIAL_RE.test(paramKey)) {
      throw new DexmondError(
        `Credential query parameter "${paramKey}" is forbidden in URL query strings. Pass credentials strictly in HTTP headers.`,
        { status: 400, code: 'CREDENTIAL_IN_QUERY_FORBIDDEN' }
      );
    }
  }
  return resolved.toString();
}

function hasDecodedBase64ServiceAccount(str) {
  if (typeof str !== 'string' || str.length < 32) return false;
  const matches = str.match(BASE64_CHUNK_RE);
  if (!matches) return false;
  for (const chunk of matches.slice(0, 16)) {
    if (chunk.length > 32768) continue;
    const normalized = chunk.replace(/-/g, '+').replace(/_/g, '/');
    const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
    try {
      const decoded = Buffer.from(normalized + pad, 'base64').toString('utf8');
      const unescaped = decodeUnicodeEscapes(decoded);
      if (PEM_PRIVATE_KEY_RE.test(unescaped) || SA_JSON_STR_RE.test(unescaped) || SA_PRIVATE_KEY_JSON_RE.test(unescaped)) {
        return true;
      }
    } catch {
      // Ignore non-base64 sequences
    }
  }
  return false;
}

function isStaticServiceAccountString(str) {
  if (typeof str !== 'string') return false;
  const unescaped = decodeUnicodeEscapes(str);
  if (PEM_PRIVATE_KEY_RE.test(unescaped) || SA_JSON_STR_RE.test(unescaped) || SA_PRIVATE_KEY_JSON_RE.test(unescaped)) {
    return true;
  }
  const trimmed = unescaped.trim();
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (isPlainObject(parsed)) {
        if (typeof parsed.type === 'string' && parsed.type.trim().toLowerCase() === 'service_account') return true;
        if ('private_key' in parsed || 'private_key_id' in parsed) return true;
      }
    } catch {
      // Not valid JSON; already checked regexes above.
    }
  }
  if (hasDecodedBase64ServiceAccount(str)) return true;
  return false;
}

function assertNoStaticServiceAccountOrEmbeddedCreds(value, depth = 0, ancestors = new Set(), budget = { count: 0 }) {
  if (value === null || value === undefined) return;
  budget.count += 1;
  if (budget.count > 5000) {
    throw new DexmondError('Payload traversal budget exceeded maximum safety limit.', {
      status: 400,
      code: 'INVALID_PAYLOAD',
    });
  }
  if (typeof value === 'string') {
    if (isStaticServiceAccountString(value)) {
      throw new DexmondError(
        'Static Google Service Account JSON keys and PEM private keys are forbidden. Use short-lived OAuth2/WIF access tokens via { vertexAccessToken } (X-Vertex-Access-Token header).',
        { status: 400, code: 'STATIC_SERVICE_ACCOUNT_KEY_FORBIDDEN' }
      );
    }
    const unescaped = decodeUnicodeEscapes(value);
    if (EMBEDDED_SECRET_VALUE_RE.test(unescaped)) {
      throw new DexmondError(
        'Embedded credential token detected in payload string. Pass tokens strictly via HTTP headers.',
        { status: 400, code: 'CREDENTIAL_IN_PAYLOAD_FORBIDDEN' }
      );
    }
    return;
  }
  if (typeof value !== 'object') return;
  if (depth > 16) {
    throw new DexmondError('Payload nesting depth exceeded maximum safety limit.', {
      status: 400,
      code: 'INVALID_PAYLOAD',
    });
  }
  if (ancestors.has(value)) {
    throw new DexmondError('Cyclic object reference rejected in payload.', {
      status: 400,
      code: 'INVALID_PAYLOAD',
    });
  }
  ancestors.add(value);
  try {
    const ownKeys = Object.getOwnPropertyNames(value);
    for (const k of ownKeys) {
      if (FORBIDDEN_PROTO_KEYS.has(k)) {
        throw new DexmondError(`Forbidden prototype key "${k}" rejected in payload.`, {
          status: 400,
          code: 'INVALID_PAYLOAD',
        });
      }
    }
    if (Array.isArray(value)) {
      for (const item of value) {
        assertNoStaticServiceAccountOrEmbeddedCreds(item, depth + 1, ancestors, budget);
      }
      return;
    }
    if (typeof value.type === 'string' && decodeUnicodeEscapes(value.type).trim().toLowerCase() === 'service_account') {
      throw new DexmondError(
        'Static Google Service Account JSON keys (type: "service_account") are forbidden. Use short-lived OAuth2/WIF access tokens via { vertexAccessToken } (X-Vertex-Access-Token header).',
        { status: 400, code: 'STATIC_SERVICE_ACCOUNT_KEY_FORBIDDEN' }
      );
    }
    for (const k of ownKeys) {
      const normalizedKey = decodeUnicodeEscapes(k);
      if (SA_KEY_FIELD_RE.test(normalizedKey)) {
        throw new DexmondError(
          `Static Google Service Account / private key field "${k}" is forbidden in payload. Use short-lived OAuth2/WIF access tokens via { vertexAccessToken }.`,
          { status: 400, code: 'STATIC_SERVICE_ACCOUNT_KEY_FORBIDDEN' }
        );
      }
      if (EMBEDDED_CREDENTIAL_KEY_RE.test(normalizedKey)) {
        throw new DexmondError(
          `Credential field "${k}" must never be embedded inside the JSON payload. Pass short-lived Vertex tokens strictly via { vertexAccessToken } (X-Vertex-Access-Token header).`,
          { status: 400, code: 'CREDENTIAL_IN_PAYLOAD_FORBIDDEN' }
        );
      }
      assertNoStaticServiceAccountOrEmbeddedCreds(value[k], depth + 1, ancestors, budget);
    }
  } finally {
    ancestors.delete(value);
  }
}

function redactErrorText(text, extraSecrets = []) {
  let out = String(text ?? '');
  for (const s of extraSecrets) {
    if (typeof s === 'string' && s.trim().length >= 6) {
      out = out.split(s.trim()).join('[REDACTED]');
    }
  }
  return out
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]')
    .replace(/\bX-Vertex-Access-Token\s*[:=]\s*[^\s,'";}\]]+/gi, 'X-Vertex-Access-Token=[REDACTED]')
    .replace(/\bX-Connector-Credentials\s*[:=]\s*[^\s,'";}\]]+/gi, 'X-Connector-Credentials=[REDACTED]')
    .replace(/\bX-Webhook-Secret\s*[:=]\s*[^\s,'";}\]]+/gi, 'X-Webhook-Secret=[REDACTED]')
    .replace(/\bX-API-Key\s*[:=]\s*[^\s,'";}\]]+/gi, 'X-API-Key=[REDACTED]')
    .replace(/\bX-Dexmond-Key\s*[:=]\s*[^\s,'";}\]]+/gi, 'X-Dexmond-Key=[REDACTED]')
    .replace(/\bAuthorization\s*[:=]\s*Bearer\s+[^\s,'";}\]]+/gi, 'Authorization: Bearer [REDACTED]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/g, 'Bearer [REDACTED]')
    .replace(/\bya29\.[A-Za-z0-9._-]{8,}/g, '[REDACTED_VERTEX_TOKEN]')
    .replace(/\bAQ\.[A-Za-z0-9._-]{8,}/g, '[REDACTED_GOOGLE_TOKEN]')
    .replace(/\bAIza[0-9A-Za-z_-]{16,}\b/g, '[REDACTED_GOOGLE_KEY]')
    .replace(/\bdx[mk]_(?:live|test)_[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\bdx_(?:live|test)_[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\bdxk_[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\bwhsec_[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_WEBHOOK_SECRET]')
    .replace(/\bsk_live_[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_SECRET_KEY]')
    .replace(/\bghp_[A-Za-z0-9]{16,}\b/g, '[REDACTED_GITHUB_TOKEN]')
    .replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, '[REDACTED_AWS_KEY]')
    .replace(/\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g, '[REDACTED_JWT]');
}

function redactErrorPayload(val, extraSecrets = [], depth = 0, seen = new WeakSet()) {
  if (val === null || val === undefined) return val;
  if (typeof val === 'string') return redactErrorText(val, extraSecrets);
  if (typeof val !== 'object') return val;
  if (depth > 12 || seen.has(val)) return '[REDACTED_NESTED]';
  seen.add(val);
  if (Array.isArray(val)) {
    return val.map((item) => redactErrorPayload(item, extraSecrets, depth + 1, seen));
  }
  const clean = {};
  for (const [k, v] of Object.entries(val)) {
    clean[k] = redactErrorPayload(v, extraSecrets, depth + 1, seen);
  }
  return clean;
}

function collectHeaderSecrets(headers, apiKey) {
  const secrets = [];
  if (typeof apiKey === 'string' && apiKey.trim()) secrets.push(apiKey.trim());
  if (headers && typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (typeof v !== 'string' || !v.trim()) continue;
      if (/^(?:authorization|x-api-key|x-dexmond-key|x-vertex-access-token|x-openai-key|x-anthropic-key|x-gemini-key|x-xai-key|x-upstream-api-key|x-provider-key|x-upstream-authorization|x-connector-credentials|x-webhook-secret)$/i.test(k)) {
        secrets.push(v.trim());
        if (/^bearer\s+/i.test(v.trim())) {
          secrets.push(v.trim().replace(/^bearer\s+/i, '').trim());
        }
      }
    }
  }
  return secrets;
}

function validateGoogleVertexLocation(loc, fieldName = 'location') {
  if (typeof loc !== 'string' || !GOOGLE_VERTEX_EU_LOCATION_SET.has(loc)) {
    throw new DexmondError(
      `Invalid or non-EU Vertex AI ${fieldName} "${String(loc)}". Strict EU allowlist: ${GOOGLE_VERTEX_EU_LOCATIONS.join(', ')}.`,
      { status: 400, code: 'INVALID_VERTEX_LOCATION' }
    );
  }
}

function validateSafeIdentifier(value, fieldName) {
  if (typeof value !== 'string') {
    throw new DexmondError(`${fieldName} must be a non-empty string.`, {
      status: 400,
      code: 'INVALID_PAYLOAD',
    });
  }
  const s = value.trim();
  if (
    !s
    || s.length > 128
    || CONTROL_CHAR_RE.test(s)
    || s.includes('://')
    || s.includes('//')
    || s.includes('\\')
    || s.includes('..')
    || s.includes('?')
    || s.includes('#')
    || s.includes('@')
    || /%2e|%2f|%5c/i.test(s)
  ) {
    throw new DexmondError(`Invalid ${fieldName}: path traversal, scheme injection, or illegal characters rejected.`, {
      status: 400,
      code: 'INVALID_PAYLOAD',
    });
  }
}

function validateVertexAccessToken(token) {
  if (token && typeof token === 'object') {
    throw new DexmondError(
      'Static Google Service Account JSON objects are forbidden as vertexAccessToken. Pass a short-lived OAuth2/WIF bearer string.',
      { status: 400, code: 'STATIC_SERVICE_ACCOUNT_KEY_FORBIDDEN' }
    );
  }
  if (typeof token !== 'string') {
    throw new DexmondError('vertexAccessToken must be a non-empty string.', {
      status: 400,
      code: 'INVALID_HEADER',
    });
  }
  if (!token.trim()) {
    throw new DexmondError('vertexAccessToken must not be empty.', {
      status: 400,
      code: 'INVALID_HEADER',
    });
  }
  if (isStaticServiceAccountString(token)) {
    throw new DexmondError(
      'Static Google Service Account JSON keys and PEM private keys are forbidden as vertexAccessToken. Use short-lived OAuth2/WIF access tokens.',
      { status: 400, code: 'STATIC_SERVICE_ACCOUNT_KEY_FORBIDDEN' }
    );
  }
  return validateHeaderString(token, 'X-Vertex-Access-Token');
}

export const CLOUDCUT_SCAN_ID_RE = /^cc_tf_[0-9a-f]{16}$/;
export const CLOUDCUT_VALID_SEVERITIES = new Set(['low', 'medium', 'high', 'critical']);
export const CONNECTOR_PROVIDER_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const DNSSEC_DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$/;
export const DNSSEC_COHORT_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const DNSSEC_RRTYPE_RE = /^[A-Z0-9]{1,16}$/i;
const DNSSEC_BADGE_FORMATS = new Set(['svg', 'shields', 'json']);
const DNSSEC_MAX_PORTFOLIO_DOMAINS = 25;
const DNSSEC_SVG_MAX_BYTES = 128 * 1024;
const DEFAULT_MAX_JSON_BYTES = 4 * 1024 * 1024;
const DNSSEC_EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const BLOCKED_INTERNAL_SUFFIXES = [
  '.internal', '.local', '.localdomain', '.lan', '.arpa',
  '.home', '.corp', '.intranet', '.consul', '.svc',
  '.private', '.onion', '.test', '.example', '.invalid',
];

function hasBlockedInternalSuffix(hostname) {
  const raw = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  return BLOCKED_INTERNAL_SUFFIXES.some((s) => raw === s.slice(1) || raw.endsWith(s));
}

export function validateDnssecDomain(domain) {
  if (typeof domain !== 'string' || !domain) {
    throw new DexmondError('DNSSEC domain must be a non-empty string.', {
      status: 400,
      code: 'INVALID_DOMAIN',
    });
  }
  if (CONTROL_CHAR_RE.test(domain) || /\s/.test(domain)) {
    throw new DexmondError('Invalid DNSSEC domain: whitespace or control characters rejected.', {
      status: 400,
      code: 'INVALID_DOMAIN',
    });
  }
  if (
    domain.includes('://')
    || domain.includes('/')
    || domain.includes('\\')
    || domain.includes('?')
    || domain.includes('#')
    || domain.includes('@')
    || domain.includes(':')
    || domain.includes('%')
    || domain.includes('..')
    || domain.startsWith('.')
    || /%2e|%2f|%5c/i.test(domain)
  ) {
    throw new DexmondError('Invalid DNSSEC domain: schemes, paths, traversal, encodings, or IP literals rejected.', {
      status: 400,
      code: 'INVALID_DOMAIN',
    });
  }
  const lowered = domain.toLowerCase();
  const normalized = lowered.endsWith('.') ? lowered.slice(0, -1) : lowered;
  if (
    !normalized
    || normalized === 'localhost'
    || normalized.endsWith('.localhost')
    || normalized === 'metadata.google.internal'
    || normalized === 'metadata.goog'
    || normalized.endsWith('.metadata.goog')
    || hasBlockedInternalSuffix(normalized)
    || !DNSSEC_DOMAIN_RE.test(normalized)
  ) {
    throw new DexmondError(
      `Invalid DNSSEC domain "${redactErrorText(domain)}": expected a valid FQDN (IP literals, schemes, paths, reserved TLDs, and metadata hosts rejected).`,
      {
        status: 400,
        code: 'INVALID_DOMAIN',
      }
    );
  }
  return normalized;
}

export function validateDnssecCohort(cohortId) {
  if (typeof cohortId !== 'string' || !cohortId) {
    throw new DexmondError('DNSSEC cohort must be a non-empty string.', {
      status: 400,
      code: 'INVALID_COHORT',
    });
  }
  if (CONTROL_CHAR_RE.test(cohortId) || /\s/.test(cohortId)) {
    throw new DexmondError('Invalid DNSSEC cohort: whitespace or control characters rejected.', {
      status: 400,
      code: 'INVALID_COHORT',
    });
  }
  const normalized = cohortId.toLowerCase();
  if (normalized.includes('..') || !DNSSEC_COHORT_RE.test(normalized)) {
    throw new DexmondError(
      'Invalid DNSSEC cohort: must match ^[a-z0-9][a-z0-9._-]{0,63}$ without "..".',
      {
        status: 400,
        code: 'INVALID_COHORT',
      }
    );
  }
  return normalized;
}

function validateDnssecRrtype(rrtype) {
  if (typeof rrtype !== 'string' || !rrtype || CONTROL_CHAR_RE.test(rrtype) || /\s/.test(rrtype)) {
    throw new DexmondError('Invalid DNS rrtype: expected 1-16 alphanumeric characters (e.g. DS, DNSKEY, A, TXT).', {
      status: 400,
      code: 'INVALID_RRTYPE',
    });
  }
  if (!DNSSEC_RRTYPE_RE.test(rrtype)) {
    throw new DexmondError('Invalid DNS rrtype: expected 1-16 alphanumeric characters (e.g. DS, DNSKEY, A, TXT).', {
      status: 400,
      code: 'INVALID_RRTYPE',
    });
  }
  return rrtype.toUpperCase();
}

function validateDnssecAlertEmail(email) {
  if (
    typeof email !== 'string'
    || !email
    || email.length > 254
    || CONTROL_CHAR_RE.test(email)
    || /\s/.test(email)
    || !DNSSEC_EMAIL_RE.test(email)
  ) {
    throw new DexmondError('Invalid alert_email for DNSSEC monitor.', {
      status: 400,
      code: 'INVALID_ALERT_EMAIL',
    });
  }
  return email;
}

function validateDnssecWebhookUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl || CONTROL_CHAR_RE.test(rawUrl) || /\s/.test(rawUrl)) {
    throw new DexmondError('Invalid webhook_url for DNSSEC monitor: must be an https:// URL.', {
      status: 400,
      code: 'INVALID_WEBHOOK_URL',
    });
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new DexmondError('Invalid webhook_url for DNSSEC monitor: malformed URL.', {
      status: 400,
      code: 'INVALID_WEBHOOK_URL',
    });
  }
  if (parsed.protocol !== 'https:') {
    throw new DexmondError('Invalid webhook_url for DNSSEC monitor: only https:// is permitted.', {
      status: 400,
      code: 'INVALID_WEBHOOK_URL',
    });
  }
  const afterScheme = rawUrl.slice(rawUrl.indexOf('://') + 3);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const rawAuthority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
  if (rawAuthority.includes('@') || parsed.username || parsed.password) {
    throw new DexmondError('Invalid webhook_url for DNSSEC monitor: embedded URL credentials are forbidden.', {
      status: 400,
      code: 'INVALID_WEBHOOK_URL',
    });
  }
  if (parsed.port !== '' && parsed.port !== '443') {
    throw new DexmondError('Invalid webhook_url for DNSSEC monitor: port must be empty or 443.', {
      status: 400,
      code: 'INVALID_WEBHOOK_URL',
    });
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!host || isLoopbackHost(host) || hasBlockedInternalSuffix(host) || isBlockedSsrfHost(host)) {
    throw new DexmondError('SSRF_BLOCKED: Refusing private, loopback, link-local, reserved, or metadata webhook_url host.', {
      status: 400,
      code: 'SSRF_BLOCKED',
    });
  }
  return rawUrl;
}

function validateConnectorProvider(provider) {
  if (typeof provider !== 'string') {
    throw new DexmondError('Connector provider must be a non-empty slug string (e.g. "github", "slack", "stripe").', {
      status: 400,
      code: 'INVALID_CONNECTOR_PROVIDER',
    });
  }
  const clean = provider.trim().toLowerCase();
  if (!CONNECTOR_PROVIDER_RE.test(clean)) {
    throw new DexmondError(
      `Invalid connector provider "${provider}": must match ^[a-z0-9][a-z0-9_-]{0,63}$ (path traversal and special characters rejected).`,
      {
        status: 400,
        code: 'INVALID_CONNECTOR_PROVIDER',
      }
    );
  }
  return clean;
}

function encodeConnectorCredentialsHeader(creds) {
  if (creds === undefined || creds === null) return '';
  if (typeof creds === 'string') {
    const trimmed = creds.trim();
    if (!trimmed) return '';
    return validateHeaderString(trimmed, 'X-Connector-Credentials');
  }
  if (isPlainObject(creds)) {
    if (Object.keys(creds).length === 0) {
      throw new DexmondError('connectorCredentials object must not be empty.', {
        status: 400,
        code: 'INVALID_CONNECTOR_CREDENTIALS',
      });
    }
    const encoded = Buffer.from(JSON.stringify(creds), 'utf8').toString('base64url');
    return validateHeaderString(encoded, 'X-Connector-Credentials');
  }
  throw new DexmondError('connectorCredentials must be a plain object or JSON/base64url string.', {
    status: 400,
    code: 'INVALID_CONNECTOR_CREDENTIALS',
  });
}

function validateOrbitalLifetimeParams(params) {
  if (!isPlainObject(params)) {
    throw new DexmondError('Orbital lifetime params must be a JSON object with line1/line2 or norad_id.', {
      status: 400,
      code: 'INVALID_PARAMS',
    });
  }
  const hasLine1 = params.line1 !== undefined;
  const hasLine2 = params.line2 !== undefined;
  const hasNorad = params.norad_id !== undefined;
  if ((hasLine1 || hasLine2) && (typeof params.line1 !== 'string' || typeof params.line2 !== 'string')) {
    throw new DexmondError('line1 and line2 must both be 69-character TLE strings.', {
      status: 400,
      code: 'INVALID_PARAMS',
    });
  }
  const out = {};
  let tleCatalog = null;
  if (hasLine1) {
    const l1 = params.line1.trim();
    const l2 = params.line2.trim();
    if (l1.length !== 69 || l2.length !== 69) {
      throw new DexmondError('TLE lines must be exactly 69 characters.', {
        status: 400,
        code: 'TLE_INVALID',
      });
    }
    const digits = l1.slice(2, 7).trim();
    if (/^\d+$/.test(digits)) tleCatalog = Number(digits);
    out.line1 = l1;
    out.line2 = l2;
  }
  if (hasNorad) {
    if (!Number.isInteger(params.norad_id) || params.norad_id < 1 || params.norad_id > 99999) {
      throw new DexmondError('norad_id must be an integer from 1 to 99999.', {
        status: 400,
        code: 'INVALID_PARAMS',
      });
    }
    if (hasLine1 && tleCatalog !== null && tleCatalog !== params.norad_id) {
      throw new DexmondError('norad_id does not match the TLE catalog number.', {
        status: 400,
        code: 'NORAD_MISMATCH',
      });
    }
    out.norad_id = params.norad_id;
  }
  if (!hasLine1 && !hasNorad) {
    throw new DexmondError('Provide line1 and line2, or a norad_id.', {
      status: 400,
      code: 'INVALID_PARAMS',
    });
  }
  if (params.duration_days !== undefined) {
    if (typeof params.duration_days !== 'number' || !Number.isFinite(params.duration_days) || params.duration_days < 1 || params.duration_days > 30) {
      throw new DexmondError('duration_days must be a finite number from 1 to 30.', {
        status: 400,
        code: 'INVALID_PARAMS',
      });
    }
    out.duration_days = params.duration_days;
  }
  return out;
}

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

const RESERVED_AUTH_HEADERS = new Set(['x-dexmond-key', 'x-api-key', 'authorization', 'content-type']);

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
  if (isBlockedUnifiedHost(host) || isBlockedSsrfHost(host)) {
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

async function readBoundedTextResponse(res, maxBytes) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const text = await res.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new DexmondError(`RESPONSE_TOO_LARGE: Upstream response exceeded ${maxBytes} bytes.`, {
        status: 502,
        code: 'RESPONSE_TOO_LARGE',
      });
    }
    return text;
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch { /* ignore */ }
        throw new DexmondError(`RESPONSE_TOO_LARGE: Upstream response exceeded ${maxBytes} bytes.`, {
          status: 502,
          code: 'RESPONSE_TOO_LARGE',
        });
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    try { reader.releaseLock(); } catch { /* ignore */ }
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

async function fetchTextWithTimeout(url, init = {}, timeoutMs = 30000, maxBytes = DNSSEC_SVG_MAX_BYTES) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, redirect: 'error', signal: controller.signal });
    const text = await readBoundedTextResponse(res, maxBytes);
    return { res, text };
  } catch (err) {
    if (err instanceof DexmondError) throw err;
    if (String(err?.cause?.message || err?.message || '').toLowerCase().includes('redirect')) {
      throw new DexmondError('REDIRECT_BLOCKED: HTTP redirects are forbidden to prevent SSRF and credential leakage.', {
        status: 0,
        code: 'REDIRECT_BLOCKED',
      });
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchJsonWithTimeout(url, init = {}, timeoutMs = 30000, maxBytes = DEFAULT_MAX_JSON_BYTES) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, redirect: 'error', signal: controller.signal });
    const text = await readBoundedTextResponse(res, maxBytes);
    let json = null;
    try {
      json = JSON.parse(text);
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
      json = null;
    }
    return { res, text, json };
  } catch (err) {
    if (err instanceof DexmondError) throw err;
    if (String(err?.cause?.message || err?.message || '').toLowerCase().includes('redirect')) {
      throw new DexmondError('REDIRECT_BLOCKED: HTTP redirects are forbidden to prevent SSRF and credential leakage.', {
        status: 0,
        code: 'REDIRECT_BLOCKED',
      });
    }
    throw err;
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
  const envBase = typeof process !== 'undefined'
    ? (process.env.DEXMOND_UNIFIED_API_BASE || process.env.DEXMOND_UNIFIED_API_URL)
    : '';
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
  const envBase = typeof process !== 'undefined'
    ? (process.env.DEXMOND_UNIFIED_API_BASE || process.env.DEXMOND_UNIFIED_API_URL)
    : '';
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
      || (typeof process !== 'undefined'
        ? (process.env.DEXMOND_UNIFIED_API_BASE || process.env.DEXMOND_UNIFIED_API_URL)
        : '')
      || DEFAULT_UNIFIED_BASE_URL
    );
    this.baseUrl = validateUnifiedBaseUrl(rawBase);
    this.timeoutMs = opts.timeoutMs ?? 30000;
    this.maxRetries = opts.maxRetries ?? 2;

    this.cloudcut = {
      terraformScan: (params, scanOpts = {}) => this.cloudcutTerraformScan(params, scanOpts),
      getScan: (scanId, scanOpts = {}) => this.getCloudcutScan(scanId, scanOpts),
    };

    this.connectors = {
      list: () => this.listConnectors(),
      health: () => this.getConnectorsHealth(),
      describe: (provider) => this.describeConnector(provider),
      listConnections: (reqOpts = {}) => this.listConnectorConnections(reqOpts),
      validate: (provider, params = {}, reqOpts = {}) => this.validateConnector(provider, params, reqOpts),
      execute: (provider, params = {}, reqOpts = {}) => this.executeConnector(provider, params, reqOpts),
      verifyWebhook: (provider, params = {}, reqOpts = {}) => this.verifyConnectorWebhook(provider, params, reqOpts),
    };

    this.dnssec = {
      check: (domain, reqOpts = {}) => this._dnssecCheck(domain, reqOpts),
      portfolio: (domains, reqOpts = {}) => this._dnssecPortfolio(domains, reqOpts),
      benchmark: (cohortId) => this._dnssecBenchmark(cohortId),
      badge: (domain, reqOpts = {}) => this._dnssecBadge(domain, reqOpts),
      listMonitors: (reqOpts = {}) => this._dnssecListMonitors(reqOpts),
      addMonitor: (domain, reqOpts = {}) => this._dnssecAddMonitor(domain, reqOpts),
      removeMonitor: (domain, reqOpts = {}) => this._dnssecRemoveMonitor(domain, reqOpts),
      submitDispute: (payload, reqOpts = {}) => this._dnssecSubmitDispute(payload, reqOpts),
    };
  }

  async _dnssecCheck(domain, opts = {}) {
    const cleanDomain = validateDnssecDomain(domain);
    const hasRrtype = opts.rrtype !== undefined && opts.rrtype !== null && opts.rrtype !== '';
    const rrtype = hasRrtype ? validateDnssecRrtype(opts.rrtype) : undefined;
    const forcePost = opts.method === 'POST'
      || Boolean(rrtype)
      || opts.signReceipt === true
      || opts.dryRun === true;
    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    if (opts.idempotencyKey) {
      headers['Idempotency-Key'] = validateHeaderString(opts.idempotencyKey, 'Idempotency-Key');
    }
    if (forcePost || opts.authenticated === true) {
      if (forcePost) {
        const body = { domain: cleanDomain };
        if (rrtype) body.rrtype = rrtype;
        if (opts.signReceipt === true) body.sign_receipt = true;
        if (opts.dryRun === true) body.dry_run = true;
        if (this.apiKey || opts.authenticated === true) {
          return this._fetchJson(this._resolveUrl('/v1/dnssec/check'), {
            method: 'POST',
            headers,
            body: JSON.stringify(body),
          });
        }
        return this._publicPostJson('/v1/dnssec/check', body, { headers });
      }
      return this._fetchJson(this._resolveUrl(`/v1/dnssec/check?domain=${encodeURIComponent(cleanDomain)}`), {
        method: 'GET',
        headers,
      });
    }
    const path = `/v1/dnssec/check?domain=${encodeURIComponent(cleanDomain)}`;
    if (this.apiKey) {
      return this._fetchJson(this._resolveUrl(path), { method: 'GET', headers });
    }
    return this._publicGet(path);
  }

  async _dnssecPortfolio(domains, opts = {}) {
    if (!Array.isArray(domains) || domains.length === 0 || domains.length > DNSSEC_MAX_PORTFOLIO_DOMAINS) {
      throw new DexmondError(
        `DNSSEC portfolio requires between 1 and ${DNSSEC_MAX_PORTFOLIO_DOMAINS} domains.`,
        { status: 400, code: 'INVALID_PORTFOLIO_DOMAINS' }
      );
    }
    const cleanedDomains = domains.map((d) => validateDnssecDomain(d));
    const body = { domains: cleanedDomains };
    if (opts.signReceipt === true) body.sign_receipt = true;
    if (opts.dryRun === true) body.dry_run = true;
    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    if (opts.idempotencyKey) {
      headers['Idempotency-Key'] = validateHeaderString(opts.idempotencyKey, 'Idempotency-Key');
    }
    return this._fetchJson(this._resolveUrl('/v1/dnssec/portfolio'), {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
    });
  }

  async _dnssecBenchmark(cohortId) {
    let path = '/v1/dnssec/benchmark';
    if (cohortId !== undefined && cohortId !== null && cohortId !== '') {
      const cohort = validateDnssecCohort(cohortId);
      path = `/v1/dnssec/benchmark?cohort=${encodeURIComponent(cohort)}`;
    }
    return this._publicGet(path);
  }

  async _dnssecBadge(domain, opts = {}) {
    const cleanDomain = validateDnssecDomain(domain);
    const rawFormat = opts.format === undefined ? 'json' : opts.format;
    if (typeof rawFormat !== 'string') {
      throw new DexmondError('Invalid DNSSEC badge format: must be a string (svg, shields, or json).', {
        status: 400,
        code: 'INVALID_BADGE_FORMAT',
      });
    }
    const fmt = rawFormat.trim().toLowerCase();
    if (!DNSSEC_BADGE_FORMATS.has(fmt)) {
      throw new DexmondError(
        `Invalid DNSSEC badge format "${redactErrorText(opts.format)}". Allowed: svg, shields, json.`,
        { status: 400, code: 'INVALID_BADGE_FORMAT' }
      );
    }
    const params = { domain: cleanDomain, format: fmt };
    const showDomainRaw = opts.showDomain !== undefined ? opts.showDomain : opts.show_domain;
    if (showDomainRaw !== undefined && showDomainRaw !== null) {
      if (showDomainRaw === true || showDomainRaw === 1 || showDomainRaw === '1' || showDomainRaw === 'true') {
        params.show_domain = '1';
      } else if (showDomainRaw === false || showDomainRaw === 0 || showDomainRaw === '0' || showDomainRaw === 'false') {
        params.show_domain = '0';
      } else {
        throw new DexmondError('Invalid show_domain flag: expected boolean or 0/1.', {
          status: 400,
          code: 'INVALID_PARAMS',
        });
      }
    }
    const path = `/v1/dnssec/badge${buildQuery(params)}`;
    if (fmt === 'svg') {
      return this._publicGetText(path, { accept: 'image/svg+xml', maxBytes: DNSSEC_SVG_MAX_BYTES });
    }
    return this._publicGet(path);
  }

  async _dnssecListMonitors(opts = {}) {
    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    return this._fetchJson(this._resolveUrl('/v1/dnssec/monitors'), {
      method: 'GET',
      headers,
    });
  }

  async _dnssecAddMonitor(domain, opts = {}) {
    const cleanDomain = validateDnssecDomain(domain);
    const body = { domain: cleanDomain };
    const emailRaw = opts.alertEmail !== undefined ? opts.alertEmail : opts.alert_email;
    if (emailRaw !== undefined && emailRaw !== null && emailRaw !== '') {
      body.alert_email = validateDnssecAlertEmail(emailRaw);
    }
    const webhookRaw = opts.webhookUrl !== undefined ? opts.webhookUrl : opts.webhook_url;
    if (webhookRaw !== undefined && webhookRaw !== null && webhookRaw !== '') {
      body.webhook_url = validateDnssecWebhookUrl(webhookRaw);
    }
    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    if (opts.idempotencyKey) {
      headers['Idempotency-Key'] = validateHeaderString(opts.idempotencyKey, 'Idempotency-Key');
    }
    return this._fetchJson(this._resolveUrl('/v1/dnssec/monitors'), {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
    });
  }

  async _dnssecRemoveMonitor(domain, opts = {}) {
    const cleanDomain = validateDnssecDomain(domain);
    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    return this._fetchJson(this._resolveUrl(`/v1/dnssec/monitors?domain=${encodeURIComponent(cleanDomain)}`), {
      method: 'DELETE',
      headers,
    });
  }

  async _dnssecSubmitDispute(payload, opts = {}) {
    if (!isPlainObject(payload)) {
      throw new DexmondError('DNSSEC dispute payload must be a plain object.', {
        status: 400,
        code: 'INVALID_PARAMS',
      });
    }
    assertNoStaticServiceAccountOrEmbeddedCreds(payload);
    const body = { ...payload };
    body.domain = validateDnssecDomain(payload.domain);
    if (payload.contact_email !== undefined && payload.contact_email !== null && payload.contact_email !== '') {
      body.contact_email = validateDnssecAlertEmail(payload.contact_email);
    }
    if (payload.evidence_url !== undefined && payload.evidence_url !== null && payload.evidence_url !== '') {
      body.evidence_url = validateDnssecWebhookUrl(payload.evidence_url);
    }
    if (opts.signReceipt === true) body.sign_receipt = true;
    if (opts.dryRun === true) body.dry_run = true;
    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    if (opts.idempotencyKey) {
      headers['Idempotency-Key'] = validateHeaderString(opts.idempotencyKey, 'Idempotency-Key');
    }
    if (this.apiKey) {
      return this._fetchJson(this._resolveUrl('/v1/dnssec/dispute'), {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
      });
    }
    return this._publicPostJson('/v1/dnssec/dispute', body, { headers });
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
    return this._publicGet(`/v1/mcp/scorecard?token=${encodeURIComponent(token)}`, { allowScorecardToken: true });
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

  /**
   * I-10: Elysium Orbital Lifetime Estimate (SGP4) via Unified API (`POST /v1/execute`, `service_id: "I-10"`).
   * Accepts a 69-char two-line element pair (`line1`, `line2`) and/or `norad_id` (1..99999) plus optional `duration_days` (1..30).
   */
  async estimateOrbitalLifetime(params, opts = {}) {
    const cleaned = validateOrbitalLifetimeParams(params);
    return this.execute('I-10', cleaned, opts);
  }

  /**
   * Public discovery catalog of all supported Third-Party Enterprise Connectors (`GET /v1/connectors`).
   */
  async listConnectors() {
    return this._publicGet('/v1/connectors');
  }

  /**
   * Public SRE health & circuit-breaker status for Third-Party Connectors (`GET /v1/connectors/health`).
   */
  async getConnectorsHealth() {
    return this._publicGet('/v1/connectors/health');
  }

  /**
   * Public capability & operation contract for a single connector provider (`GET /v1/connectors/:provider`).
   */
  async describeConnector(provider) {
    const slug = validateConnectorProvider(provider);
    return this._publicGet(`/v1/connectors/${encodeURIComponent(slug)}`);
  }

  /**
   * List the authenticated tenant's encrypted third-party connector connections (`GET /v1/connectors/connections`).
   */
  async listConnectorConnections(opts = {}) {
    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    return this._fetchJson(this._resolveUrl('/v1/connectors/connections'), {
      method: 'GET',
      headers,
    });
  }

  /**
   * I-31: Validate customer-owned BYOK/OAuth2 credentials for a third-party connector (`POST /v1/connectors/:provider/validate`).
   * Credentials are sent strictly in the `X-Connector-Credentials` HTTP header (never in URL or body) and omitted on `dryRun`.
   */
  async validateConnector(provider, params = {}, opts = {}) {
    const slug = validateConnectorProvider(provider);
    if (!isPlainObject(params)) {
      throw new DexmondError('Connector validate params must be a plain object.', {
        status: 400,
        code: 'INVALID_PARAMS',
      });
    }
    assertNoStaticServiceAccountOrEmbeddedCreds(params);
    const body = {};
    if (params.connection_id !== undefined) body.connection_id = String(params.connection_id);
    if (params.params !== undefined) {
      if (!isPlainObject(params.params)) {
        throw new DexmondError('params.params must be a plain object.', { status: 400, code: 'INVALID_PARAMS' });
      }
      body.params = params.params;
    }
    if (opts.dryRun === true || params.dry_run === true) body.dry_run = true;
    if (opts.signReceipt === true || params.sign_receipt === true) body.sign_receipt = true;

    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    headers['Idempotency-Key'] = opts.idempotencyKey
      ? validateHeaderString(opts.idempotencyKey, 'Idempotency-Key')
      : ('dxconn-' + crypto.randomBytes(12).toString('hex'));
    if (!body.dry_run && opts.connectorCredentials !== undefined && opts.connectorCredentials !== null) {
      const encoded = encodeConnectorCredentialsHeader(opts.connectorCredentials);
      if (encoded) headers['X-Connector-Credentials'] = encoded;
    }
    return this._fetchJson(this._resolveUrl(`/v1/connectors/${encodeURIComponent(slug)}/validate`), {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
    });
  }

  /**
   * I-31: Execute an action on a customer-BYOK third-party enterprise connector (`POST /v1/connectors/:provider/execute`).
   * Credentials are sent strictly via `X-Connector-Credentials` header (or tenant `connection_id`); destructive actions require `opts.confirmAction: true`.
   */
  async executeConnector(provider, params = {}, opts = {}) {
    const slug = validateConnectorProvider(provider);
    if (!isPlainObject(params)) {
      throw new DexmondError('Connector execute params must be a plain object.', {
        status: 400,
        code: 'INVALID_PARAMS',
      });
    }
    assertNoStaticServiceAccountOrEmbeddedCreds(params);
    const action = typeof params.action === 'string' ? params.action.trim() : '';
    if (!action || CONTROL_CHAR_RE.test(action)) {
      throw new DexmondError('Connector execute requires a non-empty string action.', {
        status: 400,
        code: 'INVALID_PARAMS',
      });
    }
    const body = { action };
    if (params.connection_id !== undefined) body.connection_id = String(params.connection_id);
    if (params.params !== undefined) {
      if (!isPlainObject(params.params)) {
        throw new DexmondError('params.params must be a plain object.', { status: 400, code: 'INVALID_PARAMS' });
      }
      body.params = params.params;
    }
    if (opts.dryRun === true || params.dry_run === true) body.dry_run = true;
    if (opts.signReceipt === true || params.sign_receipt === true) body.sign_receipt = true;

    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    headers['Idempotency-Key'] = opts.idempotencyKey
      ? validateHeaderString(opts.idempotencyKey, 'Idempotency-Key')
      : ('dxconn-' + crypto.randomBytes(12).toString('hex'));
    if (!body.dry_run && opts.connectorCredentials !== undefined && opts.connectorCredentials !== null) {
      const encoded = encodeConnectorCredentialsHeader(opts.connectorCredentials);
      if (encoded) headers['X-Connector-Credentials'] = encoded;
    }
    if (opts.confirmAction === true) {
      headers['X-Dexmond-Confirm-Action'] = 'true';
    }
    if (opts.confirmCall) {
      headers['X-Dexmond-Confirm-Call'] = validateHeaderString(opts.confirmCall, 'X-Dexmond-Confirm-Call');
    }
    return this._fetchJson(this._resolveUrl(`/v1/connectors/${encodeURIComponent(slug)}/execute`), {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
    });
  }

  /**
   * I-32: Timing-safe webhook signature & replay-window verification (`POST /v1/connectors/:provider/webhooks/verify`).
   * Supplies the webhook signing secret strictly via the `X-Webhook-Secret` HTTP header (never in URL or body) and rejects caller-supplied `now_sec`.
   */
  async verifyConnectorWebhook(provider, params = {}, opts = {}) {
    const slug = validateConnectorProvider(provider);
    if (!isPlainObject(params)) {
      throw new DexmondError('Connector webhook verify params must be a plain object.', {
        status: 400,
        code: 'INVALID_PARAMS',
      });
    }
    assertNoStaticServiceAccountOrEmbeddedCreds(params);
    if (Object.prototype.hasOwnProperty.call(params, 'now_sec')) {
      throw new DexmondError('Caller-supplied now_sec is forbidden on I-32 webhook verification (replay-window protection).', {
        status: 400,
        code: 'FORBIDDEN_REPLAY_PARAM',
      });
    }
    if (!isPlainObject(params.headers)) {
      throw new DexmondError('Connector webhook verify requires a plain headers object.', {
        status: 400,
        code: 'INVALID_PARAMS',
      });
    }
    const hasRawBody = typeof params.raw_body === 'string';
    const hasPayload = params.payload !== undefined;
    if (!hasRawBody && !hasPayload) {
      throw new DexmondError('Connector webhook verify requires raw_body (string) or payload.', {
        status: 400,
        code: 'INVALID_PARAMS',
      });
    }
    const body = { headers: params.headers };
    if (hasRawBody) body.raw_body = params.raw_body;
    if (hasPayload) body.payload = params.payload;
    if (typeof params.url === 'string' && params.url.trim()) body.url = params.url.trim();
    if (opts.dryRun === true || params.dry_run === true) body.dry_run = true;
    if (opts.signReceipt === true || params.sign_receipt === true) body.sign_receipt = true;

    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    headers['Idempotency-Key'] = opts.idempotencyKey
      ? validateHeaderString(opts.idempotencyKey, 'Idempotency-Key')
      : ('dxwh-' + crypto.randomBytes(12).toString('hex'));
    if (!body.dry_run) {
      if (typeof opts.webhookSecret !== 'string' || !opts.webhookSecret.trim()) {
        throw new DexmondError('webhookSecret option is required (sent strictly via X-Webhook-Secret header) unless dryRun is true.', {
          status: 400,
          code: 'MISSING_WEBHOOK_SECRET',
        });
      }
      headers['X-Webhook-Secret'] = validateHeaderString(opts.webhookSecret, 'X-Webhook-Secret');
    }
    return this._fetchJson(this._resolveUrl(`/v1/connectors/${encodeURIComponent(slug)}/webhooks/verify`), {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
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

  // --- First-Class Google Cloud Ecosystem M4 Connectors (/v1/google/*) ---

  _buildGoogleHeaders(opts = {}, { includeVertexToken = false } = {}) {
    const headers = sanitizeExtraHeaders(opts.extraHeaders);
    for (const key of Object.keys(headers)) {
      if (key.toLowerCase() === 'x-vertex-access-token') {
        if (!includeVertexToken) {
          delete headers[key];
        } else {
          headers[key] = validateVertexAccessToken(headers[key]);
        }
      }
    }
    if (opts.vertexAccessToken !== undefined && opts.vertexAccessToken !== null) {
      // Validate even on dryRun so static SA keys and CRLF are always rejected fail-closed.
      const cleanToken = validateVertexAccessToken(opts.vertexAccessToken);
      if (includeVertexToken) {
        for (const key of Object.keys(headers)) {
          if (key.toLowerCase() === 'x-vertex-access-token') delete headers[key];
        }
        headers['X-Vertex-Access-Token'] = cleanToken;
      }
    }
    if (opts.confirmAction === true) {
      headers['X-Dexmond-Confirm-Action'] = 'true';
    }
    if (opts.idempotencyKey) {
      headers['Idempotency-Key'] = validateHeaderString(opts.idempotencyKey, 'Idempotency-Key');
    }
    return headers;
  }

  /**
   * Public discovery of EU-sovereign Google Vertex AI models (`GET /v1/google/vertex/models`).
   * Works without an API key; enforces strict URL origin pinning.
   */
  async googleVertexModels() {
    return this._publicGet('/v1/google/vertex/models');
  }

  /**
   * EU-sovereign Google Vertex AI generation (`POST /v1/google/vertex/generate`).
   * Security invariants:
   *  - `vertexAccessToken` is forwarded strictly in `X-Vertex-Access-Token` HTTP header (never query/body; omitted on `dryRun`).
   *  - Fails closed client-side on static Service Account JSON keys (`private_key` / `type: "service_account"`),
   *    embedded credentials (`access_token` / `api_key`) in `payload`, or non-EU Vertex locations.
   */
  async googleVertexGenerate(payload, opts = {}) {
    if (!isPlainObject(payload)) {
      throw new DexmondError('googleVertexGenerate requires a JSON object payload.', {
        status: 400,
        code: 'INVALID_PAYLOAD',
      });
    }
    assertNoStaticServiceAccountOrEmbeddedCreds(payload);
    // Reject conflicting dual alias keys fail-closed (canonical: gcp_project_id / region; aliases: project_id / location).
    if (payload.gcp_project_id !== undefined && payload.project_id !== undefined) {
      throw new DexmondError('Conflicting project fields: pass either "gcp_project_id" or "project_id", not both.', {
        status: 400,
        code: 'CONFLICTING_PAYLOAD_FIELDS',
      });
    }
    const regionAliasesPresent = [payload.region, payload.location, payload.vertex_location].filter((v) => v !== undefined);
    if (regionAliasesPresent.length > 1) {
      throw new DexmondError('Conflicting location fields: pass only one of "region", "location", or "vertex_location".', {
        status: 400,
        code: 'CONFLICTING_PAYLOAD_FIELDS',
      });
    }
    if (opts?.location !== undefined && regionAliasesPresent.length === 1 && opts.location !== regionAliasesPresent[0]) {
      throw new DexmondError('Conflicting location option: opts.location disagrees with payload location/region.', {
        status: 400,
        code: 'CONFLICTING_PAYLOAD_FIELDS',
      });
    }
    if (payload.location !== undefined) validateGoogleVertexLocation(payload.location, 'location');
    if (payload.region !== undefined) validateGoogleVertexLocation(payload.region, 'region');
    if (payload.vertex_location !== undefined) validateGoogleVertexLocation(payload.vertex_location, 'vertex_location');
    if (opts?.location !== undefined) validateGoogleVertexLocation(opts.location, 'location');
    if (payload.gcp_project_id !== undefined) validateSafeIdentifier(payload.gcp_project_id, 'gcp_project_id');
    if (payload.quota_project_id !== undefined) validateSafeIdentifier(payload.quota_project_id, 'quota_project_id');
    if (payload.project_id !== undefined) validateSafeIdentifier(payload.project_id, 'project_id');
    if (payload.model !== undefined) validateSafeIdentifier(payload.model, 'model');

    const headers = this._buildGoogleHeaders(opts, { includeVertexToken: opts?.dryRun !== true });
    const bodyObj = { ...payload };
    if (opts?.signReceipt === true) bodyObj.sign_receipt = true;
    if (opts?.dryRun === true) bodyObj.dry_run = true;

    const url = this._resolveUrl('/v1/google/vertex/generate');
    return this._fetchJson(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(bodyObj),
    });
  }

  /**
   * Validate a Google ADK Agent Card, `tool_call`, or `a2a_envelope` payload (`POST /v1/google/adk/validate`).
   * Contract: `{ mode: 'agent_card' | 'tool_call' | 'a2a_envelope', payload, policy? }`.
   */
  async googleAdkValidate(payload, opts = {}) {
    if (!isPlainObject(payload)) {
      throw new DexmondError('googleAdkValidate requires a JSON object payload: { mode, payload, policy? }.', {
        status: 400,
        code: 'INVALID_PAYLOAD',
      });
    }
    assertNoStaticServiceAccountOrEmbeddedCreds(payload);
    if (typeof payload.mode !== 'string' || !VALID_GOOGLE_ADK_MODES.has(payload.mode)) {
      throw new DexmondError(
        `Invalid ADK validation mode "${String(payload.mode)}". Expected "agent_card", "tool_call", or "a2a_envelope".`,
        { status: 400, code: 'INVALID_ADK_MODE' }
      );
    }
    if (!isPlainObject(payload.payload)) {
      throw new DexmondError('googleAdkValidate requires payload.payload to be a JSON object.', {
        status: 400,
        code: 'INVALID_PAYLOAD',
      });
    }
    if (payload.policy !== undefined && !isPlainObject(payload.policy)) {
      throw new DexmondError('googleAdkValidate policy must be a JSON object when provided.', {
        status: 400,
        code: 'INVALID_PAYLOAD',
      });
    }
    const headers = this._buildGoogleHeaders(opts, { includeVertexToken: false });
    const bodyObj = { ...payload };
    if (opts?.signReceipt === true) bodyObj.sign_receipt = true;
    if (opts?.dryRun === true) bodyObj.dry_run = true;

    const url = this._resolveUrl('/v1/google/adk/validate');
    return this._fetchJson(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(bodyObj),
    });
  }

  /**
   * Export Dexmond findings into Google Cloud Security Command Center (SCC) v2 format (`POST /v1/google/exports/scc`).
   */
  async googleSccExport(payload, opts = {}) {
    if (!isPlainObject(payload)) {
      throw new DexmondError('googleSccExport requires a JSON object payload.', {
        status: 400,
        code: 'INVALID_PAYLOAD',
      });
    }
    assertNoStaticServiceAccountOrEmbeddedCreds(payload);
    const headers = this._buildGoogleHeaders(opts, { includeVertexToken: false });
    const bodyObj = { ...payload };
    if (opts?.signReceipt === true) bodyObj.sign_receipt = true;
    if (opts?.dryRun === true) bodyObj.dry_run = true;

    const url = this._resolveUrl('/v1/google/exports/scc');
    return this._fetchJson(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(bodyObj),
    });
  }

  /**
   * Format Dexmond proof receipts / audit records into Google BigQuery audit rows (`POST /v1/google/exports/bigquery-audit`).
   */
  async googleBigQueryAuditFormat(payload, opts = {}) {
    if (!isPlainObject(payload)) {
      throw new DexmondError('googleBigQueryAuditFormat requires a JSON object payload.', {
        status: 400,
        code: 'INVALID_PAYLOAD',
      });
    }
    assertNoStaticServiceAccountOrEmbeddedCreds(payload);
    const headers = this._buildGoogleHeaders(opts, { includeVertexToken: false });
    const bodyObj = { ...payload };
    if (opts?.signReceipt === true) bodyObj.sign_receipt = true;
    if (opts?.dryRun === true) bodyObj.dry_run = true;

    const url = this._resolveUrl('/v1/google/exports/bigquery-audit');
    return this._fetchJson(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(bodyObj),
    });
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
  async mcpInitialize(clientInfo = { name: '@dexmond/sdk', version: '3.11.0' }, protocolVersion = '2025-06-18') {
    return this.mcpRequest('initialize', { protocolVersion, capabilities: {}, clientInfo }, { requireAuth: false, protocolVersion });
  }

  /** List all annotated MCP tools exposed by `POST /mcp` (works without an API key). */
  async mcpListTools() {
    const res = await this.mcpRequest('tools/list', {}, { requireAuth: false });
    return Array.isArray(res?.tools) ? res.tools : [];
  }

  /**
   * Call a tool via Streamable-HTTP `POST /mcp`. Throws `DexmondError` when `isError` is true.
   * Free public discovery tools (`dexmond_discover_modules`, `dexmond_google_vertex_models`) can be called without an API key.
   */
  async mcpCallTool(name, args = {}, { signReceipt = false } = {}) {
    const requireAuth = !PUBLIC_MCP_TOOLS.has(name);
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

  _resolveUrl(path, opts) {
    return resolvePinnedUrl(this.baseUrl, path, opts);
  }

  async _publicGet(path, opts) {
    const pinnedUrl = this._resolveUrl(path, opts);
    const { res, json, text } = await fetchJsonWithTimeout(
      pinnedUrl,
      { method: 'GET', headers: { Accept: 'application/json' } },
      this.timeoutMs
    );
    if (!res.ok) {
      const secrets = collectHeaderSecrets({}, this.apiKey);
      throw new DexmondError(redactErrorText(json?.message || json?.error || `Dexmond Unified API HTTP ${res.status}`, secrets), {
        status: res.status,
        code: json?.error || `http_${res.status}`,
        payload: redactErrorPayload(json || text, secrets),
      });
    }
    return json;
  }

  async _publicGetText(path, { accept = 'image/svg+xml', maxBytes = DNSSEC_SVG_MAX_BYTES } = {}) {
    const pinnedUrl = this._resolveUrl(path);
    const { res, text } = await fetchTextWithTimeout(
      pinnedUrl,
      { method: 'GET', headers: { Accept: accept } },
      this.timeoutMs,
      maxBytes
    );
    if (!res.ok) {
      const secrets = collectHeaderSecrets({}, this.apiKey);
      let json = null;
      try { json = JSON.parse(text); } catch { json = null; }
      const rawMsg = json?.message || json?.error || `Dexmond Unified API HTTP ${res.status}`;
      throw new DexmondError(redactErrorText(scrubSecretValue(rawMsg, this.apiKey), secrets), {
        status: res.status,
        code: json?.error || `http_${res.status}`,
        payload: redactErrorPayload(scrubSecretValue(json || text, this.apiKey), secrets),
      });
    }
    return text;
  }

  async _publicPostJson(path, body, { headers: extraHeaders = {} } = {}) {
    const pinnedUrl = this._resolveUrl(path);
    const reqHeaders = {
      ...sanitizeExtraHeaders(extraHeaders),
      'Content-Type': 'application/json',
      Accept: 'application/json',
    };
    const secrets = collectHeaderSecrets(reqHeaders, this.apiKey);
    const { res, json, text } = await fetchJsonWithTimeout(
      pinnedUrl,
      { method: 'POST', headers: reqHeaders, body: JSON.stringify(body) },
      this.timeoutMs
    );
    if (!res.ok || (json && json.ok === false)) {
      const rawMsg = json?.message || json?.error || `Dexmond Unified API HTTP ${res.status}`;
      throw new DexmondError(redactErrorText(scrubSecretValue(rawMsg, this.apiKey), secrets), {
        status: res.status,
        code: json?.error || `http_${res.status}`,
        payload: redactErrorPayload(scrubSecretValue(json || text, this.apiKey), secrets),
      });
    }
    return json;
  }

  async _fetchJson(url, init = {}) {
    const base = _parseValidatedBaseUrl(this.baseUrl, 'baseUrl');
    let parsedUrl;
    try {
      parsedUrl = new URL(url);
    } catch {
      throw new DexmondError('Invalid request URL.', { status: 400, code: 'INVALID_PATH' });
    }
    if (parsedUrl.origin !== base.origin || parsedUrl.protocol !== base.protocol || parsedUrl.username || parsedUrl.password || parsedUrl.hash) {
      throw new DexmondError('SSRF_BLOCKED: Request URL origin mismatch rejected.', {
        status: 400,
        code: 'SSRF_BLOCKED',
      });
    }
    if (!this.apiKey) {
      throw new DexmondError('Missing Dexmond API key. Set DEXMOND_API_KEY or pass { apiKey }.', {
        status: 401,
        code: 'missing_api_key',
      });
    }
    const methodUpper = String(init.method || 'GET').toUpperCase();
    const sanitizedInitHeaders = sanitizeExtraHeaders(init.headers);
    const headers = {
      ...sanitizedInitHeaders,
      ...(methodUpper === 'DELETE' && init.body === undefined ? {} : { 'Content-Type': 'application/json' }),
      'X-Dexmond-Key': this.apiKey,
      'X-API-Key': this.apiKey,
    };
    if (methodUpper === 'DELETE' && init.body === undefined) {
      for (const key of Object.keys(headers)) {
        if (key.toLowerCase() === 'content-type') delete headers[key];
      }
    }
    const headerSecrets = collectHeaderSecrets(headers, this.apiKey);

    let lastErr = null;
    for (let attempt = 0; attempt <= this.maxRetries; attempt += 1) {
      try {
        const { res, json, text } = await fetchJsonWithTimeout(url, { ...init, headers }, this.timeoutMs);
        if ((res.status === 429 || res.status === 503) && attempt < this.maxRetries) {
          const rawRetry = Number(json?.retry_after);
          const waitSec = Math.min(5, Number.isFinite(rawRetry) && rawRetry > 0 ? rawRetry : (attempt + 1));
          await new Promise((r) => setTimeout(r, waitSec * 1000));
          continue;
        }
        if (!res.ok || (json && json.ok === false)) {
          const rawMsg = json?.message || json?.error || `Dexmond Unified API HTTP ${res.status}`;
          const safeMsg = redactErrorText(scrubSecretValue(rawMsg, this.apiKey), headerSecrets);
          const safePayload = redactErrorPayload(scrubSecretValue(json || text, this.apiKey), headerSecrets);
          throw new DexmondError(safeMsg, {
            status: res.status,
            code: json?.error || `http_${res.status}`,
            payload: safePayload,
          });
        }
        return json;
      } catch (err) {
        if (err instanceof DexmondError) {
          lastErr = err;
          if (err.code === 'REDIRECT_BLOCKED' || (err.status !== 429 && err.status !== 503)) throw err;
        } else {
          const safeMsg = redactErrorText(scrubSecretValue(err?.message || String(err), this.apiKey), headerSecrets);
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

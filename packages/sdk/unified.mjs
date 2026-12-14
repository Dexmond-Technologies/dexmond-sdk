/**
 * @dexmond/sdk/unified — First-Class Client & Discovery Helpers for Dexmond Unified Commercial API v1.4
 *
 * Supports:
 *   - GET  /v1/modules (and backward-compatible /api/v1/modules.php via discoverModules)
 *   - GET  /v1/tools?format=openai|claude|gemini|mcp (fetchTools)
 *   - GET  /v1/billing/economics (getBillingEconomics)
 *   - POST /v1/execute, POST /v1/jobs, GET /v1/jobs/:id, POST /v1/execute/pipeline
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

async function fetchJsonWithTimeout(url, init = {}, timeoutMs = 30000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, signal: controller.signal });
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
    this.baseUrl = (
      opts.baseUrl
      || (typeof process !== 'undefined' ? process.env.DEXMOND_UNIFIED_API_BASE : '')
      || DEFAULT_UNIFIED_BASE_URL
    ).replace(/\/+$/, '');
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

  async execute(serviceId, params = {}, opts = {}) {
    const idemKey = opts.idempotencyKey || ('dxu-' + crypto.randomBytes(12).toString('hex'));
    const payload = {
      service_id: serviceId,
      params: params || {},
    };
    if (opts.signReceipt === true) payload.sign_receipt = true;
    if (opts.dryRun === true) payload.dry_run = true;
    if (opts.async === true) payload.async = true;

    return this._fetchJson(`${this.baseUrl}/v1/execute`, {
      method: 'POST',
      headers: { 'Idempotency-Key': idemKey },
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
  async mcpInitialize(clientInfo = { name: '@dexmond/sdk', version: '3.7.0' }, protocolVersion = '2025-06-18') {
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
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
    let res;
    try {
      res = await fetch(`${this.baseUrl}/v1/shield/chat/completions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'text/event-stream',
          'X-Dexmond-Key': this.apiKey,
          'X-API-Key': this.apiKey,
          ...(providerKey ? { 'X-Provider-Key': String(providerKey) } : {}),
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
      throw new DexmondError(json?.message || json?.error || `Dexmond Shield Stream HTTP ${res.status}`, {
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
      'Content-Type': 'application/json',
      'X-Dexmond-Key': this.apiKey,
      'X-API-Key': this.apiKey,
      ...(init.headers || {}),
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
          throw new DexmondError(json?.message || json?.error || `Dexmond Unified API HTTP ${res.status}`, {
            status: res.status,
            code: json?.error || `http_${res.status}`,
            payload: json || text,
          });
        }
        return json;
      } catch (err) {
        lastErr = err;
        if (err instanceof DexmondError && err.status !== 429 && err.status !== 503) throw err;
        if (attempt >= this.maxRetries) throw err;
      }
    }
    throw lastErr;
  }
}

export default DexmondUnifiedClient;

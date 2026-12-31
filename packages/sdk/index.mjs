/**
 * @dexmond/sdk v3.5.0 — Official Zero-Dependency JS/TS Client for Dexmond Commercial & Unified API v1.4 Platform
 */
import crypto from 'node:crypto';
import { DexmondError } from './errors.mjs';
import {
  DEFAULT_UNIFIED_BASE_URL,
  DexmondUnifiedClient,
  discoverModules,
  fetchTools,
  getBillingEconomics,
} from './unified.mjs';

export { DexmondError };

export class DexmondClient {
  /**
   * @param {object} [opts]
   * @param {string} [opts.apiKey]     dx_live_... key (defaults to process.env.DEXMOND_API_KEY)
   * @param {string} [opts.baseUrl]    Base site URL (defaults to https://dexmond.com)
   * @param {number} [opts.timeoutMs]  Request timeout in ms (default 30000)
   * @param {number} [opts.maxRetries] Retries on 429/503 with same Idempotency-Key (default 2)
   */
  constructor(opts = {}) {
    this.apiKey = opts.apiKey ?? (typeof process !== 'undefined' ? process.env.DEXMOND_API_KEY || '' : '');
    this.baseUrl = (opts.baseUrl || (typeof process !== 'undefined' ? process.env.DEXMOND_API_BASE : '') || 'https://dexmond.com').replace(/\/+$/, '');
    this.unifiedBaseUrl = (
      opts.unifiedBaseUrl
      || (typeof process !== 'undefined'
        ? (process.env.DEXMOND_UNIFIED_API_BASE || process.env.DEXMOND_UNIFIED_API_URL)
        : '')
      || DEFAULT_UNIFIED_BASE_URL
    ).replace(/\/+$/, '');
    this.timeoutMs = opts.timeoutMs ?? 30000;
    this.maxRetries = opts.maxRetries ?? 2;

    this.shield = {
      dlpScan: (text, extra = {}) => this.call('shield', 'dlp_scan', { text, ...extra }),
      dlpBatch: (items, extra = {}) => this.call('shield', 'dlp_batch', { items, ...extra }, { units: Math.max(1, Math.min(50, items.length)) }),
      promptGuard: (text) => this.call('shield', 'prompt_guard', { text }),
      mcpAudit: (manifestOrTools) => this.call('shield', 'mcp_audit', typeof manifestOrTools === 'string' ? { json: manifestOrTools } : (Array.isArray(manifestOrTools) ? { tools: manifestOrTools } : manifestOrTools)),
      artifactInspect: (input) => this.call('shield', 'artifact_inspect', input),
      domainAudit: (domain) => this.call('shield', 'domain_audit', { domain }),
    };

    this.cyphernight = {
      encrypt: (input) => this.call('cyphernight', 'encrypt', input),
      decrypt: (input) => this.call('cyphernight', 'decrypt', input),
      sign: (input) => this.call('cyphernight', 'sign', input),
      verify: (input) => this.call('cyphernight', 'verify', input),
      archiveInspect: (content_base64, extra = {}) => this.call('cyphernight', 'archive_inspect', { content_base64, ...extra }),
      stegoDetect: (content_base64) => this.call('cyphernight', 'stego_detect', { content_base64 }),
    };

    this.mie = {
      scanStatic: (input) => this.call('mie', 'scan_static', input),
      hashReputation: (hash) => this.call('mie', 'hash_reputation', { hash }),
      hashBatch: (hashes) => this.call('mie', 'hash_batch', { hashes }, { units: Math.max(1, Math.ceil(Math.min(100, hashes.length) / 10)) }),
      deepScan: (input) => this.call('mie', 'deep_scan', input),
    };

    this.prolab = {
      apkInspect: (content_base64) => this.call('prolab', 'apk_inspect', { content_base64 }),
    };

    this.sqlalpha = {
      generate: (input) => this.call('sqlalpha', 'generate', input),
      audit: (sql) => this.call('sqlalpha', 'audit', { sql }),
    };

    this.elysium = {
      decayForecast: (input) => this.call('elysium', 'decay_forecast', input),
      orbitalLifetime: (params, opts = {}) => this.estimateOrbitalLifetime(params, opts),
    };

    this.cloudcut = {
      terraformScan: (params, opts = {}) => this.cloudcutTerraformScan(params, opts),
      getScan: (scanId, opts = {}) => this.getCloudcutScan(scanId, opts),
    };

    this.connectors = {
      list: (opts = {}) => this.listConnectors(opts),
      health: (opts = {}) => this.getConnectorsHealth(opts),
      describe: (provider, opts = {}) => this.describeConnector(provider, opts),
      listConnections: (opts = {}) => this.listConnectorConnections(opts),
      validate: (provider, params = {}, opts = {}) => this.validateConnector(provider, params, opts),
      execute: (provider, params = {}, opts = {}) => this.executeConnector(provider, params, opts),
      verifyWebhook: (provider, params = {}, opts = {}) => this.verifyConnectorWebhook(provider, params, opts),
    };

    this.dnssec = {
      check: (domain, reqOpts = {}) => this.unified(reqOpts).dnssec.check(domain, reqOpts),
      portfolio: (domains, reqOpts = {}) => this.unified(reqOpts).dnssec.portfolio(domains, reqOpts),
      benchmark: (cohortId, reqOpts = {}) => this.unified(reqOpts).dnssec.benchmark(cohortId),
      badge: (domain, reqOpts = {}) => this.unified(reqOpts).dnssec.badge(domain, reqOpts),
      listMonitors: (reqOpts = {}) => this.unified(reqOpts).dnssec.listMonitors(reqOpts),
      addMonitor: (domain, reqOpts = {}) => this.unified(reqOpts).dnssec.addMonitor(domain, reqOpts),
      removeMonitor: (domain, reqOpts = {}) => this.unified(reqOpts).dnssec.removeMonitor(domain, reqOpts),
      submitDispute: (payload, reqOpts = {}) => this.unified(reqOpts).dnssec.submitDispute(payload, reqOpts),
    };

    this.law = {
      gdprScreen: (text) => this.call('law', 'gdpr_screen', { text }),
    };

    this.sentinel = {
      policyCompile: (input) => this.call('sentinel', 'policy_compile', input),
    };

    // Public Model-Agnostic Module Discovery (/api/v1/modules.php — works with or without API key)
    this.modules = {
      list: async (filters = {}) => {
        const qs = new URLSearchParams();
        if (filters.module) qs.set('module', String(filters.module));
        if (filters.category) qs.set('category', String(filters.category));
        if (filters.access_class) qs.set('access_class', String(filters.access_class));
        const suffix = qs.toString() ? `?${qs.toString()}` : '';
        const res = await fetch(`${this.baseUrl}/api/v1/modules.php${suffix}`, { headers: { Accept: 'application/json' } });
        const json = await res.json();
        if (!res.ok || json.ok === false) throw new DexmondError(json?.error || `HTTP ${res.status}`, { status: res.status });
        return json;
      },
      get: async (moduleId) => {
        const data = await this.modules.list({ module: moduleId });
        return (data.modules || [])[0] || null;
      },
    };

    // STRICTLY ANALYSIS-ONLY (no trade execution, not financial advice)
    this.intellidex = {
      analyze: (input) => this.call('intellidex', 'analyze', input),
    };
    this.polyclaw = {
      analyze: (input) => this.call('polyclaw', 'analyze', input),
    };

    this.intel = {
      orbital: (input = {}) => this.call('intel', 'orbital', input),
      globalRisk: (input = {}) => this.call('intel', 'global_risk', input),
    };

    this.ai = {
      shieldedComplete: (input) => this.call('ai', 'shielded_complete', input),
      extractStructured: (input) => this.call('ai', 'extract_structured', input),
      securityReview: (input) => this.call('ai', 'security_review', input),
    };

    this.r3d = {
      verifyDomain: (domain, action = 'challenge') => this.call('r3d', 'verify_domain', { domain, action }),
      authorizedAssessment: (domain, profile = 'passive_headers_tls', extra = {}) =>
        this.call('r3d', 'authorized_assessment', { domain, profile, ...extra }),
    };

    this.roisin = {
      enrichCompany: (input) => this.call('roisin', 'enrich_company', input),
      triageInbox: (input) => this.call('roisin', 'triage_inbox', input),
    };

    this.orchestrator = {
      runWorkflow: (input) => this.call('orchestrator', 'run_workflow', input),
    };

    this.sandbox = {
      exec: (input, units = 1) => this.call('sandbox', 'exec', input, { units }),
    };

    this.sim = {
      run: (simulator, scenario = 'default', parameters = {}, extra = {}) =>
        this.call('sim', 'run', { simulator, scenario, parameters, ...extra }),
    };

    this.jobs = {
      list: () => this._fetchJson(`${this.baseUrl}/api/v1/jobs.php`, { method: 'GET' }),
      get: (id) => this._fetchJson(`${this.baseUrl}/api/v1/jobs.php?id=${encodeURIComponent(id)}`, { method: 'GET' }),
      registerWebhook: (url, events = ['job.completed', 'job.failed']) =>
        this._fetchJson(`${this.baseUrl}/api/v1/jobs.php`, {
          method: 'POST',
          body: JSON.stringify({ action: 'register_webhook', url, events }),
        }),
      deleteWebhook: (id) =>
        this._fetchJson(`${this.baseUrl}/api/v1/jobs.php`, {
          method: 'POST',
          body: JSON.stringify({ action: 'delete_webhook', id }),
        }),
    };
  }

  async status() {
    const res = await fetch(`${this.baseUrl}/api/status.php`);
    return res.json();
  }

  async echo() {
    return this.call('gateway', 'echo', {});
  }

  async catalog() {
    return this.call('catalog', 'specs', {});
  }

  /** Return a DexmondUnifiedClient configured with this client's API key & unifiedBaseUrl. */
  unified(opts = {}) {
    return new DexmondUnifiedClient({
      apiKey: opts.apiKey ?? this.apiKey,
      baseUrl: opts.baseUrl ?? this.unifiedBaseUrl,
      timeoutMs: opts.timeoutMs ?? this.timeoutMs,
      maxRetries: opts.maxRetries ?? this.maxRetries,
    });
  }

  /** Discover operational modules from either /api/v1/modules.php or unified /v1/modules. */
  async discoverModules(opts = {}) {
    return discoverModules({
      baseUrl: opts.baseUrl || this.baseUrl,
      timeoutMs: opts.timeoutMs ?? this.timeoutMs,
      ...opts,
    });
  }

  /** Fetch model-agnostic agent tool schemas from Unified API v1.4 (/v1/tools). */
  async fetchTools(opts = {}) {
    return fetchTools({
      baseUrl: opts.baseUrl || this.unifiedBaseUrl,
      timeoutMs: opts.timeoutMs ?? this.timeoutMs,
      ...opts,
    });
  }

  /** Fetch public unit economics & per-plan pricing from Unified API v1.4 (/v1/billing/economics). */
  async getBillingEconomics(opts = {}) {
    return getBillingEconomics({
      baseUrl: opts.baseUrl || this.unifiedBaseUrl,
      timeoutMs: opts.timeoutMs ?? this.timeoutMs,
    });
  }

  /** B-12 (pilot-release-verify) via Unified API v1.4. */
  async verifyPilotRelease(params, opts = {}) {
    return this.unified(opts).verifyPilotRelease(params, opts);
  }

  /** B-13 (android-apk-inspect / prolab.apk_inspect) via Unified API v1.4. */
  async inspectApk(input, opts = {}) {
    return this.unified(opts).inspectApk(input, opts);
  }

  /** I-05 (drone-mission-validate) via Unified API v1.4. */
  async validateDroneMission(params, opts = {}) {
    return this.unified(opts).validateDroneMission(params, opts);
  }

  /** I-06 (drone-route-plan) via Unified API v1.4. */
  async planDroneRoute(params, opts = {}) {
    return this.unified(opts).planDroneRoute(params, opts);
  }

  /** I-08 (sentinel-policy-compile / sentinel.policy_compile) via Unified API v1.4. */
  async compileSentinelPolicy(params, opts = {}) {
    return this.unified(opts).compileSentinelPolicy(params, opts);
  }

  /** Google Vertex AI EU model catalog (`GET /v1/google/vertex/models`) via Unified API v1.4. */
  async googleVertexModels(opts = {}) {
    return this.unified(opts).googleVertexModels();
  }

  /** EU-sovereign Google Vertex AI generation (`POST /v1/google/vertex/generate`) via Unified API v1.4. */
  async googleVertexGenerate(payload, opts = {}) {
    return this.unified(opts).googleVertexGenerate(payload, opts);
  }

  /** Google ADK Agent Card / tool_call validator (`POST /v1/google/adk/validate`) via Unified API v1.4. */
  async googleAdkValidate(payload, opts = {}) {
    return this.unified(opts).googleAdkValidate(payload, opts);
  }

  /** Google Cloud Security Command Center v2 exporter (`POST /v1/google/exports/scc`) via Unified API v1.4. */
  async googleSccExport(payload, opts = {}) {
    return this.unified(opts).googleSccExport(payload, opts);
  }

  /** Google BigQuery EU audit row formatter (`POST /v1/google/exports/bigquery-audit`) via Unified API v1.4. */
  async googleBigQueryAuditFormat(payload, opts = {}) {
    return this.unified(opts).googleBigQueryAuditFormat(payload, opts);
  }

  /** CloudCut Terraform Security Engine v2 (`POST /v1/cloudcut/terraform/scan`). */
  async cloudcutTerraformScan(params, opts = {}) {
    return this.unified(opts).cloudcutTerraformScan(params, opts);
  }

  /** Retrieve a tenant-isolated CloudCut Terraform v2 scan (`GET /v1/cloudcut/scans/:scanId`). */
  async getCloudcutScan(scanId, opts = {}) {
    return this.unified(opts).getCloudcutScan(scanId, opts);
  }

  /** I-10 (orbital-lifetime / Elysium SGP4) via Unified API v1.4. */
  async estimateOrbitalLifetime(params, opts = {}) {
    return this.unified(opts).estimateOrbitalLifetime(params, opts);
  }

  /** Public Third-Party Enterprise Connectors catalog (`GET /v1/connectors`). */
  async listConnectors(opts = {}) {
    return this.unified(opts).listConnectors();
  }

  /** Public Third-Party Connectors health (`GET /v1/connectors/health`). */
  async getConnectorsHealth(opts = {}) {
    return this.unified(opts).getConnectorsHealth();
  }

  /** Public Third-Party Connector contract (`GET /v1/connectors/:provider`). */
  async describeConnector(provider, opts = {}) {
    return this.unified(opts).describeConnector(provider);
  }

  /** Authenticated tenant connector connections (`GET /v1/connectors/connections`). */
  async listConnectorConnections(opts = {}) {
    return this.unified(opts).listConnectorConnections(opts);
  }

  /** I-31 (connector validate) via Unified API v1.4 (`POST /v1/connectors/:provider/validate`). */
  async validateConnector(provider, params = {}, opts = {}) {
    return this.unified(opts).validateConnector(provider, params, opts);
  }

  /** I-31 (connector execute) via Unified API v1.4 (`POST /v1/connectors/:provider/execute`). */
  async executeConnector(provider, params = {}, opts = {}) {
    return this.unified(opts).executeConnector(provider, params, opts);
  }

  /** I-32 (connector webhook HMAC verify) via Unified API v1.4 (`POST /v1/connectors/:provider/webhooks/verify`). */
  async verifyConnectorWebhook(provider, params = {}, opts = {}) {
    return this.unified(opts).verifyConnectorWebhook(provider, params, opts);
  }

  async call(service, operation, input = {}, opts = {}) {
    const idemKey = opts.idempotencyKey || ('dxsdk-' + crypto.randomBytes(12).toString('hex'));
    const body = JSON.stringify({
      service,
      operation,
      units: opts.units ?? 1,
      input,
    });
    return this._fetchJson(`${this.baseUrl}/api/v1/commerce.php`, {
      method: 'POST',
      headers: { 'Idempotency-Key': idemKey },
      body,
    });
  }

  async _fetchJson(url, init = {}) {
    if (!this.apiKey) {
      throw new DexmondError('Missing Dexmond API key. Set DEXMOND_API_KEY or pass { apiKey }.', { status: 401, code: 'missing_api_key' });
    }
    const headers = {
      'Content-Type': 'application/json',
      'X-API-Key': this.apiKey,
      ...(init.headers || {}),
    };

    let lastErr = null;
    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      try {
        const res = await fetch(url, { ...init, headers, signal: controller.signal });
        clearTimeout(timer);
        const text = await res.text();
        let json = null;
        try {
          json = JSON.parse(text);
        } catch (err) {
          if (!(err instanceof SyntaxError)) throw err;
          json = null;
        }

        if ((res.status === 429 || res.status === 503) && attempt < this.maxRetries) {
          const rawRetry = Number(json?.retry_after);
          const waitSec = Math.min(5, Number.isFinite(rawRetry) && rawRetry > 0 ? rawRetry : (attempt + 1));
          await new Promise((r) => setTimeout(r, waitSec * 1000));
          continue;
        }
        if (!res.ok || (json && json.ok === false)) {
          throw new DexmondError(json?.error || `Dexmond API HTTP ${res.status}`, {
            status: res.status,
            code: `http_${res.status}`,
            payload: json || text,
          });
        }
        return json;
      } catch (err) {
        clearTimeout(timer);
        lastErr = err;
        if (err instanceof DexmondError && err.status !== 429 && err.status !== 503) throw err;
        if (attempt >= this.maxRetries) throw err;
      }
    }
    throw lastErr;
  }
}

export default DexmondClient;

export {
  DEFAULT_UNIFIED_BASE_URL,
  DEFAULT_COMMERCE_BASE_URL,
  GOOGLE_VERTEX_EU_LOCATIONS,
  CLOUDCUT_SCAN_ID_RE,
  CONNECTOR_PROVIDER_RE,
  DNSSEC_DOMAIN_RE,
  DNSSEC_COHORT_RE,
  validateDnssecDomain,
  validateDnssecCohort,
  DexmondUnifiedClient,
  discoverModules,
  fetchTools,
  getBillingEconomics,
  isLoopbackUrl,
  validateSafeBaseUrl,
  resolvePinnedUrl,
} from './unified.mjs';

export {
  DexmondGuardError,
  guardOpenAIMessages,
  createExpressGuard,
  wrapNextHandler,
  createVercelAiMiddleware,
} from './middleware.mjs';

export {
  toAnthropicTools,
  toGeminiFunctionDeclarations,
  toOpenAITools,
  parseDexmondToolName,
  executeLlmToolCall,
  handleAnthropicToolUse,
  handleGeminiFunctionCall,
  handleOpenAIToolCall,
} from './adapters.mjs';

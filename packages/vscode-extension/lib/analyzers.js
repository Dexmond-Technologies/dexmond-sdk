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

function detectScanTargets(filePath, text, opts = {}) {
  const baseName = path.basename(filePath || '').toLowerCase();
  const ext = path.extname(filePath || '').toLowerCase();
  const isEnvFile = baseName === '.env' || baseName.startsWith('.env.');
  const supported = isEnvFile || SUPPORTED_EXT.has(ext);
  if (!supported) {
    return { supported: false, dlp: false, sql: false, cwe: false, mcpTools: null, cloudcut: false, ext };
  }
  const enableCweReview = opts.enableCweReview !== false;
  const enableMcpAudit = opts.enableMcpAudit !== false;
  const enableCloudCut = opts.enableCloudCut !== false;
  const mcpTools = enableMcpAudit && ext === '.json' ? extractMcpTools(text) : null;
  const cloudcut = enableCloudCut && (ext === '.tf' || ((ext === '.yaml' || ext === '.yml') && isKubernetesYaml(text || '')));
  return {
    supported: true,
    dlp: true,
    sql: ext === '.sql',
    cwe: enableCweReview && CODE_EXT.has(ext),
    mcpTools,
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
  extractMcpTools,
  detectScanTargets,
  dexCall,
  scanDocumentText,
  runSelfDiagnostics,
};

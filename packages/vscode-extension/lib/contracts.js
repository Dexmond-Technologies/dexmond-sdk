'use strict';

const CONTRACT_VERSION = '1.3.0';
const DEFAULT_API_BASE = 'https://dexmond.com';

const SUPPORTED_EXT = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
  '.py', '.php', '.sql', '.json', '.yml', '.yaml',
  '.env', '.sh', '.toml', '.ini', '.tf',
]);

const CODE_EXT = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.php',
]);

const SEVERITY_ORDER = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const CAPABILITIES = Object.freeze({
  schema: 'dexmond.vscode.capabilities/v1',
  extensionId: 'dexmond-technologies.dexmond-security',
  version: CONTRACT_VERSION,
  zeroRuntimeDependencies: true,
  executionModel: {
    concurrentAnalyzers: true,
    faultIsolated: true,
    deterministicOrdering: true,
    localOfflineAnalyzers: ['cloudcut.iac', 'mcp.local_audit'],
    remoteStatelessAnalyzers: ['shield.dlp_scan', 'sqlalpha.audit', 'ai.security_review', 'shield.mcp_audit'],
  },
  securityBoundaries: {
    httpsEnforcedForRemoteApi: true,
    loopbackHttpAllowed: true,
    yamlAnchorsRefused: true,
    symlinksRefusedForMcpConfig: true,
    humanApprovalRequiredForQuickFixes: true,
    sourcePersistence: 'none',
  },
  analyzers: [
    {
      id: 'shield.dlp_scan',
      mode: 'remote',
      targets: Array.from(SUPPORTED_EXT),
      description: '62-detector credential, secret, and token DLP scanner (CWE-798).',
    },
    {
      id: 'sqlalpha.audit',
      mode: 'remote',
      targets: ['.sql'],
      quickFixes: ['rls.enable_force', 'rls.tighten_using_true'],
      description: 'Supabase & PostgreSQL Row-Level Security (RLS) and SQLi auditor.',
    },
    {
      id: 'ai.security_review',
      mode: 'remote',
      targets: Array.from(CODE_EXT),
      description: '17-CWE static code security review (SSRF, SQLi, RCE, path traversal, deserialization).',
    },
    {
      id: 'shield.mcp_audit',
      mode: 'remote',
      targets: ['.json'],
      description: 'MCP 2025-06-18 tool-poisoning, BiDi smuggling, and missing annotation auditor.',
    },
    {
      id: 'mcp.local_audit',
      mode: 'local_deterministic',
      targets: ['.json'],
      description: 'Zero-dependency local MCP config & tool schema auditor (dexmond-mcp-audit v1.2.0 parity: credential-arg smuggling CWE-522, standing approval headers/env CWE-863, wildcard/destructive autoApprove CWE-284, plaintext secrets incl. Google Cloud AQ.* & xAI xai-*).',
    },
    {
      id: 'cloudcut.iac',
      mode: 'local_deterministic',
      targets: ['.tf', '.yaml', '.yml'],
      quickFixes: ['cloudcut.harden_tf_attribute', 'cloudcut.harden_k8s_manifest'],
      description: 'Zero-dependency AWS/Azure/GCP Terraform & Kubernetes attack-path minimum-cut solver with independent BFS verification.',
    },
  ],
  commands: [
    { id: 'dexmond.scanFile', title: 'Dexmond: Scan Active File', sideEffects: 'diagnostics_only' },
    { id: 'dexmond.scanWorkspace', title: 'Dexmond: Scan Workspace', sideEffects: 'diagnostics_only' },
    { id: 'dexmond.exportSarif', title: 'Dexmond: Export SARIF 2.1.0 Report', sideEffects: 'opens_readonly_document' },
    { id: 'dexmond.selfDiagnose', title: 'Dexmond: Self-Diagnose', sideEffects: 'read_only_probe' },
    { id: 'dexmond.showCapabilities', title: 'Dexmond: Show AI/Agent Capabilities (JSON)', sideEffects: 'opens_readonly_document' },
    { id: 'dexmond.initMcpConfig', title: 'Dexmond: Initialize Secure MCP Config (100/100 Grade A)', sideEffects: 'writes_workspace_mcp_config' },
    { id: 'dexmond.verifyMcpLock', title: 'Dexmond: Verify mcp-lock.json Integrity (Rug-Pull Check)', sideEffects: 'read_only_workspace_verify' },
  ],
  outputs: ['vscode.Diagnostic', 'sarif/2.1.0', 'json/capabilities-v1'],
});

function validateApiBaseUrl(rawUrl) {
  const input = String(rawUrl || DEFAULT_API_BASE).trim().replace(/\/+$/, '');
  let parsed;
  try {
    parsed = new URL(input);
  } catch (_) {
    throw new Error(`Invalid dexmond.apiBase URL: "${input}"`);
  }
  const proto = parsed.protocol.toLowerCase();
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
  if (proto !== 'https:' && !(proto === 'http:' && isLoopback)) {
    throw new Error(`Refusing insecure dexmond.apiBase "${input}": HTTPS is required for non-loopback hosts.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Refusing dexmond.apiBase containing embedded URL credentials.');
  }
  return input;
}

function compareFindingsDeterministic(a, b) {
  const sa = SEVERITY_ORDER[String(a.severity || 'high').toLowerCase()] ?? 9;
  const sb = SEVERITY_ORDER[String(b.severity || 'high').toLowerCase()] ?? 9;
  if (sa !== sb) return sa - sb;
  if ((a.startLine || 0) !== (b.startLine || 0)) return (a.startLine || 0) - (b.startLine || 0);
  if ((a.startCol || 0) !== (b.startCol || 0)) return (a.startCol || 0) - (b.startCol || 0);
  const ra = String(a.ruleId || '');
  const rb = String(b.ruleId || '');
  if (ra !== rb) return ra.localeCompare(rb);
  return String(a.message || '').localeCompare(String(b.message || ''));
}

function toSarifLevel(severity) {
  const s = String(severity || 'high').toLowerCase();
  if (s === 'critical' || s === 'high') return 'error';
  if (s === 'medium') return 'warning';
  return 'note';
}

function buildSarifReport(entries, meta = {}) {
  const rulesMap = new Map();
  const results = [];

  const sortedEntries = [...(entries || [])].sort((a, b) =>
    String(a.filePath || '').localeCompare(String(b.filePath || ''))
  );

  for (const entry of sortedEntries) {
    const uri = String(entry.filePath || 'unknown').replace(/\\/g, '/');
    const sortedFindings = [...(entry.findings || [])].sort(compareFindingsDeterministic);
    for (const f of sortedFindings) {
      const ruleId = String(f.ruleId || 'DEXMOND_FINDING');
      if (!rulesMap.has(ruleId)) {
        rulesMap.set(ruleId, {
          id: ruleId,
          shortDescription: { text: String(f.remediation || f.message || ruleId).slice(0, 200) },
          defaultConfiguration: { level: toSarifLevel(f.severity) },
          properties: {
            engine: f.engine || 'dexmond',
            cwe: f.cwe || undefined,
            tags: ['security', 'dexmond', String(f.engine || 'gate')],
          },
        });
      }
      results.push({
        ruleId,
        level: toSarifLevel(f.severity),
        message: { text: String(f.message || ruleId) },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri },
              region: {
                startLine: Math.max(1, Number(f.startLine || 0) + 1),
                startColumn: Math.max(1, Number(f.startCol || 0) + 1),
                endLine: Math.max(1, Number(f.endLine ?? f.startLine ?? 0) + 1),
                endColumn: Math.max(1, Number(f.endCol ?? (f.startCol || 0)) + 1),
              },
            },
          },
        ],
        properties: {
          engine: f.engine || 'dexmond',
          severity: String(f.severity || 'high').toLowerCase(),
          cwe: f.cwe || undefined,
          remediation: f.remediation || undefined,
          cloudcut: f.cloudcut || undefined,
        },
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Dexmond Security Gate',
            version: CONTRACT_VERSION,
            informationUri: 'https://dexmond.com/integrations.html',
            rules: Array.from(rulesMap.values()),
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              traceId: meta.traceId || null,
              mode: meta.mode || 'demo_mode',
              enginesRun: meta.enginesRun || [],
            },
          },
        ],
        results,
      },
    ],
  };
}

module.exports = {
  CONTRACT_VERSION,
  DEFAULT_API_BASE,
  SUPPORTED_EXT,
  CODE_EXT,
  CAPABILITIES,
  validateApiBaseUrl,
  compareFindingsDeterministic,
  buildSarifReport,
};

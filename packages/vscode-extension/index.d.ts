export interface DexmondExtensionConfig {
  apiKey?: string;
  apiBase?: string;
  demoMode?: boolean;
  scanOnSave?: boolean;
  enableCweReview?: boolean;
  enableMcpAudit?: boolean;
  enableCloudCut?: boolean;
  maxWorkspaceFiles?: number;
}

export interface CloudCutFindingMetadata {
  edgeId: string;
  from: string;
  to: string;
  relation: string;
  attackPathsBroken: number;
  remediationCost: number;
  zeroAttackPathsProven: boolean;
}

export interface DexmondFinding {
  engine: 'shield.dlp_scan' | 'sqlalpha.audit' | 'ai.security_review' | 'shield.mcp_audit' | 'mcp.local_audit' | 'cloudcut.iac' | string;
  ruleId: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info' | string;
  cwe: string | null;
  message: string;
  remediation: string;
  startLine: number;
  startCol: number;
  endLine: number;
  endCol: number;
  cloudcut?: CloudCutFindingMetadata;
}

export interface EngineExecutionTelemetry {
  engine: string;
  status: 'ok' | 'error';
  latencyMs: number;
  findingCount: number;
  error: string | null;
}

export interface DocumentScanResult {
  traceId: string;
  findings: DexmondFinding[];
  enginesRun: string[];
  engineResults: EngineExecutionTelemetry[];
  mode: 'demo_mode' | 'live_api' | string;
  partialFailure: boolean;
}

export interface SelfDiagnosticCheck {
  id: string;
  status: 'pass' | 'fail';
  detail: string;
}

export interface SelfDiagnosticReport {
  schema: 'dexmond.vscode.diagnostics/v1';
  version: string;
  healthy: boolean;
  mode: 'demo_mode' | 'live_api' | string;
  timestamp: string;
  checks: SelfDiagnosticCheck[];
}

export interface QuickFixPatch {
  title: string;
  kind: 'replace_line' | 'append_eof';
  line?: number;
  newText: string;
}

export interface ExtensionCapabilities {
  readonly schema: 'dexmond.vscode.capabilities/v1';
  readonly extensionId: string;
  readonly version: string;
  readonly zeroRuntimeDependencies: true;
  readonly executionModel: {
    readonly concurrentAnalyzers: boolean;
    readonly faultIsolated: boolean;
    readonly deterministicOrdering: boolean;
    readonly localOfflineAnalyzers: readonly string[];
    readonly remoteStatelessAnalyzers: readonly string[];
  };
  readonly securityBoundaries: {
    readonly httpsEnforcedForRemoteApi: boolean;
    readonly loopbackHttpAllowed: boolean;
    readonly yamlAnchorsRefused: boolean;
    readonly symlinksRefusedForMcpConfig: boolean;
    readonly humanApprovalRequiredForQuickFixes: boolean;
    readonly sourcePersistence: string;
  };
  readonly analyzers: ReadonlyArray<{
    readonly id: string;
    readonly mode: string;
    readonly targets: readonly string[];
    readonly quickFixes?: readonly string[];
    readonly description: string;
  }>;
  readonly commands: ReadonlyArray<{
    readonly id: string;
    readonly title: string;
    readonly sideEffects: string;
  }>;
  readonly outputs: readonly string[];
}

export interface SarifReport {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<Record<string, unknown>>;
      };
    };
    invocations: Array<Record<string, unknown>>;
    results: Array<Record<string, unknown>>;
  }>;
}

export const CONTRACT_VERSION: string;
export const CAPABILITIES: ExtensionCapabilities;

export function validateApiBaseUrl(rawUrl?: string): string;
export function compareFindingsDeterministic(a: DexmondFinding, b: DexmondFinding): number;
export function buildSarifReport(
  entries: Array<{ filePath: string; findings: DexmondFinding[] }>,
  meta?: { traceId?: string | null; mode?: string; enginesRun?: string[] }
): SarifReport;

export function isKubernetesYaml(text: string): boolean;
export function solveLocalCloudCut(input: { terraformHcl?: string; kubernetesYaml?: string }): Record<string, unknown>;
export function analyzeCloudCutDocument(input: { ext: string; text: string }): {
  findings: DexmondFinding[];
  report: Record<string, unknown> | null;
};

export function scanDocumentText(input: {
  filePath: string;
  text: string;
  config?: DexmondExtensionConfig;
  fetchImpl?: typeof fetch;
}): Promise<DocumentScanResult>;

export function runSelfDiagnostics(
  config?: DexmondExtensionConfig,
  fetchImpl?: typeof fetch
): Promise<SelfDiagnosticReport>;

export function buildRlsQuickFixPatch(
  sqlText: string,
  diagnostic: { code?: string; message?: string; range?: { start?: { line?: number } } }
): QuickFixPatch | null;

export function buildCloudCutQuickFixPatch(
  docText: string,
  diagnostic: { code?: string; message?: string; range?: { start?: { line?: number } } }
): QuickFixPatch | null;

export type McpClientId = 'vscode' | 'cursor' | 'claude' | 'windsurf';
export type McpTransportMode = 'hosted' | 'stdio';

export interface SecureMcpConfigResult {
  client: McpClientId;
  mode: McpTransportMode;
  relPath: string;
  rootKey: 'servers' | 'mcpServers';
  entry: Record<string, unknown>;
  config: Record<string, Record<string, Record<string, unknown>>>;
}

export interface MergeMcpConfigResult {
  ok: true;
  filePath: string;
  relPath: string;
  client: McpClientId;
  mode: McpTransportMode;
  rootKey: 'servers' | 'mcpServers';
  existed: boolean;
  preservedServers: string[];
  config: Record<string, unknown>;
}

export interface McpLockDriftFinding {
  ruleId: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info' | string;
  source: string;
  server: string | null;
  tool?: string;
  cwe?: string;
  message: string;
  remediation: string;
}

export interface VerifyWorkspaceMcpLockResult {
  ok: boolean;
  status: 'pass' | 'drift_detected' | 'missing_lockfile' | 'invalid_lockfile';
  schema: 'dexmond-mcp-lock/v1';
  lockPath: string;
  configFilesScanned: string[];
  serverCount: number;
  lockedServerCount: number;
  staticOnlyToolsSkipped?: number;
  drifts: McpLockDriftFinding[];
  summary: string;
}

export const HOSTED_MCP_URL: string;
export const PINNED_MCP_SERVER_SPEC: string;
export const LOCKFILE_SCHEMA: 'dexmond-mcp-lock/v1';
export const WORKSPACE_MCP_CONFIG_PATHS: readonly string[];

export function analyzeMcpDocument(input: { filePath?: string; text?: string }): {
  findings: DexmondFinding[];
  hasConfig: boolean;
  hasTools: boolean;
};

export function auditMcpToolsLocal(
  tools: Array<Record<string, unknown>>,
  text?: string,
  context?: { serverName?: string }
): DexmondFinding[];

export function auditMcpConfigLocal(
  configObj: Record<string, unknown>,
  text?: string
): DexmondFinding[];

export function buildSecureMcpConfig(
  client?: McpClientId,
  mode?: McpTransportMode
): SecureMcpConfigResult;

export function mergeMcpConfigSafely(
  workspaceRoot: string,
  client?: McpClientId,
  mode?: McpTransportMode,
  options?: { serverName?: string }
): MergeMcpConfigResult;

export function buildWorkspaceMcpLock(
  serversMap?: Record<string, Record<string, unknown>>,
  toolsByServer?: Record<string, Array<Record<string, unknown>>>
): Record<string, unknown>;

export function verifyWorkspaceMcpLock(
  workspaceRoot: string,
  options?: { lockFile?: string; configPaths?: string[] }
): VerifyWorkspaceMcpLockResult;

export function buildQuickFixPatch(
  docText: string,
  diagnostic: { code?: string; message?: string; range?: { start?: { line?: number } } },
  languageId?: string
): QuickFixPatch | null;

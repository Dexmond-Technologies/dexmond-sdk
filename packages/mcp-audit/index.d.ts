export type McpSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export const SEVERITY_ORDER: Readonly<Record<McpSeverity, number>>;

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
  [key: string]: unknown;
}

export interface McpToolDefinition {
  name?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: McpToolAnnotations;
  [key: string]: unknown;
}

export interface McpFinding {
  ruleId: string;
  severity: McpSeverity;
  source?: string;
  server?: string;
  tool?: string;
  field?: string;
  cwe?: string;
  line?: number;
  message: string;
  remediation?: string;
}

export interface AuditToolContext {
  source?: string;
  serverName?: string;
}

export interface McpServerConfigEntry {
  command?: string;
  args?: string[];
  url?: string;
  serverUrl?: string;
  env?: Record<string, unknown>;
  headers?: Record<string, unknown>;
  tools?: McpToolDefinition[];
  [key: string]: unknown;
}

export interface McpConfigDocument {
  mcpServers?: Record<string, McpServerConfigEntry>;
  servers?: Record<string, McpServerConfigEntry>;
  [key: string]: unknown;
}

export interface McpServerMetadata {
  source: string;
  command: string;
  args: string[];
  url: string;
  envKeys: string[];
  headerKeys: string[];
}

export interface AuditMcpConfigResult {
  findings: McpFinding[];
  servers: Record<string, McpServerMetadata>;
}

export interface McpTrustScore {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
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
    results: Array<Record<string, unknown>>;
  }>;
}

export function canonicalize<T = unknown>(value: T): T;
export function canonicalJson(value: unknown): string;
export function sha256Hex(input: unknown): string;
export function detectInvisibleUnicode(text: string): string[];
export function normalizeForInspection(text: string): string;
export function auditToolDefinitions(tools: McpToolDefinition[], context?: AuditToolContext): McpFinding[];
export function auditMcpConfig(configObj: McpConfigDocument, sourcePath?: string): AuditMcpConfigResult;
export function computeTrustScore(findings: McpFinding[]): McpTrustScore;
export function buildSarifReport(findings: McpFinding[], version?: string): SarifReport;

export const LOCKFILE_SCHEMA: 'dexmond-mcp-lock/v1';

export interface McpToolFingerprint {
  name: string;
  descriptionSha256: string;
  inputSchemaSha256: string;
  annotationsSha256: string;
  combinedSha256: string;
}

export interface McpServerFingerprint {
  command: string;
  args: string[];
  url: string;
  envKeys: string[];
  headerKeys: string[];
  configSha256: string;
}

export interface McpLockedServer extends McpServerFingerprint {
  toolCount: number;
  toolsSha256: string;
  tools: Record<string, McpToolFingerprint>;
}

export interface McpLockfile {
  schema: typeof LOCKFILE_SCHEMA;
  generatedAt: string;
  servers: Record<string, McpLockedServer>;
}

export function fingerprintTool(tool: McpToolDefinition): McpToolFingerprint;
export function fingerprintServerConfig(cfg: Partial<McpServerMetadata>): McpServerFingerprint;
export function buildLockfile(
  serversMap?: Record<string, Partial<McpServerMetadata>>,
  toolsByServer?: Record<string, McpToolDefinition[]>
): McpLockfile;
export function writeLockfile(filePath: string, lockObj: McpLockfile): void;
export function readLockfile(filePath: string): McpLockfile;
export function verifyAgainstLockfile(
  expectedLock: McpLockfile,
  currentLock: McpLockfile,
  lockPath?: string
): McpFinding[];

export interface DiscoverMcpConfigOptions {
  cwd?: string;
  includeGlobal?: boolean;
  explicitPaths?: string[];
  homeDir?: string;
}

export interface StdioProbeOptions {
  timeoutMs?: number;
}

export interface StdioProbeResult {
  command: string;
  args: string[];
  serverInfo: Record<string, unknown> | null;
  tools: McpToolDefinition[];
  stderr: string;
}

export interface RemoteProbeOptions {
  timeoutMs?: number;
  headers?: Record<string, string>;
}

export interface RemoteProbeResult {
  url: string;
  tools: McpToolDefinition[];
}

export function discoverMcpConfigFiles(options?: DiscoverMcpConfigOptions): string[];
export function loadJsonFile(filePath: string): unknown;
export function splitCommandArgs(cmdLine: string): string[];
export function probeStdioMcpServer(cmdLine: string | string[], options?: StdioProbeOptions): Promise<StdioProbeResult>;
export function probeRemoteMcpServer(urlStr: string, options?: RemoteProbeOptions): Promise<RemoteProbeResult>;

export interface SecretSanitizationStats {
  count: number;
  kinds: Set<string>;
}

export interface ContentBlock {
  type: string;
  text?: string;
  [key: string]: unknown;
}

export interface McpGatewayEvent {
  ts: string;
  server: string;
  action: string;
  tool?: string;
  reasons?: string[];
  secretCount?: number;
  kinds?: string[];
  codepoints?: number;
  [key: string]: unknown;
}

export interface McpGatewayPolicyOptions {
  serverName?: string;
  blockOn?: McpSeverity;
  secretMode?: 'redact' | 'block';
  lockData?: McpLockfile | null;
  lockFile?: string;
  onEvent?: (event: McpGatewayEvent) => void;
}

export interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: { code: number; message: string; data?: unknown };
  [key: string]: unknown;
}

export type McpGatewayDecision =
  | { allow: true; message: JsonRpcMessage }
  | { allow: false; errorResponse: JsonRpcMessage };

export function sanitizeSecretsInValue<T = unknown>(value: T, stats?: SecretSanitizationStats): T;
export function stripInvisibleFromContent(contentBlocks: ContentBlock[]): {
  content: ContentBlock[];
  strippedCount: number;
};

export class McpSecurityGatewayPolicy {
  serverName: string;
  blockThreshold: number;
  secretMode: 'redact' | 'block';
  lockData: McpLockfile | null;
  quarantinedTools: Map<string, string[]>;
  events: McpGatewayEvent[];
  onEvent: ((event: McpGatewayEvent) => void) | null;

  constructor(options?: McpGatewayPolicyOptions);
  emitEvent(event: Omit<McpGatewayEvent, 'ts' | 'server'>): void;
  filterToolsListResponse(msg: JsonRpcMessage): JsonRpcMessage;
  inspectToolCallRequest(msg: JsonRpcMessage): McpGatewayDecision;
  sanitizeToolCallResponse(msg: JsonRpcMessage): JsonRpcMessage;
}

export interface StartStdioGatewayOptions {
  upstreamCommand: string;
  upstreamArgs?: string[];
  policy: McpSecurityGatewayPolicy;
  clientIn?: { on(event: string, listener: (...args: unknown[]) => void): unknown };
  clientOut?: { write(chunk: string): unknown };
  logErr?: { write(chunk: unknown): unknown } | null;
}

export function startStdioMcpGateway(options: StartStdioGatewayOptions): unknown;

export interface ShadowScanOptions {
  maxDepth?: number;
  maxDirs?: number;
  maxFiles?: number;
  maxFileBytes?: number;
}

export interface DiscoveredConfigFile {
  absPath: string;
  relPath: string;
  bytes: number;
}

export interface SkippedScanEntry {
  path: string;
  reason: string;
  bytes?: number;
}

export interface ShadowScanResult {
  root: string;
  dirsVisited: number;
  files: DiscoveredConfigFile[];
  skipped: SkippedScanEntry[];
  truncated: boolean;
}

export interface AllowlistPolicy {
  allowedServers: Set<string>;
  allowedPackages: Set<string>;
  allowedDomains: Set<string>;
}

export interface ShadowAuditOptions extends ShadowScanOptions {
  allowlistPolicy?: AllowlistPolicy | null;
  allowlistPath?: string;
}

export interface ShadowInventoryEntry extends McpServerMetadata {
  server: string;
  approved: boolean;
}

export interface ShadowMcpAuditResult {
  root: string;
  dirsVisited: number;
  configFilesFound: number;
  skippedEntries: SkippedScanEntry[];
  truncated: boolean;
  shadowServersCount: number;
  totalServersCount: number;
  inventory: ShadowInventoryEntry[];
  serversMap: Record<string, McpServerMetadata>;
  findings: McpFinding[];
}

export function scanWorkspaceForMcpConfigs(rootDir: string, options?: ShadowScanOptions): ShadowScanResult;
export function loadAllowlistPolicy(policyPath: string): AllowlistPolicy;
export function runShadowMcpAudit(rootDir: string, options?: ShadowAuditOptions): ShadowMcpAuditResult;

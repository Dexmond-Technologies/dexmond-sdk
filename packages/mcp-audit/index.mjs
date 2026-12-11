export {
  SEVERITY_ORDER,
  canonicalize,
  canonicalJson,
  sha256Hex,
  detectInvisibleUnicode,
  normalizeForInspection,
  auditToolDefinitions,
  auditMcpConfig,
  computeTrustScore,
  buildSarifReport,
} from './lib/analyzer.mjs';

export {
  LOCKFILE_SCHEMA,
  fingerprintTool,
  fingerprintServerConfig,
  buildLockfile,
  writeLockfile,
  readLockfile,
  verifyAgainstLockfile,
} from './lib/lockfile.mjs';

export {
  discoverMcpConfigFiles,
  loadJsonFile,
  splitCommandArgs,
  probeStdioMcpServer,
  probeRemoteMcpServer,
} from './lib/discover.mjs';

export {
  sanitizeSecretsInValue,
  stripInvisibleFromContent,
  McpSecurityGatewayPolicy,
  startStdioMcpGateway,
} from './lib/gateway.mjs';

export {
  scanWorkspaceForMcpConfigs,
  loadAllowlistPolicy,
  runShadowMcpAudit,
} from './lib/shadowScan.mjs';

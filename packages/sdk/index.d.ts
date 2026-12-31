import type {
  ApkInspectParams,
  BillingEconomicsResponse,
  CloudcutScanOptions,
  CloudcutSeverityThreshold,
  CloudcutTerraformFile,
  CloudcutTerraformScanParams,
  CloudcutTerraformScanResponse,
  ConnectorExecuteParams,
  ConnectorRequestOptions,
  ConnectorValidateParams,
  ConnectorWebhookVerifyOptions,
  ConnectorWebhookVerifyParams,
  DnssecAddMonitorOptions,
  DnssecBadgeFormat,
  DnssecBadgeOptions,
  DnssecCheckOptions,
  DnssecDisputePayload,
  DnssecNamespace,
  DnssecPortfolioOptions,
  DnssecRequestOptions,
  DexmondUnifiedClient,
  DiscoverModulesOptions,
  DroneMissionValidateParams,
  DroneRoutePlanParams,
  FetchToolsOptions,
  GoogleAdkValidatePayload,
  GoogleBigQueryAuditFormatPayload,
  GoogleRequestOptions,
  GoogleSccExportPayload,
  GoogleVertexGenerateOptions,
  GoogleVertexGeneratePayload,
  OrbitalLifetimeParams,
  PilotReleaseVerifyParams,
  SentinelPolicyCompileParams,
  UnifiedClientOptions,
  UnifiedExecuteOptions,
  UnifiedExecuteResponse,
} from './unified.js';

export interface DexmondClientOptions {
  apiKey?: string;
  baseUrl?: string;
  unifiedBaseUrl?: string;
  timeoutMs?: number;
  maxRetries?: number;
}

export interface DexmondBilling {
  pricing_model?: string;
  units_consumed?: number;
  credits_charged?: number;
  included_allowance_used?: number;
  ledger_id?: string | null;
  available_credits?: number;
}

export interface DexmondResponse<T = Record<string, unknown>> {
  ok: boolean;
  status: number;
  request_id?: string;
  service?: string;
  idempotent?: boolean;
  billing?: DexmondBilling;
  data: T;
}

export class DexmondError extends Error {
  status: number;
  code: string;
  payload: unknown;
}

export class DexmondClient {
  constructor(opts?: DexmondClientOptions);
  status(): Promise<Record<string, unknown>>;
  echo(): Promise<DexmondResponse>;
  catalog(): Promise<DexmondResponse>;
  call<T = Record<string, unknown>>(
    service: string,
    operation: string,
    input?: Record<string, unknown>,
    opts?: { units?: number; idempotencyKey?: string }
  ): Promise<DexmondResponse<T>>;

  shield: {
    dlpScan(text: string, extra?: Record<string, unknown>): Promise<DexmondResponse>;
    promptGuard(text: string): Promise<DexmondResponse>;
    mcpAudit(manifestOrTools: string | Array<Record<string, unknown>> | Record<string, unknown>): Promise<DexmondResponse>;
    artifactInspect(input: Record<string, unknown>): Promise<DexmondResponse>;
    domainAudit(domain: string): Promise<DexmondResponse>;
  };
  cyphernight: {
    encrypt(input: Record<string, unknown>): Promise<DexmondResponse>;
    decrypt(input: Record<string, unknown>): Promise<DexmondResponse>;
    sign(input: Record<string, unknown>): Promise<DexmondResponse>;
    verify(input: Record<string, unknown>): Promise<DexmondResponse>;
    archiveInspect(content_base64: string, extra?: Record<string, unknown>): Promise<DexmondResponse>;
    stegoDetect(content_base64: string): Promise<DexmondResponse>;
  };
  mie: {
    scanStatic(input: Record<string, unknown>): Promise<DexmondResponse>;
    hashReputation(hash: string): Promise<DexmondResponse>;
    deepScan(input: Record<string, unknown>): Promise<DexmondResponse>;
  };
  prolab: { apkInspect(content_base64: string): Promise<DexmondResponse> };
  sqlalpha: {
    generate(input: Record<string, unknown>): Promise<DexmondResponse>;
    audit(sql: string): Promise<DexmondResponse>;
  };
  elysium: {
    decayForecast(input: Record<string, unknown>): Promise<DexmondResponse>;
    orbitalLifetime(params: OrbitalLifetimeParams, opts?: UnifiedExecuteOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
  };
  cloudcut: {
    terraformScan(params: CloudcutTerraformScanParams, opts?: CloudcutScanOptions & UnifiedClientOptions): Promise<CloudcutTerraformScanResponse>;
    getScan(scanId: string, opts?: Pick<CloudcutScanOptions, 'extraHeaders'> & UnifiedClientOptions): Promise<CloudcutTerraformScanResponse>;
  };
  connectors: {
    list(opts?: UnifiedClientOptions): Promise<Record<string, unknown>>;
    health(opts?: UnifiedClientOptions): Promise<Record<string, unknown>>;
    describe(provider: string, opts?: UnifiedClientOptions): Promise<Record<string, unknown>>;
    listConnections(opts?: Pick<ConnectorRequestOptions, 'extraHeaders'> & UnifiedClientOptions): Promise<Record<string, unknown>>;
    validate(provider: string, params?: ConnectorValidateParams, opts?: ConnectorRequestOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
    execute(provider: string, params: ConnectorExecuteParams, opts?: ConnectorRequestOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
    verifyWebhook(provider: string, params: ConnectorWebhookVerifyParams, opts?: ConnectorWebhookVerifyOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
  };
  dnssec: {
    check(domain: string, opts?: DnssecCheckOptions & UnifiedClientOptions): Promise<Record<string, unknown>>;
    portfolio(domains: string[], opts?: DnssecPortfolioOptions & UnifiedClientOptions): Promise<Record<string, unknown>>;
    benchmark(cohortId?: string, opts?: UnifiedClientOptions): Promise<Record<string, unknown>>;
    badge(domain: string, opts: DnssecBadgeOptions & UnifiedClientOptions & { format: 'svg' }): Promise<string>;
    badge(domain: string, opts?: DnssecBadgeOptions & UnifiedClientOptions & { format?: 'json' | 'shields' }): Promise<Record<string, unknown>>;
    badge(domain: string, opts?: DnssecBadgeOptions & UnifiedClientOptions): Promise<string | Record<string, unknown>>;
    listMonitors(opts?: DnssecRequestOptions & UnifiedClientOptions): Promise<Record<string, unknown>>;
    addMonitor(domain: string, opts?: DnssecAddMonitorOptions & UnifiedClientOptions): Promise<Record<string, unknown>>;
    removeMonitor(domain: string, opts?: DnssecRequestOptions & UnifiedClientOptions): Promise<Record<string, unknown>>;
    submitDispute(payload: DnssecDisputePayload, opts?: DnssecPortfolioOptions & UnifiedClientOptions): Promise<Record<string, unknown>>;
  };
  law: { gdprScreen(text: string): Promise<DexmondResponse> };
  sentinel: { policyCompile(input: Record<string, unknown>): Promise<DexmondResponse> };
  intellidex: { analyze(input: Record<string, unknown>): Promise<DexmondResponse> };
  polyclaw: { analyze(input: Record<string, unknown>): Promise<DexmondResponse> };
  intel: {
    orbital(input?: Record<string, unknown>): Promise<DexmondResponse>;
    globalRisk(input?: Record<string, unknown>): Promise<DexmondResponse>;
  };
  ai: {
    shieldedComplete(input: Record<string, unknown>): Promise<DexmondResponse>;
    extractStructured(input: Record<string, unknown>): Promise<DexmondResponse>;
    securityReview(input: Record<string, unknown>): Promise<DexmondResponse>;
  };
  r3d: {
    verifyDomain(domain: string, action?: 'challenge' | 'check' | 'status'): Promise<DexmondResponse>;
    authorizedAssessment(domain: string, profile?: string, extra?: Record<string, unknown>): Promise<DexmondResponse>;
  };
  roisin: {
    enrichCompany(input: Record<string, unknown>): Promise<DexmondResponse>;
    triageInbox(input: Record<string, unknown>): Promise<DexmondResponse>;
  };
  orchestrator: { runWorkflow(input: Record<string, unknown>): Promise<DexmondResponse> };
  sandbox: { exec(input: Record<string, unknown>, units?: number): Promise<DexmondResponse> };
  sim: { run(simulator: string, scenario?: string, parameters?: Record<string, unknown>, extra?: Record<string, unknown>): Promise<DexmondResponse> };
  jobs: {
    list(): Promise<Record<string, unknown>>;
    get(id: string): Promise<Record<string, unknown>>;
    registerWebhook(url: string, events?: string[]): Promise<Record<string, unknown>>;
    deleteWebhook(id: string): Promise<Record<string, unknown>>;
  };
  modules: {
    list(filters?: { module?: string; category?: string; access_class?: string }): Promise<Record<string, unknown>>;
    get(moduleId: string): Promise<Record<string, unknown> | null>;
  };

  unified(opts?: UnifiedClientOptions): DexmondUnifiedClient;
  discoverModules(opts?: DiscoverModulesOptions): Promise<Record<string, unknown>>;
  fetchTools(opts?: FetchToolsOptions): Promise<Record<string, unknown>>;
  getBillingEconomics(opts?: { baseUrl?: string; timeoutMs?: number }): Promise<BillingEconomicsResponse>;
  verifyPilotRelease(params: PilotReleaseVerifyParams, opts?: UnifiedExecuteOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
  inspectApk(input: string | ApkInspectParams, opts?: UnifiedExecuteOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
  validateDroneMission(params: DroneMissionValidateParams, opts?: UnifiedExecuteOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
  planDroneRoute(params: DroneRoutePlanParams, opts?: UnifiedExecuteOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
  compileSentinelPolicy(params: SentinelPolicyCompileParams, opts?: UnifiedExecuteOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
  googleVertexModels(opts?: UnifiedClientOptions): Promise<Record<string, unknown>>;
  googleVertexGenerate(payload: GoogleVertexGeneratePayload, opts?: GoogleVertexGenerateOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
  googleAdkValidate(payload: GoogleAdkValidatePayload, opts?: GoogleRequestOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
  googleSccExport(payload: GoogleSccExportPayload, opts?: GoogleRequestOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
  googleBigQueryAuditFormat(payload: GoogleBigQueryAuditFormatPayload, opts?: GoogleRequestOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
  cloudcutTerraformScan(params: CloudcutTerraformScanParams, opts?: CloudcutScanOptions & UnifiedClientOptions): Promise<CloudcutTerraformScanResponse>;
  getCloudcutScan(scanId: string, opts?: Pick<CloudcutScanOptions, 'extraHeaders'> & UnifiedClientOptions): Promise<CloudcutTerraformScanResponse>;
  estimateOrbitalLifetime(params: OrbitalLifetimeParams, opts?: UnifiedExecuteOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
  listConnectors(opts?: UnifiedClientOptions): Promise<Record<string, unknown>>;
  getConnectorsHealth(opts?: UnifiedClientOptions): Promise<Record<string, unknown>>;
  describeConnector(provider: string, opts?: UnifiedClientOptions): Promise<Record<string, unknown>>;
  listConnectorConnections(opts?: Pick<ConnectorRequestOptions, 'extraHeaders'> & UnifiedClientOptions): Promise<Record<string, unknown>>;
  validateConnector(provider: string, params?: ConnectorValidateParams, opts?: ConnectorRequestOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
  executeConnector(provider: string, params: ConnectorExecuteParams, opts?: ConnectorRequestOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
  verifyConnectorWebhook(provider: string, params: ConnectorWebhookVerifyParams, opts?: ConnectorWebhookVerifyOptions & UnifiedClientOptions): Promise<UnifiedExecuteResponse>;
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
  type DnssecBadgeFormat,
  type DnssecRequestOptions,
  type DnssecCheckOptions,
  type DnssecPortfolioOptions,
  type DnssecBadgeOptions,
  type DnssecAddMonitorOptions,
  type DnssecDisputePayload,
  type DnssecNamespace,
  type GoogleVertexEuLocation,
  type GoogleAdkValidateMode,
  type GoogleRequestOptions,
  type GoogleVertexGenerateOptions,
  type GoogleVertexGeneratePayload,
  type GoogleAdkValidatePayload,
  type GoogleSccExportPayload,
  type GoogleBigQueryAuditFormatPayload,
  type CloudcutSeverityThreshold,
  type CloudcutTerraformFile,
  type CloudcutTerraformScanParams,
  type CloudcutScanOptions,
  type CloudcutTerraformScanResponse,
  type OrbitalLifetimeParams,
  type ConnectorValidateParams,
  type ConnectorExecuteParams,
  type ConnectorRequestOptions,
  type ConnectorWebhookVerifyParams,
  type ConnectorWebhookVerifyOptions,
  type UnifiedToolFormat,
  type UnifiedServiceTier,
  type DiscoverModulesOptions,
  type FetchToolsOptions,
  type UnifiedExecuteOptions,
  type UnifiedClientOptions,
  type Point2D,
  type Point3D,
  type SphericalObstacle,
  type PilotReleaseVerifyParams,
  type ApkInspectParams,
  type DroneMissionValidateParams,
  type DroneRoutePlanParams,
  type SentinelPolicyRule,
  type SentinelPolicyCompileParams,
  type UnifiedExecuteResponse,
  type BillingEconomicsResponse,
} from './unified.js';

export {
  DexmondGuardError,
  guardOpenAIMessages,
  createExpressGuard,
  wrapNextHandler,
  createVercelAiMiddleware,
  type DexmondGuardOptions,
} from './middleware.js';

export {
  toAnthropicTools,
  toGeminiFunctionDeclarations,
  toOpenAITools,
  parseDexmondToolName,
  executeLlmToolCall,
  handleAnthropicToolUse,
  handleGeminiFunctionCall,
  handleOpenAIToolCall,
  type AdapterFilterOptions,
  type ExecuteToolOptions,
} from './adapters.js';

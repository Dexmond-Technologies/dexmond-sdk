export const DEFAULT_UNIFIED_BASE_URL: string;
export const DEFAULT_COMMERCE_BASE_URL: string;
export const GOOGLE_VERTEX_EU_LOCATIONS: readonly [
  'europe-west1',
  'europe-west3',
  'europe-west4',
  'europe-west9',
  'europe-north1',
];

export type GoogleVertexEuLocation = (typeof GOOGLE_VERTEX_EU_LOCATIONS)[number];
export type GoogleAdkValidateMode = 'agent_card' | 'tool_call' | 'a2a_envelope';

export interface GoogleRequestOptions {
  /** Explicit human confirmation opt-in header (`X-Dexmond-Confirm-Action: true`). */
  confirmAction?: boolean;
  /** Request an ML-DSA-65 proof receipt (`sign_receipt: true`). */
  signReceipt?: boolean;
  /** Dry-run credit & cost estimation without upstream execution (`dry_run: true`). */
  dryRun?: boolean;
  /** Idempotency key sent in `Idempotency-Key` header. */
  idempotencyKey?: string;
  /** Additional validated HTTP headers. */
  extraHeaders?: Record<string, string>;
}

export interface GoogleVertexGenerateOptions extends GoogleRequestOptions {
  /** Short-lived OAuth2 / WIF access token sent strictly in `X-Vertex-Access-Token` header (never in URL or body; static SA JSON keys rejected). */
  vertexAccessToken?: string;
  /** Optional EU Vertex AI location override (strictly restricted to EU allowlist). */
  location?: GoogleVertexEuLocation;
}

export interface GoogleVertexGeneratePayload {
  model?: string;
  /** Canonical GCP project ID (`gcp_project_id`; mutually exclusive with `project_id`). */
  gcp_project_id?: string;
  /** Optional GCP billing/quota project ID. */
  quota_project_id?: string;
  /** Canonical EU Vertex AI region (`region`; mutually exclusive with `location`). */
  region?: GoogleVertexEuLocation;
  /** Alias for `gcp_project_id` (mutually exclusive with `gcp_project_id`). */
  project_id?: string;
  /** Alias for `region` (mutually exclusive with `region`). */
  location?: GoogleVertexEuLocation;
  prompt?: string;
  contents?: Array<Record<string, unknown>>;
  system_instruction?: string | Record<string, unknown>;
  generation_config?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface GoogleAdkValidatePayload {
  mode: GoogleAdkValidateMode;
  payload: Record<string, unknown>;
  policy?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface GoogleSccExportPayload {
  organization_id?: string;
  source_id?: string;
  event_time?: string;
  findings: Array<Record<string, unknown>>;
}

export interface GoogleBigQueryAuditFormatPayload {
  receipt?: Record<string, unknown>;
  receipts?: Array<Record<string, unknown>>;
}

export function isLoopbackUrl(rawUrl: string): boolean;
export function validateSafeBaseUrl(rawUrl: string, flagName?: string): string;
export function resolvePinnedUrl(baseUrl: string, requestPath: string): string;

export const CLOUDCUT_SCAN_ID_RE: RegExp;
export const CONNECTOR_PROVIDER_RE: RegExp;
export const DNSSEC_DOMAIN_RE: RegExp;
export const DNSSEC_COHORT_RE: RegExp;

export function validateDnssecDomain(domain: string): string;
export function validateDnssecCohort(cohortId: string): string;

export type DnssecBadgeFormat = 'svg' | 'shields' | 'json';

export interface DnssecRequestOptions {
  idempotencyKey?: string;
  extraHeaders?: Record<string, string>;
}

export interface DnssecCheckOptions extends DnssecRequestOptions {
  rrtype?: string;
  method?: 'GET' | 'POST';
  authenticated?: boolean;
  signReceipt?: boolean;
  dryRun?: boolean;
}

export interface DnssecPortfolioOptions extends DnssecRequestOptions {
  signReceipt?: boolean;
  dryRun?: boolean;
}

export interface DnssecBadgeOptions {
  format?: DnssecBadgeFormat;
  showDomain?: boolean | 0 | 1 | '0' | '1';
  show_domain?: boolean | 0 | 1 | '0' | '1';
}

export interface DnssecAddMonitorOptions extends DnssecRequestOptions {
  alertEmail?: string;
  alert_email?: string;
  webhookUrl?: string;
  webhook_url?: string;
}

export interface DnssecDisputePayload {
  domain: string;
  reason?: string;
  evidence?: unknown;
  contact_email?: string;
  expected_status?: string;
  notes?: string;
  [key: string]: unknown;
}

export interface DnssecNamespace {
  check(domain: string, opts?: DnssecCheckOptions): Promise<Record<string, unknown>>;
  portfolio(domains: string[], opts?: DnssecPortfolioOptions): Promise<Record<string, unknown>>;
  benchmark(cohortId?: string): Promise<Record<string, unknown>>;
  badge(domain: string, opts: DnssecBadgeOptions & { format: 'svg' }): Promise<string>;
  badge(domain: string, opts?: DnssecBadgeOptions & { format?: 'json' | 'shields' }): Promise<Record<string, unknown>>;
  badge(domain: string, opts?: DnssecBadgeOptions): Promise<string | Record<string, unknown>>;
  listMonitors(opts?: DnssecRequestOptions): Promise<Record<string, unknown>>;
  addMonitor(domain: string, opts?: DnssecAddMonitorOptions): Promise<Record<string, unknown>>;
  removeMonitor(domain: string, opts?: DnssecRequestOptions): Promise<Record<string, unknown>>;
  submitDispute(payload: DnssecDisputePayload, opts?: DnssecPortfolioOptions): Promise<Record<string, unknown>>;
}

export interface OrbitalLifetimeParams {
  norad_id?: number;
  line1?: string;
  line2?: string;
  duration_days?: number;
}

export interface ConnectorValidateParams {
  connection_id?: string;
  params?: Record<string, unknown>;
  dry_run?: boolean;
  sign_receipt?: boolean;
}

export interface ConnectorExecuteParams {
  action: string;
  connection_id?: string;
  params?: Record<string, unknown>;
  dry_run?: boolean;
  sign_receipt?: boolean;
}

export interface ConnectorRequestOptions {
  /** Customer-owned BYOK/OAuth2 credentials sent strictly in the `X-Connector-Credentials` header (never in URL or body; omitted on `dryRun`). */
  connectorCredentials?: Record<string, unknown> | string;
  /** Explicit human confirmation opt-in header (`X-Dexmond-Confirm-Action: true`) for destructive connector actions. */
  confirmAction?: boolean;
  /** Single-use per-call MCP confirmation binding (`X-Dexmond-Confirm-Call: <jsonrpc_id>:<tool_name>`). */
  confirmCall?: string;
  /** Dry-run credit & cost estimation without upstream execution (`dry_run: true`). */
  dryRun?: boolean;
  /** Request an ML-DSA-65 proof receipt (`sign_receipt: true`). */
  signReceipt?: boolean;
  /** Idempotency key sent in `Idempotency-Key` header. */
  idempotencyKey?: string;
  /** Additional validated HTTP headers. */
  extraHeaders?: Record<string, string>;
}

export interface ConnectorWebhookVerifyParams {
  headers: Record<string, string>;
  raw_body?: string;
  payload?: unknown;
  url?: string;
  dry_run?: boolean;
  sign_receipt?: boolean;
}

export interface ConnectorWebhookVerifyOptions {
  /** Provider webhook signing secret sent strictly in the `X-Webhook-Secret` HTTP header (never in URL or body; required unless `dryRun: true`). */
  webhookSecret?: string;
  /** Dry-run credit & cost estimation without upstream execution (`dry_run: true`). */
  dryRun?: boolean;
  /** Request an ML-DSA-65 proof receipt (`sign_receipt: true`). */
  signReceipt?: boolean;
  /** Idempotency key sent in `Idempotency-Key` header. */
  idempotencyKey?: string;
  /** Additional validated HTTP headers. */
  extraHeaders?: Record<string, string>;
}

export type CloudcutSeverityThreshold = 'low' | 'medium' | 'high' | 'critical';

export interface CloudcutTerraformFile {
  path: string;
  content: string;
}

export interface CloudcutTerraformScanParams {
  terraform_hcl?: string;
  terraform_json?: string | Record<string, unknown>;
  terraform_files?: CloudcutTerraformFile[];
  variables?: Record<string, unknown>;
  include_remediation_diffs?: boolean;
  severity_threshold?: CloudcutSeverityThreshold;
  max_paths?: number;
  max_budget?: number;
  kubernetes_yaml?: string;
  sign_receipt?: boolean;
}

export interface CloudcutScanOptions {
  signReceipt?: boolean;
  idempotencyKey?: string;
  extraHeaders?: Record<string, string>;
}

export interface CloudcutTerraformScanResponse {
  ok: boolean;
  scan_id: string;
  status: string;
  engine?: string;
  created_at?: string;
  plan?: string;
  service_id?: string;
  credits_charged?: number;
  credits_remaining?: number;
  duration_ms?: number;
  elapsed_ms?: number;
  registered_providers?: string[];
  project_summary?: Record<string, unknown>;
  summary?: {
    total_findings: number;
    confirmed_misconfigurations?: number;
    active_attack_paths: number;
    unresolved_assumptions_count?: number;
    remediations_generated?: number;
    remediations_rescan_verified?: number;
    by_severity?: Record<string, number>;
    severity_threshold?: CloudcutSeverityThreshold | string;
    threshold_exceeded?: boolean;
    [key: string]: unknown;
  };
  findings?: Array<Record<string, unknown>>;
  attack_path_analysis?: Record<string, unknown>;
  graph_visualization?: Record<string, unknown>;
  remediations?: Array<Record<string, unknown>>;
  unresolved_assumptions?: Array<Record<string, unknown>>;
  compliance_disclaimer?: string;
  proof_receipt?: Record<string, unknown>;
  [key: string]: unknown;
}

export type UnifiedToolFormat = 'openai' | 'claude' | 'gemini' | 'mcp';
export type UnifiedServiceTier = 'basic' | 'intermediate' | 'enterprise';

export interface DiscoverModulesOptions {
  baseUrl?: string;
  gateway?: 'auto' | 'unified' | 'commerce' | 'php';
  module?: string;
  category?: string;
  maturity?: string;
  access_class?: string;
  accessClass?: string;
  timeoutMs?: number;
}

export interface FetchToolsOptions {
  format?: UnifiedToolFormat;
  module?: string;
  tier?: UnifiedServiceTier;
  baseUrl?: string;
  timeoutMs?: number;
}

export interface UnifiedExecuteOptions {
  signReceipt?: boolean;
  dryRun?: boolean;
  async?: boolean;
  idempotencyKey?: string;
  confirmAction?: boolean;
  extraHeaders?: Record<string, string>;
}

export interface OpenAiRequestOptions {
  /** Customer BYOK OpenAI key sent strictly in the `X-OpenAI-Key` HTTP header (never in URL or body). */
  openaiKey?: string;
  /** Optional OpenAI project header (`X-OpenAI-Project`). */
  openaiProject?: string;
  /** Optional OpenAI organization header (`X-OpenAI-Organization`). */
  openaiOrganization?: string;
  /** Explicit human confirmation opt-in header (`X-Dexmond-Confirm-Action: true`) for destructive/high-cost ops. */
  confirmAction?: boolean;
  /** Single-use per-call MCP confirmation binding (`X-Dexmond-Confirm-Call: <jsonrpc_id>:<tool_name>`, r-00 F3). */
  confirmCall?: string;
  /** Request an ML-DSA-65 proof receipt (`sign_receipt: true`). */
  signReceipt?: boolean;
  /** Dry-run credit & cost estimation without upstream execution (`dry_run: true`). */
  dryRun?: boolean;
  /** Submit as an async Dexmond job (`async: true`, where supported). */
  async?: boolean;
  /** Idempotency key sent in `Idempotency-Key` header. */
  idempotencyKey?: string;
  /** Additional validated HTTP headers. */
  extraHeaders?: Record<string, string>;
}

export interface OpenAiModelsOptions extends OpenAiRequestOptions {
  live?: boolean;
  dataRegion?: 'global' | 'eu' | string;
  data_region?: 'global' | 'eu' | string;
}

export interface OpenAiHealthOptions extends OpenAiRequestOptions {
  live?: boolean;
}

export interface OpenAiDataOptions extends OpenAiRequestOptions {
  method?: 'GET' | 'POST' | 'DELETE';
  body?: Record<string, unknown>;
  query?: Record<string, string | number | boolean | undefined>;
}

export interface AnthropicRequestOptions {
  /** Customer BYOK Anthropic key sent strictly in the `X-Anthropic-Key` HTTP header (omitted on `dryRun`, never in URL or body). */
  anthropicKey?: string;
  /** Explicit human confirmation opt-in header (`X-Dexmond-Confirm-Action: true`). */
  confirmAction?: boolean;
  /** Request an ML-DSA-65 proof receipt (`sign_receipt: true`). */
  signReceipt?: boolean;
  /** Dry-run credit & cost estimation without upstream execution (`dry_run: true`). */
  dryRun?: boolean;
  /** Idempotency key sent in `Idempotency-Key` header. */
  idempotencyKey?: string;
  /** Additional validated HTTP headers. */
  extraHeaders?: Record<string, string>;
}

export interface GeminiRequestOptions {
  /** Customer BYOK Google Gemini key sent strictly in the `X-Gemini-Key` HTTP header (omitted on `dryRun`, never in URL or body). */
  geminiKey?: string;
  /** Explicit human confirmation opt-in header (`X-Dexmond-Confirm-Action: true`). */
  confirmAction?: boolean;
  /** Request an ML-DSA-65 proof receipt (`sign_receipt: true`). */
  signReceipt?: boolean;
  /** Dry-run credit & cost estimation without upstream execution (`dry_run: true`). */
  dryRun?: boolean;
  /** Idempotency key sent in `Idempotency-Key` header. */
  idempotencyKey?: string;
  /** Additional validated HTTP headers. */
  extraHeaders?: Record<string, string>;
}

export interface SpaceXsiExecuteOptions extends UnifiedExecuteOptions {
  /** Customer BYOK SpaceXSI key sent strictly in the `X-XAI-Key` HTTP header (never in URL or body). */
  xaiKey?: string;
  /** Alternative BYOK header (`X-Upstream-Api-Key`) when `xaiKey` is not provided. */
  upstreamApiKey?: string;
}

export interface SpaceXsiBaseParams {
  /** Explicit GDPR Art. 49 consent array containing `'grok'`. */
  transfer_consent: string[];
  [key: string]: unknown;
}

export interface SpaceXsiTextParams extends SpaceXsiBaseParams {
  prompt?: string;
  input?: string | Array<Record<string, unknown>>;
  system?: string;
  model?: string;
  web_search?: boolean | Record<string, unknown>;
  functions?: Array<Record<string, unknown>>;
  tool_choice?: string | Record<string, unknown>;
  parallel_tool_calls?: boolean;
}

export interface SpaceXsiXSearchParams extends SpaceXsiBaseParams {
  prompt?: string;
  input?: string | Array<Record<string, unknown>>;
  system?: string;
  model?: string;
  x_search?: boolean | Record<string, unknown>;
  reasoning?: Record<string, unknown>;
  max_turns?: number;
}

export interface SpaceXsiImageParams extends SpaceXsiBaseParams {
  operation?: 'generate' | 'edit' | 'status';
  prompt?: string;
  model?: string;
  n?: number;
  aspect_ratio?: string;
  resolution?: '1k' | '2k' | string;
  quality?: 'low' | 'medium' | 'auto' | string;
  response_format?: 'url' | 'b64_json' | string;
  deferred?: boolean;
  image?: string | { url: string };
  upstream_request_id?: string;
}

export interface SpaceXsiVideoParams extends SpaceXsiBaseParams {
  operation?: 'start' | 'status' | 'edit' | 'extend';
  prompt?: string;
  model?: string;
  duration?: number;
  aspect_ratio?: string;
  resolution?: string;
  image?: string | { url: string };
  reference_images?: Array<string | { url: string }>;
  reference_audios?: Array<string | { url: string }>;
  generate_audio?: boolean;
  last_frame?: string | { url: string };
  keyframes?: Array<Record<string, unknown>>;
  video?: string | { url: string };
  upstream_request_id?: string;
}

export interface SpaceXsiSttParams extends SpaceXsiBaseParams {
  url?: string;
  audio_base64?: string;
  language?: string;
  format?: boolean;
  model?: string;
}

export interface SpaceXsiTtsParams extends SpaceXsiBaseParams {
  operation?: 'speak' | 'list_voices';
  text?: string;
  voice_id?: string;
  language?: string;
  speed?: number;
  output_format?: Record<string, unknown>;
  with_timestamps?: boolean;
}

export interface SpaceXsiRealtimeParams extends SpaceXsiBaseParams {
  expires_seconds?: number;
  model?: string;
  voice?: string;
  instructions?: string;
  turn_detection?: Record<string, unknown>;
}

export interface SpaceXsiSttStreamParams extends SpaceXsiBaseParams {
  model?: string;
  encoding?: 'pcm' | 'mulaw' | 'alaw' | 'opus' | string;
  sample_rate?: number;
  language?: string;
}

export interface SpaceXsiCodeParams extends SpaceXsiBaseParams {
  prompt?: string;
  input?: string | Array<Record<string, unknown>>;
  system?: string;
  model?: string;
  reasoning?: Record<string, unknown>;
  max_turns?: number;
}

export interface SpaceXsiCollectionsParams extends SpaceXsiBaseParams {
  file_search: Record<string, unknown>;
  prompt?: string;
  input?: string | Array<Record<string, unknown>>;
  system?: string;
  model?: string;
  reasoning?: Record<string, unknown>;
  max_turns?: number;
}

export interface UnifiedClientOptions {
  apiKey?: string;
  baseUrl?: string;
  timeoutMs?: number;
  maxRetries?: number;
}

export interface Point3D {
  x: number;
  y: number;
  z: number;
}

export interface Point2D {
  x: number;
  y: number;
}

export interface SphericalObstacle extends Point3D {
  radius_m: number;
}

export interface PilotReleaseVerifyParams {
  manifest: {
    pilot_name?: string;
    name?: string;
    version?: string;
    stage: 'simulation' | 'bench' | 'certified_flight' | string;
    artifact_sha256?: string;
    [key: string]: unknown;
  };
  target_environment?: 'simulation' | 'bench' | 'real_aircraft';
  artifact_b64?: string;
  telemetry_chain?: Array<Record<string, unknown>>;
}

export interface ApkInspectParams {
  apk_b64?: string;
  content_base64?: string;
  apk_base64?: string;
  filename?: string;
}

export interface DroneMissionValidateParams {
  waypoints: Point3D[];
  geofence?: Point2D[];
  obstacles?: SphericalObstacle[];
  envelope?: Record<string, unknown>;
  battery?: Record<string, unknown>;
  failsafes?: Record<string, unknown>;
}

export interface DroneRoutePlanParams {
  start: Point3D;
  goal: Point3D;
  obstacles?: SphericalObstacle[];
  bounds?: {
    min_x?: number;
    max_x?: number;
    min_y?: number;
    max_y?: number;
    min_z?: number;
    max_z?: number;
  };
  resolution_m?: number;
  clearance_m?: number;
}

export interface SentinelPolicyRule {
  id?: string;
  direction: 'ingress' | 'egress';
  action: 'allow' | 'deny' | 'drop';
  protocol: 'tcp' | 'udp' | 'icmp' | 'any';
  cidr: string;
  port?: number | string;
  comment?: string;
}

export interface SentinelPolicyCompileParams {
  rules: SentinelPolicyRule[];
  targets?: Array<'nftables' | 'kubernetes' | 'ufw'>;
  policy_name?: string;
  namespace?: string;
  pod_selector?: Record<string, string>;
}

export interface UnifiedExecuteResponse<T = Record<string, unknown>> {
  ok: boolean;
  plan?: string;
  service_id?: string;
  slug?: string;
  credits_charged?: number;
  credits_remaining?: number;
  duration_ms?: number;
  estimated_cogs_eur?: number;
  output?: T;
  proof_receipt?: Record<string, unknown>;
  job_id?: string;
  status?: string;
  [key: string]: unknown;
}

export interface BillingEconomicsResponse {
  currency: string;
  cost_basis: string;
  plans: Array<Record<string, unknown>>;
  service_count: number;
  services: Array<Record<string, unknown>>;
}

export function discoverModules(opts?: DiscoverModulesOptions): Promise<Record<string, unknown>>;
export function fetchTools(opts?: FetchToolsOptions): Promise<Record<string, unknown>>;
export function getBillingEconomics(opts?: { baseUrl?: string; timeoutMs?: number }): Promise<BillingEconomicsResponse>;

export class DexmondUnifiedClient {
  apiKey: string;
  baseUrl: string;
  timeoutMs: number;
  maxRetries: number;

  constructor(opts?: UnifiedClientOptions);
  health(): Promise<Record<string, unknown>>;
  catalog(): Promise<Record<string, unknown>>;
  getProofPublicKey(): Promise<Record<string, unknown>>;
  getBillingEconomics(): Promise<BillingEconomicsResponse>;
  discoverModules(filters?: DiscoverModulesOptions): Promise<Record<string, unknown>>;
  fetchTools(opts?: FetchToolsOptions): Promise<Record<string, unknown>>;
  usage(): Promise<Record<string, unknown>>;
  execute<T = Record<string, unknown>>(
    serviceId: string,
    params?: Record<string, unknown>,
    opts?: UnifiedExecuteOptions
  ): Promise<UnifiedExecuteResponse<T>>;
  submitJob(serviceId: string, params?: Record<string, unknown>, opts?: { signReceipt?: boolean }): Promise<Record<string, unknown>>;
  getJob(jobId: string): Promise<Record<string, unknown>>;
  listJobs(limit?: number): Promise<{ jobs: Array<Record<string, unknown>> }>;
  waitForJob(jobId: string, opts?: { pollIntervalMs?: number; timeoutMs?: number }): Promise<Record<string, unknown>>;
  executePipeline(steps: Array<Record<string, unknown>>, opts?: { dryRun?: boolean; signReceipt?: boolean }): Promise<Record<string, unknown>>;

  verifyPilotRelease(params: PilotReleaseVerifyParams, opts?: UnifiedExecuteOptions): Promise<UnifiedExecuteResponse>;
  inspectApk(input: string | ApkInspectParams, opts?: UnifiedExecuteOptions): Promise<UnifiedExecuteResponse>;
  validateDroneMission(params: DroneMissionValidateParams, opts?: UnifiedExecuteOptions): Promise<UnifiedExecuteResponse>;
  planDroneRoute(params: DroneRoutePlanParams, opts?: UnifiedExecuteOptions): Promise<UnifiedExecuteResponse>;
  compileSentinelPolicy(params: SentinelPolicyCompileParams, opts?: UnifiedExecuteOptions): Promise<UnifiedExecuteResponse>;

  // CloudCut Terraform Security Engine v2
  cloudcut: {
    terraformScan(params: CloudcutTerraformScanParams, opts?: CloudcutScanOptions): Promise<CloudcutTerraformScanResponse>;
    getScan(scanId: string, opts?: Pick<CloudcutScanOptions, 'extraHeaders'>): Promise<CloudcutTerraformScanResponse>;
  };
  cloudcutTerraformScan(params: CloudcutTerraformScanParams, opts?: CloudcutScanOptions): Promise<CloudcutTerraformScanResponse>;
  getCloudcutScan(scanId: string, opts?: Pick<CloudcutScanOptions, 'extraHeaders'>): Promise<CloudcutTerraformScanResponse>;

  // Elysium Orbital Lifetime Estimate (I-10)
  estimateOrbitalLifetime(params: OrbitalLifetimeParams, opts?: UnifiedExecuteOptions): Promise<UnifiedExecuteResponse>;

  // DNSSEC Guardian API (/v1/dnssec/*)
  dnssec: DnssecNamespace;

  // Third-Party Enterprise Connectors (I-31 execute/validate, I-32 webhook verify)
  connectors: {
    list(): Promise<Record<string, unknown>>;
    health(): Promise<Record<string, unknown>>;
    describe(provider: string): Promise<Record<string, unknown>>;
    listConnections(opts?: Pick<ConnectorRequestOptions, 'extraHeaders'>): Promise<Record<string, unknown>>;
    validate(provider: string, params?: ConnectorValidateParams, opts?: ConnectorRequestOptions): Promise<UnifiedExecuteResponse>;
    execute(provider: string, params: ConnectorExecuteParams, opts?: ConnectorRequestOptions): Promise<UnifiedExecuteResponse>;
    verifyWebhook(provider: string, params: ConnectorWebhookVerifyParams, opts?: ConnectorWebhookVerifyOptions): Promise<UnifiedExecuteResponse>;
  };
  listConnectors(): Promise<Record<string, unknown>>;
  getConnectorsHealth(): Promise<Record<string, unknown>>;
  describeConnector(provider: string): Promise<Record<string, unknown>>;
  listConnectorConnections(opts?: Pick<ConnectorRequestOptions, 'extraHeaders'>): Promise<Record<string, unknown>>;
  validateConnector(provider: string, params?: ConnectorValidateParams, opts?: ConnectorRequestOptions): Promise<UnifiedExecuteResponse>;
  executeConnector(provider: string, params: ConnectorExecuteParams, opts?: ConnectorRequestOptions): Promise<UnifiedExecuteResponse>;
  verifyConnectorWebhook(provider: string, params: ConnectorWebhookVerifyParams, opts?: ConnectorWebhookVerifyOptions): Promise<UnifiedExecuteResponse>;

  // SpaceXSI BYOK Connectors (I-11..I-20)
  spacexsiText(params: SpaceXsiTextParams, opts?: SpaceXsiExecuteOptions): Promise<UnifiedExecuteResponse>;
  spacexsiXSearch(params: SpaceXsiXSearchParams, opts?: SpaceXsiExecuteOptions): Promise<UnifiedExecuteResponse>;
  spacexsiImage(params: SpaceXsiImageParams, opts?: SpaceXsiExecuteOptions): Promise<UnifiedExecuteResponse>;
  spacexsiVideo(params: SpaceXsiVideoParams, opts?: SpaceXsiExecuteOptions): Promise<UnifiedExecuteResponse>;
  spacexsiStt(params: SpaceXsiSttParams, opts?: SpaceXsiExecuteOptions): Promise<UnifiedExecuteResponse>;
  spacexsiTts(params: SpaceXsiTtsParams, opts?: SpaceXsiExecuteOptions): Promise<UnifiedExecuteResponse>;
  spacexsiRealtime(params?: SpaceXsiRealtimeParams, opts?: SpaceXsiExecuteOptions): Promise<UnifiedExecuteResponse>;
  spacexsiSttStream(params?: SpaceXsiSttStreamParams, opts?: SpaceXsiExecuteOptions): Promise<UnifiedExecuteResponse>;
  spacexsiCode(params: SpaceXsiCodeParams, opts?: SpaceXsiExecuteOptions): Promise<UnifiedExecuteResponse>;
  spacexsiCollections(params: SpaceXsiCollectionsParams, opts?: SpaceXsiExecuteOptions): Promise<UnifiedExecuteResponse>;

  // First-Class OpenAI Provider & Shield Responses (/v1/openai/*, /v1/shield/responses)
  openaiCapabilities(): Promise<Record<string, unknown>>;
  openaiModels(opts?: OpenAiModelsOptions): Promise<Record<string, unknown>>;
  openaiHealth(opts?: OpenAiHealthOptions): Promise<Record<string, unknown>>;
  openaiResponses(params: Record<string, unknown>, opts?: OpenAiRequestOptions): Promise<UnifiedExecuteResponse>;
  openaiResponsesStream(
    params: Record<string, unknown>,
    opts?: OpenAiRequestOptions
  ): AsyncGenerator<Record<string, unknown>, void, unknown>;
  openaiGetResponse(responseId: string, opts?: OpenAiRequestOptions): Promise<UnifiedExecuteResponse>;
  openaiCancelResponse(responseId: string, opts?: OpenAiRequestOptions): Promise<UnifiedExecuteResponse>;
  openaiDeleteResponse(responseId: string, opts?: OpenAiRequestOptions): Promise<UnifiedExecuteResponse>;
  shieldResponses(params: Record<string, unknown>, opts?: OpenAiRequestOptions): Promise<UnifiedExecuteResponse>;
  shieldResponsesStream(
    params: Record<string, unknown>,
    opts?: OpenAiRequestOptions
  ): AsyncGenerator<Record<string, unknown>, void, unknown>;
  openaiGenerateImage(params: Record<string, unknown>, opts?: OpenAiRequestOptions): Promise<UnifiedExecuteResponse>;
  openaiEditImage(params: Record<string, unknown>, opts?: OpenAiRequestOptions): Promise<UnifiedExecuteResponse>;
  openaiTranscribeAudio(params: Record<string, unknown>, opts?: OpenAiRequestOptions): Promise<UnifiedExecuteResponse>;
  openaiTranslateAudio(params: Record<string, unknown>, opts?: OpenAiRequestOptions): Promise<UnifiedExecuteResponse>;
  openaiSpeakAudio(params: Record<string, unknown>, opts?: OpenAiRequestOptions): Promise<UnifiedExecuteResponse>;
  openaiRealtimeSession(params?: Record<string, unknown>, opts?: OpenAiRequestOptions): Promise<UnifiedExecuteResponse>;
  openaiEmbeddings(params: Record<string, unknown>, opts?: OpenAiRequestOptions): Promise<UnifiedExecuteResponse>;
  openaiModerations(params: Record<string, unknown>, opts?: OpenAiRequestOptions): Promise<UnifiedExecuteResponse>;
  openaiData(resourcePath: string, opts?: OpenAiDataOptions): Promise<UnifiedExecuteResponse>;

  // First-Class BYOK-Only Anthropic Claude Provider (/v1/anthropic/*; I-27..I-28)
  anthropicCapabilities(): Promise<Record<string, unknown>>;
  anthropicModels(): Promise<Record<string, unknown>>;
  anthropicHealth(): Promise<Record<string, unknown>>;
  anthropicMessages(params: Record<string, unknown>, opts?: AnthropicRequestOptions): Promise<UnifiedExecuteResponse>;
  anthropicMessagesStream(
    params: Record<string, unknown>,
    opts?: AnthropicRequestOptions
  ): AsyncGenerator<Record<string, unknown>, void, unknown>;
  anthropicCountTokens(params: Record<string, unknown>, opts?: AnthropicRequestOptions): Promise<UnifiedExecuteResponse>;

  // First-Class BYOK-Only Google Gemini Provider (/v1/gemini/*; I-29..I-30)
  geminiCapabilities(): Promise<Record<string, unknown>>;
  geminiModels(): Promise<Record<string, unknown>>;
  geminiHealth(): Promise<Record<string, unknown>>;
  geminiGenerate(params: Record<string, unknown>, opts?: GeminiRequestOptions): Promise<UnifiedExecuteResponse>;
  geminiGenerateStream(
    params: Record<string, unknown>,
    opts?: GeminiRequestOptions
  ): AsyncGenerator<Record<string, unknown>, void, unknown>;
  geminiEmbeddings(params: Record<string, unknown>, opts?: GeminiRequestOptions): Promise<UnifiedExecuteResponse>;

  // First-Class Google Cloud Ecosystem M4 Connectors (/v1/google/*)
  googleVertexModels(): Promise<Record<string, unknown>>;
  googleVertexGenerate(
    payload: GoogleVertexGeneratePayload,
    opts?: GoogleVertexGenerateOptions
  ): Promise<UnifiedExecuteResponse>;
  googleAdkValidate(
    payload: GoogleAdkValidatePayload,
    opts?: GoogleRequestOptions
  ): Promise<UnifiedExecuteResponse>;
  googleSccExport(
    payload: GoogleSccExportPayload,
    opts?: GoogleRequestOptions
  ): Promise<UnifiedExecuteResponse>;
  googleBigQueryAuditFormat(
    payload: GoogleBigQueryAuditFormatPayload,
    opts?: GoogleRequestOptions
  ): Promise<UnifiedExecuteResponse>;

  mcpRequest(
    method: string,
    params?: Record<string, unknown>,
    opts?: { requireAuth?: boolean; signReceipt?: boolean; protocolVersion?: string }
  ): Promise<Record<string, unknown>>;
  mcpInitialize(
    clientInfo?: { name: string; version: string },
    protocolVersion?: string
  ): Promise<Record<string, unknown>>;
  mcpListTools(): Promise<Array<Record<string, unknown>>>;
  mcpCallTool<T = Record<string, unknown>>(
    name: string,
    args?: Record<string, unknown>,
    opts?: { signReceipt?: boolean }
  ): Promise<T>;

  shieldChat(opts: {
    model: string;
    messages: Array<Record<string, unknown>>;
    provider?: 'openai' | 'anthropic' | 'gemini' | 'xai';
    providerKey?: string;
    blockPromptInjection?: boolean;
    blockSecrets?: boolean;
    restorePii?: boolean;
    signReceipt?: boolean;
    dryRun?: boolean;
    maxTokens?: number;
    temperature?: number;
    customPatterns?: Array<{ label: string; pattern: string }>;
  }): Promise<Record<string, unknown>>;

  shieldChatStream(opts: {
    model: string;
    messages: Array<Record<string, unknown>>;
    provider?: 'openai' | 'gemini' | 'xai';
    providerKey?: string;
    blockPromptInjection?: boolean;
    blockSecrets?: boolean;
    restorePii?: boolean;
    signReceipt?: boolean;
    maxTokens?: number;
    temperature?: number;
    customPatterns?: Array<{ label: string; pattern: string }>;
  }): AsyncGenerator<Record<string, unknown>, void, unknown>;

  shieldMcp(opts: {
    upstreamUrl: string;
    rpc: Record<string, unknown>;
    lockfile?: Record<string, unknown>;
    policy?: Record<string, unknown>;
    signReceipt?: boolean;
    alertEmail?: string;
    upstreamAuthorization?: string;
    upstreamHeaders?: Record<string, string>;
  }): Promise<Record<string, unknown>>;
}

export default DexmondUnifiedClient;

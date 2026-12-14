export const DEFAULT_UNIFIED_BASE_URL: string;
export const DEFAULT_COMMERCE_BASE_URL: string;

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

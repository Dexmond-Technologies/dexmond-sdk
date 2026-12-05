export interface DexmondClientOptions {
  apiKey?: string;
  baseUrl?: string;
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
  elysium: { decayForecast(input: Record<string, unknown>): Promise<DexmondResponse> };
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
}
export default DexmondClient;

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

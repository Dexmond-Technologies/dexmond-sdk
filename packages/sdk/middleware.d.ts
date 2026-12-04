import type { DexmondClient } from './index.js';

export interface DexmondGuardOptions {
  mode?: 'block' | 'redact' | 'audit';
  riskThreshold?: number;
  checkPrompt?: boolean;
  checkDlp?: boolean;
  redactPii?: boolean;
  blockOnSecrets?: boolean;
  redactOutput?: boolean;
  failOpen?: boolean;
  roles?: string[];
  extractText?: (req: any) => string;
}

export class DexmondGuardError extends Error {
  statusCode: number;
  details: Record<string, any>;
  constructor(message: string, details?: Record<string, any>);
}

export function guardOpenAIMessages<T extends { role: string; content: any }>(
  client: DexmondClient,
  messages: T[],
  options?: DexmondGuardOptions
): Promise<{ allowed: boolean; messages: T[]; riskScore: number; findings: any[] }>;

export function createExpressGuard(
  client: DexmondClient,
  options?: DexmondGuardOptions
): (req: any, res: any, next: (err?: any) => void) => Promise<void>;

export function wrapNextHandler(
  client: DexmondClient,
  handler: (request: Request, context?: any) => Promise<Response> | Response,
  options?: DexmondGuardOptions
): (request: Request, context?: any) => Promise<Response>;

export function createVercelAiMiddleware(
  client: DexmondClient,
  options?: DexmondGuardOptions
): {
  middlewareVersion: 'v1';
  transformParams: (args: { params: any }) => Promise<any>;
  wrapGenerate: (args: { doGenerate: () => Promise<any> }) => Promise<any>;
};

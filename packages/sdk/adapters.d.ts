import type { DexmondClient } from './index.js';

export interface AdapterFilterOptions {
  readOnlyOnly?: boolean;
  modules?: string[];
}

export interface ExecuteToolOptions {
  confirmAction?: boolean;
  requireConfirmation?: boolean;
}

export function toAnthropicTools(
  modulesOrResponse: any,
  options?: AdapterFilterOptions
): Array<{ name: string; description: string; input_schema: Record<string, any> }>;

export function toGeminiFunctionDeclarations(
  modulesOrResponse: any,
  options?: AdapterFilterOptions
): Array<{ functionDeclarations: Array<{ name: string; description: string; parameters: Record<string, any> }> }>;

export function toOpenAITools(
  modulesOrResponse: any,
  options?: AdapterFilterOptions
): Array<{ type: 'function'; function: { name: string; description: string; parameters: Record<string, any> } }>;

export function parseDexmondToolName(toolName: string): { service: string; operation: string };

export function executeLlmToolCall(
  client: DexmondClient,
  toolName: string,
  args?: Record<string, any>,
  options?: ExecuteToolOptions
): Promise<any>;

export function handleAnthropicToolUse(
  client: DexmondClient,
  toolUseBlock: { id: string; name: string; input?: Record<string, any> },
  options?: ExecuteToolOptions
): Promise<{ type: 'tool_result'; tool_use_id: string; content: string }>;

export function handleGeminiFunctionCall(
  client: DexmondClient,
  functionCall: { name: string; args?: Record<string, any> },
  options?: ExecuteToolOptions
): Promise<{ functionResponse: { name: string; response: any } }>;

export function handleOpenAIToolCall(
  client: DexmondClient,
  toolCall: { id: string; function: { name: string; arguments?: string | Record<string, any> } },
  options?: ExecuteToolOptions
): Promise<{ role: 'tool'; tool_call_id: string; content: string }>;

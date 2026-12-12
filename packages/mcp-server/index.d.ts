/**
 * Type declarations for @dexmond/mcp-server (stdio JSON-RPC 2.0 MCP Server CLI).
 *
 * This package is executed over stdio (e.g. `npx @dexmond/mcp-server` or `dexmond-mcp`).
 * These types describe its configuration environment and MCP 2025-06-18 wire payloads.
 */

export type SupportedMcpProtocolVersion = '2025-06-18' | '2025-03-26' | '2024-11-05';

export interface DexmondMcpServerEnv {
  DEXMOND_API_KEY?: string;
  DEXMOND_API_URL?: string;
  DEXMOND_UNIFIED_API_URL?: string;
  DEXMOND_UNIFIED_API_BASE?: string;
  PROLAB_BRIDGE_URL?: string;
  PROLAB_BRIDGE_TOKEN?: string;
  SENTINEL_BRIDGE_URL?: string;
  SENTINEL_BRIDGE_TOKEN?: string;
}

export interface DexmondMcpToolAnnotations {
  title: string;
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  openWorldHint: boolean;
}

export interface DexmondMcpToolDescriptor {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: DexmondMcpToolAnnotations;
}

export interface DexmondMcpPromptDescriptor {
  name: string;
  description: string;
  arguments: Array<{
    name: string;
    description: string;
    required?: boolean;
  }>;
}

export interface DexmondMcpResourceDescriptor {
  uri: string;
  name: string;
  description: string;
  mimeType: string;
}

export interface DexmondMcpServerInfo {
  name: 'dexmond-mcp';
  version: string;
}

export interface DexmondMcpInitializeResult {
  protocolVersion: SupportedMcpProtocolVersion;
  serverInfo: DexmondMcpServerInfo;
  capabilities: {
    tools: Record<string, never>;
    prompts: Record<string, never>;
    resources: Record<string, never>;
  };
}

export type LoopbackBindHost = '127.0.0.1' | '::1';

export type EdgeBridgeOperation =
  | 'sentinel.status'
  | 'sentinel.policy_validate'
  | 'prolab.devices'
  | 'prolab.device_props';

export const ALLOWED_BIND_HOSTS: ReadonlySet<LoopbackBindHost>;
export const ALLOWED_OPERATIONS: ReadonlySet<EdgeBridgeOperation>;

export interface EdgeBridgeExecResult {
  stdout: string;
  stderr: string;
}

export type EdgeBridgeExecFileImpl = (
  file: string,
  args: string[],
  timeoutMs?: number
) => Promise<EdgeBridgeExecResult>;

export interface EdgeBridgeServerOptions {
  host?: string;
  token?: string;
  maxRpm?: number;
  execFileImpl?: EdgeBridgeExecFileImpl;
}

export interface EdgeBridgeAddressInfo {
  address: string;
  family: string;
  port: number;
}

export interface EdgeBridgeServerHandle {
  server: unknown;
  bindHost: LoopbackBindHost;
  token: string;
  listen(port?: number): Promise<EdgeBridgeAddressInfo | string | null>;
  close(): Promise<void>;
}

export function assertLoopbackHost(host?: string): LoopbackBindHost;
export function generateSessionToken(): string;
export function verifyTokenConstantTime(provided: string, expected: string): boolean;
export function isAllowedLoopbackHostHeader(hostHeader: string | undefined): boolean;
export function createEdgeBridgeServer(opts?: EdgeBridgeServerOptions): EdgeBridgeServerHandle;

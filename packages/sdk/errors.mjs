/**
 * Shared error type for @dexmond/sdk (Commerce Gateway + Unified API v1.4)
 */
export class DexmondError extends Error {
  constructor(message, { status = 0, code = 'dexmond_error', payload = null } = {}) {
    super(message);
    this.name = 'DexmondError';
    this.status = status;
    this.code = code;
    this.payload = payload;
  }
}

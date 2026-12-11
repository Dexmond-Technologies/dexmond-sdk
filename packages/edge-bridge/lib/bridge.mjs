/**
 * M5.4.4 · Hardened Loopback EdgeBridge Daemon (Zero Runtime Dependencies)
 *
 * Security invariants:
 *   1. Loopback-only bind: refuses any host other than 127.0.0.1 or ::1 (zero LAN/0.0.0.0 exposure).
 *   2. Mandatory 256-bit bearer token verified with constant-time SHA-256 timingSafeEqual.
 *   3. Anti-DNS-rebinding Host header check (only 127.0.0.1, localhost, [::1]).
 *   4. Anti-CSRF browser Origin refusal (blocks cross-site browser requests to localhost).
 *   5. Strictly allowlisted operations ONLY; zero arbitrary shell execution (shell: false everywhere).
 *   6. Strict 64 KiB body cap + per-minute rate limiter + strict serial regex validation.
 */
import crypto from 'node:crypto';
import http from 'node:http';
import { execFile } from 'node:child_process';

export const ALLOWED_BIND_HOSTS = new Set(['127.0.0.1', '::1']);
export const ALLOWED_OPERATIONS = new Set([
  'sentinel.status',
  'sentinel.policy_validate',
  'prolab.devices',
  'prolab.device_props',
]);

const MAX_BODY_BYTES = 64 * 1024;
const VALID_DEVICE_SERIAL_RE = /^[A-Za-z0-9._:-]{4,64}$/;
const ALLOWED_HOSTNAMES = new Set(['127.0.0.1', 'localhost', '[::1]']);

export function assertLoopbackHost(host) {
  const clean = String(host || '127.0.0.1').trim();
  if (!ALLOWED_BIND_HOSTS.has(clean)) {
    const err = new Error(`Refusing non-loopback bind host "${clean}". EdgeBridge only binds to 127.0.0.1 or ::1.`);
    err.code = 'EDGE_BRIDGE_NON_LOOPBACK_REFUSED';
    throw err;
  }
  return clean;
}

export function generateSessionToken() {
  return crypto.randomBytes(32).toString('hex');
}

function sha256Buf(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest();
}

export function verifyTokenConstantTime(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string' || !provided || !expected) return false;
  return crypto.timingSafeEqual(sha256Buf(provided), sha256Buf(expected));
}

export function isAllowedLoopbackHostHeader(hostHeader) {
  if (typeof hostHeader !== 'string' || !hostHeader.trim()) return false;
  const raw = hostHeader.trim().toLowerCase();
  if (raw.startsWith('[::1]')) {
    const rest = raw.slice(5);
    return rest === '' || /^:\d{1,5}$/.test(rest);
  }
  const [hostname, port] = raw.split(':');
  if (raw.split(':').length > 2) return false;
  if (!ALLOWED_HOSTNAMES.has(hostname)) return false;
  if (port !== undefined && !/^\d{1,5}$/.test(port)) return false;
  return true;
}

function defaultExecFile(file, args, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    execFile(file, args, { shell: false, timeout: timeoutMs, maxBuffer: 256 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        err.stdout = stdout;
        err.stderr = stderr;
        reject(err);
      } else {
        resolve({ stdout: String(stdout || ''), stderr: String(stderr || '') });
      }
    });
  });
}

function parseAdbDevicesOutput(stdout) {
  const lines = String(stdout || '').split('\n').map((l) => l.trim()).filter(Boolean);
  const devices = [];
  for (const line of lines) {
    if (line.startsWith('List of devices')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 2) continue;
    const [serial, state, ...meta] = parts;
    devices.push({ serial, state, details: meta.join(' ') });
  }
  return devices;
}

function validateSentinelPolicyLocal(params) {
  const rules = Array.isArray(params?.rules) ? params.rules : null;
  if (!rules) {
    const err = new Error('params.rules must be an array of firewall rule objects.');
    err.statusCode = 400;
    err.code = 'INVALID_POLICY_RULES';
    throw err;
  }
  if (rules.length > 200) {
    const err = new Error('params.rules exceeds 200-rule safety cap.');
    err.statusCode = 413;
    err.code = 'TOO_MANY_RULES';
    throw err;
  }
  const findings = [];
  for (let i = 0; i < rules.length; i++) {
    const r = rules[i] || {};
    const action = String(r.action || '').toLowerCase();
    const cidr = String(r.source_cidr || '').trim();
    const port = Number(r.port);
    if (action === 'allow' && (cidr === '0.0.0.0/0' || cidr === '::/0') && [22, 3389, 5432, 3306, 6379, 2375].includes(port)) {
      findings.push({
        index: i,
        severity: 'critical',
        ruleId: 'EDGE_SENTINEL_WORLD_OPEN_ADMIN_PORT',
        message: `Rule #${i} exposes sensitive port ${port} to ${cidr}.`,
      });
    }
  }
  return {
    rules_checked: rules.length,
    finding_count: findings.length,
    safe: findings.length === 0,
    findings,
  };
}

function readBodyBounded(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const contentLen = Number(req.headers['content-length']);
    if (Number.isFinite(contentLen) && contentLen > maxBytes) {
      req.resume();
      const err = new Error(`Request body exceeds ${maxBytes} byte limit.`);
      err.statusCode = 413;
      err.code = 'PAYLOAD_TOO_LARGE';
      reject(err);
      return;
    }
    const chunks = [];
    let total = 0;
    let exceeded = false;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        exceeded = true;
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (exceeded) {
        const err = new Error(`Request body exceeds ${maxBytes} byte limit.`);
        err.statusCode = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
        reject(err);
        return;
      }
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': "default-src 'none'",
  });
  res.end(body);
}

export function createEdgeBridgeServer(opts = {}) {
  const bindHost = assertLoopbackHost(opts.host || '127.0.0.1');
  const token = opts.token !== undefined ? String(opts.token) : generateSessionToken();
  if (token.length < 32) {
    const err = new Error('EdgeBridge auth token must be at least 32 characters.');
    err.code = 'EDGE_BRIDGE_WEAK_TOKEN';
    throw err;
  }

  const execFileImpl = opts.execFileImpl || defaultExecFile;
  const maxRpm = Number.isInteger(opts.maxRpm) && opts.maxRpm > 0 ? opts.maxRpm : 60;
  const startedAt = Date.now();
  const requestTimestamps = [];

  function checkRateLimit() {
    const now = Date.now();
    const cutoff = now - 60_000;
    while (requestTimestamps.length > 0 && requestTimestamps[0] <= cutoff) requestTimestamps.shift();
    if (requestTimestamps.length >= maxRpm) return false;
    requestTimestamps.push(now);
    return true;
  }

  function extractBearerToken(req) {
    const direct = req.headers['x-edge-token'];
    if (typeof direct === 'string' && direct.trim()) return direct.trim();
    const auth = req.headers.authorization;
    if (typeof auth === 'string' && auth.toLowerCase().startsWith('bearer ')) {
      return auth.slice(7).trim();
    }
    return '';
  }

  const server = http.createServer(async (req, res) => {
    try {
      // 1. Anti-DNS-rebinding Host validation
      if (!isAllowedLoopbackHostHeader(req.headers.host)) {
        return sendJson(res, 403, {
          ok: false,
          error: 'EDGE_BRIDGE_DNS_REBINDING_BLOCKED',
          message: 'Host header must be a valid loopback address (127.0.0.1, localhost, or [::1]).',
        });
      }

      // 2. Anti-CSRF browser Origin refusal
      if (req.headers.origin !== undefined) {
        return sendJson(res, 403, {
          ok: false,
          error: 'EDGE_BRIDGE_CROSS_ORIGIN_REFUSED',
          message: 'Browser cross-origin requests are strictly refused by Loopback EdgeBridge.',
        });
      }

      // 3. Constant-time 256-bit bearer token verification
      const providedToken = extractBearerToken(req);
      if (!verifyTokenConstantTime(providedToken, token)) {
        return sendJson(res, 401, {
          ok: false,
          error: 'EDGE_BRIDGE_UNAUTHORIZED',
          message: 'Missing or invalid X-Edge-Token / Bearer token.',
        });
      }

      // 4. Rate limit check
      if (!checkRateLimit()) {
        return sendJson(res, 429, {
          ok: false,
          error: 'EDGE_BRIDGE_RATE_LIMITED',
          message: `Rate limit (${maxRpm} req/min) exceeded.`,
        });
      }

      const url = new URL(req.url || '/', `http://${bindHost}`);
      const method = String(req.method || 'GET').toUpperCase();

      if (method === 'GET' && url.pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          service: 'dexmond-edge-bridge',
          version: '1.0.0',
          bind_host: bindHost,
          loopback_only: true,
          uptime_ms: Date.now() - startedAt,
          allowed_operations: Array.from(ALLOWED_OPERATIONS),
        });
      }

      if (method === 'POST' && url.pathname === '/v1/edge/invoke') {
        const raw = await readBodyBounded(req, MAX_BODY_BYTES);
        let body;
        try { body = JSON.parse(raw || '{}'); } catch {
          return sendJson(res, 400, { ok: false, error: 'INVALID_JSON', message: 'Body must be valid JSON.' });
        }
        const operation = String(body?.operation || '').trim();
        if (!ALLOWED_OPERATIONS.has(operation)) {
          return sendJson(res, 403, {
            ok: false,
            error: 'EDGE_OP_NOT_ALLOWLISTED',
            requested: operation || null,
            allowed_operations: Array.from(ALLOWED_OPERATIONS),
          });
        }

        const params = body?.params && typeof body.params === 'object' ? body.params : {};

        if (operation === 'sentinel.policy_validate') {
          const result = validateSentinelPolicyLocal(params);
          return sendJson(res, 200, { ok: true, operation, result });
        }

        if (operation === 'sentinel.status') {
          try {
            const { stdout } = await execFileImpl('systemctl', ['is-active', 'nftables'], 3000);
            return sendJson(res, 200, { ok: true, operation, result: { nftables_active: stdout.trim() === 'active', status: stdout.trim() } });
          } catch (err) {
            return sendJson(res, 200, { ok: true, operation, result: { nftables_active: false, status: String(err.stdout || err.message || 'unavailable').trim() } });
          }
        }

        if (operation === 'prolab.devices') {
          const { stdout } = await execFileImpl('adb', ['devices', '-l'], 5000);
          return sendJson(res, 200, { ok: true, operation, result: { devices: parseAdbDevicesOutput(stdout) } });
        }

        if (operation === 'prolab.device_props') {
          const serial = String(params.serial || '').trim();
          if (!VALID_DEVICE_SERIAL_RE.test(serial)) {
            return sendJson(res, 400, {
              ok: false,
              error: 'INVALID_DEVICE_SERIAL',
              message: 'serial must match /^[A-Za-z0-9._:-]{4,64}$/ (shell metacharacters refused).',
            });
          }
          const modelOut = await execFileImpl('adb', ['-s', serial, 'shell', 'getprop', 'ro.product.model'], 5000);
          const relOut = await execFileImpl('adb', ['-s', serial, 'shell', 'getprop', 'ro.build.version.release'], 5000);
          return sendJson(res, 200, {
            ok: true,
            operation,
            result: {
              serial,
              model: modelOut.stdout.trim(),
              android_release: relOut.stdout.trim(),
            },
          });
        }
      }

      return sendJson(res, 404, { ok: false, error: 'NOT_FOUND' });
    } catch (err) {
      const status = Number.isInteger(err.statusCode) ? err.statusCode : 500;
      return sendJson(res, status, {
        ok: false,
        error: err.code || 'EDGE_BRIDGE_ERROR',
        message: err.message,
      });
    }
  });

  return {
    server,
    bindHost,
    token,
    listen(port = 8795) {
      return new Promise((resolve) => server.listen(port, bindHost, () => resolve(server.address())));
    },
    close() {
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

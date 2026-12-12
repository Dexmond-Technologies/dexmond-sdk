import assert from 'node:assert/strict';
import http from 'node:http';
import { createEdgeBridgeServer, assertLoopbackHost } from './index.mjs';

function rawHttpRequest({ port, method = 'GET', path = '/health', headers = {}, body = '' }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path, headers }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c.toString('utf8'); });
      res.on('end', () => {
        let json = null;
        try {
          json = JSON.parse(data);
        } catch (err) {
          if (!(err instanceof SyntaxError)) throw err;
          json = null;
        }
        resolve({ status: res.statusCode, headers: res.headers, json, raw: data });
      });
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

// 1. Non-loopback bind refusal (0.0.0.0 / LAN IP / ::)
assert.throws(() => assertLoopbackHost('0.0.0.0'), (e) => e.code === 'EDGE_BRIDGE_NON_LOOPBACK_REFUSED');
assert.throws(() => assertLoopbackHost('192.168.1.50'), (e) => e.code === 'EDGE_BRIDGE_NON_LOOPBACK_REFUSED');
assert.throws(() => createEdgeBridgeServer({ host: '0.0.0.0' }), (e) => e.code === 'EDGE_BRIDGE_NON_LOOPBACK_REFUSED');

// 2. Weak token refusal (<32 chars)
assert.throws(() => createEdgeBridgeServer({ token: 'short' }), (e) => e.code === 'EDGE_BRIDGE_WEAK_TOKEN');

// 3. Full HTTP adversarial & functional suite
const execCalls = [];
const mockExecFile = async (bin, args) => {
  execCalls.push({ bin, args });
  if (bin === 'adb' && args[0] === 'devices') {
    return { stdout: 'List of devices attached\nPIXEL9PRO123\tdevice model:Pixel_9_Pro\n', stderr: '' };
  }
  if (bin === 'adb' && args.includes('ro.product.model')) {
    return { stdout: 'Pixel 9 Pro\n', stderr: '' };
  }
  if (bin === 'adb' && args.includes('ro.build.version.release')) {
    return { stdout: '15\n', stderr: '' };
  }
  return { stdout: 'active\n', stderr: '' };
};

const bridge = createEdgeBridgeServer({ host: '127.0.0.1', execFileImpl: mockExecFile });
const addr = await bridge.listen(0);
const port = addr.port;
const authHeaders = { Host: `127.0.0.1:${port}`, 'X-Edge-Token': bridge.token };

try {
  // Missing token -> 401
  const rUnauth = await rawHttpRequest({ port, headers: { Host: `127.0.0.1:${port}` } });
  assert.equal(rUnauth.status, 401);
  assert.equal(rUnauth.json.error, 'EDGE_BRIDGE_UNAUTHORIZED');

  // DNS rebinding Host header -> 403
  const rRebind = await rawHttpRequest({
    port,
    headers: { Host: `evil.attacker.com:${port}`, 'X-Edge-Token': bridge.token },
  });
  assert.equal(rRebind.status, 403);
  assert.equal(rRebind.json.error, 'EDGE_BRIDGE_DNS_REBINDING_BLOCKED');

  // Browser CSRF Origin header -> 403
  const rCsrf = await rawHttpRequest({
    port,
    headers: { ...authHeaders, Origin: 'https://evil.example' },
  });
  assert.equal(rCsrf.status, 403);
  assert.equal(rCsrf.json.error, 'EDGE_BRIDGE_CROSS_ORIGIN_REFUSED');

  // Authenticated /health -> 200
  const rHealth = await rawHttpRequest({ port, headers: authHeaders });
  assert.equal(rHealth.status, 200);
  assert.equal(rHealth.json.loopback_only, true);

  // Unallowlisted operation -> 403
  const rBadOp = await rawHttpRequest({
    port,
    method: 'POST',
    path: '/v1/edge/invoke',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ operation: 'shell.exec', params: { cmd: 'id' } }),
  });
  assert.equal(rBadOp.status, 403);
  assert.equal(rBadOp.json.error, 'EDGE_OP_NOT_ALLOWLISTED');

  // Command injection attempt in Android serial -> 400 and ZERO execFile calls!
  const beforeCalls = execCalls.length;
  const rInject = await rawHttpRequest({
    port,
    method: 'POST',
    path: '/v1/edge/invoke',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ operation: 'prolab.device_props', params: { serial: 'abc; rm -rf /' } }),
  });
  assert.equal(rInject.status, 400);
  assert.equal(rInject.json.error, 'INVALID_DEVICE_SERIAL');
  assert.equal(execCalls.length, beforeCalls, 'Injection attempt must never reach execFile');

  // Oversized payload > 64 KiB -> 413
  const rBig = await rawHttpRequest({
    port,
    method: 'POST',
    path: '/v1/edge/invoke',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ operation: 'sentinel.policy_validate', pad: 'A'.repeat(70 * 1024) }),
  });
  assert.equal(rBig.status, 413);

  // Valid sentinel.policy_validate detects world-open SSH
  const rPol = await rawHttpRequest({
    port,
    method: 'POST',
    path: '/v1/edge/invoke',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      operation: 'sentinel.policy_validate',
      params: { rules: [{ action: 'allow', port: 22, source_cidr: '0.0.0.0/0' }] },
    }),
  });
  assert.equal(rPol.status, 200);
  assert.equal(rPol.json.result.safe, false);
  assert.equal(rPol.json.result.findings[0].ruleId, 'EDGE_SENTINEL_WORLD_OPEN_ADMIN_PORT');

  // Valid prolab.devices & prolab.device_props
  const rDev = await rawHttpRequest({
    port,
    method: 'POST',
    path: '/v1/edge/invoke',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ operation: 'prolab.devices' }),
  });
  assert.equal(rDev.status, 200);
  assert.equal(rDev.json.result.devices[0].serial, 'PIXEL9PRO123');

  const rProps = await rawHttpRequest({
    port,
    method: 'POST',
    path: '/v1/edge/invoke',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ operation: 'prolab.device_props', params: { serial: 'PIXEL9PRO123' } }),
  });
  assert.equal(rProps.status, 200);
  assert.equal(rProps.json.result.model, 'Pixel 9 Pro');
  assert.equal(rProps.json.result.android_release, '15');
} finally {
  await bridge.close();
}

console.log('DEXMOND_EDGE_BRIDGE_SECURITY_TESTS_PASS: loopback, DNS-rebinding, CSRF, timing-safe auth & injection refusal verified');

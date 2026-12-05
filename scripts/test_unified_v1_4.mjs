#!/usr/bin/env node
/**
 * End-to-end verification of @dexmond/sdk v3.5.0 & @dexmond/mcp-server v2.3.0
 * against a real local instance of dexmond-unified-api v1.4 (`src/server.js`)
 * bound to an ephemeral 127.0.0.1 port.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

import {
  DexmondClient,
  DexmondError,
  DexmondUnifiedClient,
  discoverModules,
  fetchTools,
  getBillingEconomics,
  toAnthropicTools,
  toGeminiFunctionDeclarations,
  toOpenAITools,
} from '../packages/sdk/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const unifiedRepoDir = process.env.DEXMOND_UNIFIED_API_DIR
  || path.resolve(__dirname, '../../dexmond-unified-api');
const require = createRequire(import.meta.url);
const { createServer } = require(path.join(unifiedRepoDir, 'src/server.js'));

function buildZip(files, { includeApkSigBlockV2 = false } = {}) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const f of files) {
    const nameBuf = Buffer.from(f.name, 'utf8');
    const rawBuf = Buffer.isBuffer(f.content) ? f.content : Buffer.from(String(f.content), 'utf8');
    const compBuf = f.deflate ? zlib.deflateRawSync(rawBuf) : rawBuf;
    const method = f.deflate ? 8 : 0;

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(compBuf.length, 18);
    lh.writeUInt32LE(rawBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    localParts.push(lh, nameBuf, compBuf);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(method, 10);
    ch.writeUInt32LE(compBuf.length, 20);
    ch.writeUInt32LE(rawBuf.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt32LE(offset, 42);
    centralParts.push(ch, nameBuf);

    offset += lh.length + nameBuf.length + compBuf.length;
  }

  if (includeApkSigBlockV2) {
    const sigBlock = Buffer.concat([Buffer.alloc(16, 0x01), Buffer.from('APK Sig Block 42', 'ascii')]);
    localParts.push(sigBlock);
    offset += sigBlock.length;
  }

  const cdBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

function buildTelemetryChain(records) {
  let prev = '0'.repeat(64);
  return records.map((rec) => {
    const payload = { ...rec, prev_hash: prev };
    const entryHash = crypto
      .createHash('sha256')
      .update(JSON.stringify(payload, Object.keys(payload).sort()), 'utf8')
      .digest('hex');
    prev = entryHash;
    return { ...payload, entry_hash: entryHash };
  });
}

async function runMcpCalls({ unifiedBaseUrl, apiKey, requests }) {
  return new Promise((resolve, reject) => {
    const proc = spawn(process.execPath, [path.resolve(__dirname, '../packages/mcp-server/index.mjs')], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: {
        ...process.env,
        DEXMOND_UNIFIED_API_URL: unifiedBaseUrl,
        DEXMOND_API_KEY: apiKey,
      },
    });
    const responses = new Map();
    let buf = '';
    let stderr = '';
    proc.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      let nl;
      while ((nl = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        const msg = JSON.parse(line);
        if (msg.id != null) responses.set(msg.id, msg);
      }
    });
    proc.stderr.on('data', (chunk) => { stderr += chunk.toString('utf8'); });
    const timer = setTimeout(() => {
      proc.kill('SIGKILL');
      reject(new Error(`MCP stdio timeout. stderr=${stderr}`));
    }, 10000);
    proc.on('close', () => {
      clearTimeout(timer);
      resolve(responses);
    });
    for (const r of requests) {
      proc.stdin.write(JSON.stringify(r) + '\n');
    }
    proc.stdin.end();
  });
}

const gw = createServer({ testMode: true, ipRateLimitRpm: 500 });
await new Promise((r) => gw.server.listen(0, '127.0.0.1', r));
const baseUrl = `http://127.0.0.1:${gw.server.address().port}`;

try {
  const starterKey = gw.store.issueKey({ plan: 'starter', email: 'starter@sdk-e2e.test' }).api_key;
  const proKey = gw.store.issueKey({ plan: 'pro', email: 'pro@sdk-e2e.test' }).api_key;
  const enterpriseKey = gw.store.issueKey({ plan: 'enterprise', email: 'ent@sdk-e2e.test' }).api_key;

  const starterClient = new DexmondUnifiedClient({ apiKey: starterKey, baseUrl });
  const proClient = new DexmondUnifiedClient({ apiKey: proKey, baseUrl });
  const entClient = new DexmondUnifiedClient({ apiKey: enterpriseKey, baseUrl });

  // 1. Health & /v1/modules discovery (unified + adapters compatibility)
  const health = await starterClient.health();
  assert.equal(health.status, 'ok');
  assert.ok(health.v1_4_features.includes('agent_tool_schemas'));

  const unifiedMods = await discoverModules({ baseUrl });
  assert.equal(unifiedMods.ok, true);
  assert.equal(unifiedMods.model_agnostic, true);
  assert.equal(unifiedMods.operation_count, 22);
  assert.ok(unifiedMods.modules.some((m) => m.module_id === 'autodrone-rta'));
  assert.ok(unifiedMods.modules.some((m) => m.module_id === 'android-prolab'));
  assert.ok(unifiedMods.internal_only_excluded.includes('dexvault'));

  const sentinelMod = await starterClient.discoverModules({ module: 'sentinel' });
  assert.equal(sentinelMod.module_count, 1);
  assert.equal(sentinelMod.operation_count, 3);

  // Adapters also translate unified /v1/modules seamlessly
  assert.equal(toAnthropicTools(unifiedMods).length, 22);
  assert.equal(toGeminiFunctionDeclarations(unifiedMods)[0].functionDeclarations.length, 22);
  assert.equal(toOpenAITools(unifiedMods).length, 22);

  // Backward-compatible commerce /api/v1/modules.php discovery via discoverModules
  const legacyMods = await discoverModules({ baseUrl: 'https://dexmond.com' });
  assert.equal(legacyMods.ok, true);
  assert.ok(legacyMods.module_count >= 10);

  // 2. /v1/tools?format=openai|claude|gemini|mcp (+ filters + validation)
  const openaiTools = await fetchTools({ baseUrl, format: 'openai' });
  assert.equal(openaiTools.ok, true);
  assert.equal(openaiTools.tool_count, 22);
  assert.equal(openaiTools.tools[0].type, 'function');

  const claudeTools = await starterClient.fetchTools({ format: 'claude', module: 'android-prolab' });
  assert.equal(claudeTools.ok, true);
  assert.equal(claudeTools.tool_count, 1);
  assert.equal(claudeTools.tools[0].name, 'dexmond_android_apk_inspect');
  assert.ok(claudeTools.tools[0].input_schema.properties.apk_b64);

  const geminiTools = await starterClient.fetchTools({ format: 'gemini', module: 'sentinel' });
  assert.equal(geminiTools.ok, true);
  assert.equal(geminiTools.tool_count, 3);
  assert.ok(Array.isArray(geminiTools.functionDeclarations));

  const mcpTools = await fetchTools({ baseUrl, format: 'mcp', tier: 'basic' });
  assert.equal(mcpTools.ok, true);
  assert.ok(mcpTools.tool_count >= 9);
  assert.equal(mcpTools.tools[0].annotations.readOnlyHint, true);

  await assert.rejects(
    () => fetchTools({ baseUrl, format: 'invalid-format' }),
    (err) => err instanceof DexmondError && err.status === 400
  );

  // 3. /v1/billing/economics
  const econ = await getBillingEconomics({ baseUrl });
  assert.equal(econ.currency, 'EUR');
  assert.equal(econ.service_count, 22);
  assert.equal(econ.plans.length, 3);
  const econViaClient = await starterClient.getBillingEconomics();
  assert.equal(econViaClient.service_count, 22);

  // 4. B-12 verifyPilotRelease (valid simulation + Gate 7 aircraft refusal)
  const artifactBuf = Buffer.from('neuropilot-x-v3.5-sim-artifact', 'utf8');
  const artifactSha = crypto.createHash('sha256').update(artifactBuf).digest('hex');
  const chain = buildTelemetryChain([
    { seq: 0, alt_m: 10.0, mode: 'SIM_TAKEOFF' },
    { seq: 1, alt_m: 15.0, mode: 'SIM_CRUISE' },
  ]);

  const b12Pass = await starterClient.verifyPilotRelease({
    target_environment: 'simulation',
    manifest: {
      pilot_name: 'neuropilot-x-goto-sim',
      version: '3.5.0',
      stage: 'simulation',
      artifact_sha256: artifactSha,
    },
    artifact_b64: artifactBuf.toString('base64'),
    telemetry_chain: chain,
  }, { signReceipt: true });
  assert.equal(b12Pass.ok, true);
  assert.equal(b12Pass.service_id, 'B-12');
  assert.equal(b12Pass.output.approved_for_target, true);
  assert.equal(b12Pass.output.simulation_only, true);
  assert.equal(b12Pass.output.flight_certified, false);
  assert.equal(b12Pass.output.artifact_digest_verified, true);
  assert.equal(b12Pass.output.telemetry_chain.intact, true);
  assert.ok(b12Pass.proof_receipt);

  const b12Gate7 = await starterClient.verifyPilotRelease({
    target_environment: 'real_aircraft',
    manifest: {
      pilot_name: 'neuropilot-x-goto-sim',
      version: '3.5.0',
      stage: 'simulation',
      artifact_sha256: artifactSha,
    },
  });
  assert.equal(b12Gate7.output.approved_for_target, false);
  assert.ok(b12Gate7.output.findings.some((f) => f.code === 'SIMULATION_ONLY_REFUSES_AIRCRAFT'));

  // 5. B-13 inspectApk (clean APK + risky APK)
  const cleanApk = buildZip([
    { name: 'AndroidManifest.xml', content: '<manifest package="com.dexmond.clean"><application android:debuggable="false"/></manifest>', deflate: true },
    { name: 'classes.dex', content: 'dex\n035\0' },
    { name: 'resources.arsc', content: 'ARSC' },
    { name: 'lib/arm64-v8a/libnative.so', content: 'ELF' },
    { name: 'META-INF/CERT.RSA', content: 'MOCKCERT' },
  ], { includeApkSigBlockV2: true });

  const b13Clean = await starterClient.inspectApk({
    filename: 'clean-release.apk',
    apk_b64: cleanApk.toString('base64'),
  });
  assert.equal(b13Clean.ok, true);
  assert.equal(b13Clean.service_id, 'B-13');
  assert.equal(b13Clean.output.is_valid_apk, true);
  assert.equal(b13Clean.output.verdict, 'LOW_RISK');
  assert.equal(b13Clean.output.static_analysis_only, true);
  assert.equal(b13Clean.output.executed_on_device, false);

  const rawFakeKey = 'AKIAIOSFODNN7EXAMPLE';
  const riskyApk = buildZip([
    { name: 'AndroidManifest.xml', content: '<manifest><uses-permission android:name="android.permission.READ_SMS"/><application android:debuggable="true"/></manifest>', deflate: true },
    { name: 'classes.dex', content: 'dex\n035\0' },
    { name: 'assets/config.json', content: JSON.stringify({ key: rawFakeKey }), deflate: true },
    { name: '../evil.sh', content: '#!/bin/sh' },
  ]);
  const b13Risky = await starterClient.inspectApk(riskyApk.toString('base64'));
  assert.equal(b13Risky.output.verdict, 'CRITICAL_RISK');
  assert.ok(!JSON.stringify(b13Risky.output).includes(rawFakeKey));

  // 6. I-06 planDroneRoute + I-05 validateDroneMission (piped + Starter tier gate check)
  await assert.rejects(
    () => starterClient.validateDroneMission({ waypoints: [{ x: 0, y: 0, z: 10 }, { x: 10, y: 0, z: 10 }] }),
    (err) => err instanceof DexmondError && err.status === 403 && err.code === 'PLAN_UPGRADE_REQUIRED'
  );

  const obstacle = { x: 10, y: 0, z: 10, radius_m: 3 };
  const i06 = await proClient.planDroneRoute({
    start: { x: 0, y: 0, z: 10 },
    goal: { x: 20, y: 0, z: 10 },
    obstacles: [obstacle],
    bounds: { min_x: -5, max_x: 25, min_y: -15, max_y: 15, min_z: 2, max_z: 25 },
    resolution_m: 2.0,
    clearance_m: 2.5,
  });
  assert.equal(i06.ok, true);
  assert.equal(i06.service_id, 'I-06');
  assert.equal(i06.output.path_found, true);
  assert.equal(i06.output.simulation_only, true);
  assert.ok(i06.output.waypoints.length >= 2);

  const i05 = await proClient.validateDroneMission({
    waypoints: i06.output.waypoints,
    geofence: [
      { x: -10, y: -20 },
      { x: 30, y: -20 },
      { x: 30, y: 20 },
      { x: -10, y: 20 },
    ],
    obstacles: [obstacle],
    envelope: { min_alt_m: 1, max_alt_m: 100, max_speed_mps: 12, min_clearance_m: 1.5 },
    battery: { capacity_wh: 120, reserve_pct: 20, hover_cruise_watts: 220 },
    failsafes: { rth: true, geofence_breach: 'rth', link_loss: 'rth', low_battery: 'land' },
  });
  assert.equal(i05.ok, true);
  assert.equal(i05.service_id, 'I-05');
  assert.equal(i05.output.passed, true);
  assert.equal(i05.output.simulation_only, true);
  assert.equal(i05.output.flight_certified, false);

  // 7. I-08 compileSentinelPolicy
  const i08 = await starterClient.compileSentinelPolicy({
    policy_name: 'sdk-edge-zero-trust',
    namespace: 'prod',
    pod_selector: { app: 'gateway' },
    targets: ['nftables', 'kubernetes', 'ufw'],
    rules: [
      { id: 'https', direction: 'ingress', action: 'allow', protocol: 'tcp', cidr: '0.0.0.0/0', port: 443, comment: 'Public HTTPS' },
      { id: 'ssh-vpn', direction: 'ingress', action: 'allow', protocol: 'tcp', cidr: '10.10.0.0/24', port: 22, comment: 'VPN SSH' },
      { id: 'dns-out', direction: 'egress', action: 'allow', protocol: 'udp', cidr: '1.1.1.1/32', port: 53 },
    ],
  });
  assert.equal(i08.ok, true);
  assert.equal(i08.service_id, 'I-08');
  assert.equal(i08.output.audit_passed, true);
  assert.ok(i08.output.compiled.nftables.includes('ct state invalid drop'));
  assert.ok(i08.output.compiled.kubernetes.includes('kind: NetworkPolicy'));
  assert.ok(i08.output.compiled.ufw.includes('ufw default deny incoming'));

  // 8. E-08 evaluateNeuropilotSim (sync + async wait: true)
  const simParams = {
    waypoints: [
      { x: 0, y: 0, z: 12 },
      { x: 15, y: 0, z: 12 },
      { x: 15, y: 15, z: 12 },
    ],
    obstacles: [{ x: 30, y: 30, z: 12, radius_m: 2 }],
    wind_mps: 2.0,
    sensor_drift_m: 0.2,
    seed: 20261205,
  };
  const e08Sync = await entClient.evaluateNeuropilotSim(simParams);
  assert.equal(e08Sync.ok, true);
  assert.equal(e08Sync.service_id, 'E-08');
  assert.equal(e08Sync.output.simulation_only, true);
  assert.equal(e08Sync.output.flight_certified, false);
  assert.equal(e08Sync.output.krittr_ip_exposed, false);
  assert.equal(e08Sync.output.qualification_summary.legs_completed, 2);

  const e08Async = await entClient.evaluateNeuropilotSim(simParams, { wait: true });
  assert.equal(e08Async.status, 'completed');
  assert.equal(e08Async.service_id, 'E-08');
  assert.equal(e08Async.output.seed, 20261205);
  assert.equal(e08Async.output.qualification_summary.legs_completed, 2);

  // 9. DexmondClient unified delegators work cleanly without breaking legacy baseUrl
  const hybridClient = new DexmondClient({ apiKey: starterKey, unifiedBaseUrl: baseUrl });
  assert.equal(hybridClient.baseUrl, 'https://dexmond.com');
  const viaHybrid = await hybridClient.getBillingEconomics();
  assert.equal(viaHybrid.service_count, 22);
  const b12ViaHybrid = await hybridClient.verifyPilotRelease({
    manifest: { pilot_name: 'hybrid-check', version: '1.0.0', stage: 'simulation', artifact_sha256: artifactSha },
    target_environment: 'simulation',
  });
  assert.equal(b12ViaHybrid.output.approved_for_target, true);

  // 10. Real MCP v2.3.0 stdio tool execution against live local unified API v1.4
  const mcpResp = await runMcpCalls({
    unifiedBaseUrl: baseUrl,
    apiKey: proKey,
    requests: [
      { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'dexmond_unified_tools_discover', arguments: { format: 'mcp', module: 'autodrone-rta' } } },
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'dexmond_pilot_release_verify', arguments: { target_environment: 'simulation', manifest: { pilot_name: 'mcp-sim', version: '2.3.0', stage: 'simulation', artifact_sha256: artifactSha } } } },
      { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'dexmond_drone_route_plan', arguments: { start: { x: 0, y: 0, z: 10 }, goal: { x: 10, y: 0, z: 10 }, resolution_m: 2 } } },
      { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'dexmond_drone_mission_validate', arguments: { waypoints: [{ x: 0, y: 0, z: 10 }, { x: 10, y: 0, z: 10 }], failsafes: { rth: true, geofence_breach: 'rth', link_loss: 'rth', low_battery: 'land' } } } },
    ],
  });
  const mcpDisc = JSON.parse(mcpResp.get(1).result.content[0].text);
  assert.equal(mcpResp.get(1).result.isError, false);
  assert.equal(mcpDisc.tool_count, 4);

  const mcpB12 = JSON.parse(mcpResp.get(2).result.content[0].text);
  assert.equal(mcpResp.get(2).result.isError, false);
  assert.equal(mcpB12.output.approved_for_target, true);

  const mcpI06 = JSON.parse(mcpResp.get(3).result.content[0].text);
  assert.equal(mcpResp.get(3).result.isError, false);
  assert.equal(mcpI06.output.path_found, true);

  const mcpI05 = JSON.parse(mcpResp.get(4).result.content[0].text);
  assert.equal(mcpResp.get(4).result.isError, false);
  assert.equal(mcpI05.output.passed, true);

  console.log(
    `JS UNIFIED API v1.4 E2E PASS: /v1/modules (${unifiedMods.operation_count} ops), `
    + `/v1/tools (openai=${openaiTools.tool_count}, claude=${claudeTools.tool_count}, gemini=${geminiTools.tool_count}, mcp=${mcpTools.tool_count}), `
    + `/v1/billing/economics (${econ.service_count} svcs), B-12, B-13, I-05, I-06, I-08, E-08 (sync+async), & MCP v2.3.0 live stdio calls verified on ${baseUrl}`
  );
} finally {
  gw.server.close();
}

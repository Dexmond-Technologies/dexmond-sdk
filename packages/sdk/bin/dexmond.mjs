#!/usr/bin/env node
/**
 * Official Dexmond CLI v3.5.2 — Zero-Dependency Wrangler-Grade Terminal Interface
 * Access Dexmond Commercial API, Unified API v1.4, Module Discovery & Local Loopback Bridge Diagnostics.
 *
 * Config priority: DEXMOND_API_KEY env -> ~/.dexmond/config.json (chmod 0600, created via `dexmond init`)
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DexmondClient } from '../index.mjs';
import { DexmondUnifiedClient } from '../unified.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONFIG_PATH = process.env.DEXMOND_CONFIG_PATH || path.join(os.homedir(), '.dexmond', 'config.json');
const [, , cmd = 'help', ...args] = process.argv;

function out(obj) {
  process.stdout.write(JSON.stringify(obj, null, 2) + '\n');
}

function readConfig() {
  if (!fs.existsSync(CONFIG_PATH)) return {};
  try {
    return JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
  } catch (err) {
    process.stderr.write(`Warning: ignoring unreadable config ${CONFIG_PATH}: ${err?.message || err}\n`);
    return {};
  }
}

function readFileOrText(arg) {
  if (!arg) return '';
  if (fs.existsSync(arg) && fs.statSync(arg).isFile()) return fs.readFileSync(arg, 'utf8');
  return arg;
}

function isLoopbackUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || '').trim());
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    if (u.username || u.password) return false;
    const h = u.hostname.toLowerCase();
    return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '[::1]';
  } catch (_) {
    return false;
  }
}

async function probeUrl(url, timeoutMs = 4000) {
  const t0 = Date.now();
  try {
    const res = await fetch(url, {
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
      json = null;
    }
    return { reachable: true, status: res.status, ok: res.ok, latency_ms: Date.now() - t0, json };
  } catch (err) {
    return { reachable: false, status: 0, ok: false, latency_ms: Date.now() - t0, error: String(err.message || err) };
  }
}

async function runDoctor(client) {
  const checks = [];
  const nodeMajor = Number(process.versions.node.split('.')[0] || 0);
  checks.push({
    check: 'node_runtime',
    status: nodeMajor >= 18 ? 'pass' : 'fail',
    version: process.version,
    note: nodeMajor >= 24 ? 'Node 24+ native FIPS-203/204 OpenSSL 3.5 ready' : 'Node 18+ OK (upgrade to Node 24+ for native PQ crypto in Unified API)',
  });

  // Credential check (NEVER prints any secret value)
  let configPerms = null;
  if (fs.existsSync(CONFIG_PATH)) {
    try {
      const mode = fs.statSync(CONFIG_PATH).mode & 0o777;
      configPerms = '0' + mode.toString(8);
    } catch (err) {
      configPerms = `unreadable(${err?.code || 'error'})`;
    }
  }
  const hasKey = Boolean(client.apiKey);
  const validFormat = hasKey && client.apiKey.startsWith('dx_live_');
  checks.push({
    check: 'api_key_config',
    status: validFormat ? 'pass' : 'warn',
    configured: hasKey,
    source: process.env.DEXMOND_API_KEY ? 'env:DEXMOND_API_KEY' : (fs.existsSync(CONFIG_PATH) ? CONFIG_PATH : 'none'),
    config_permissions: configPerms,
    note: validFormat
      ? (configPerms && configPerms !== '0600' ? `Key present; tighten ${CONFIG_PATH} to chmod 0600` : 'API key configured (prefix dx_live_)')
      : 'Not set — run `dexmond init --key dx_live_...` or register free at https://dexmond.com/register.php',
  });

  // Live public module discovery probe
  const modulesUrl = `${client.baseUrl.replace(/\/+$/, '')}/api/v1/modules.php`;
  const modProbe = await probeUrl(modulesUrl, 6000);
  checks.push({
    check: 'commercial_module_discovery',
    status: modProbe.ok && modProbe.json?.ok ? 'pass' : 'fail',
    url: modulesUrl,
    http_status: modProbe.status,
    latency_ms: modProbe.latency_ms,
    module_count: modProbe.json?.module_count ?? null,
    latest_mcp: modProbe.json?.mcp_package ?? null,
    latest_sdks: modProbe.json?.sdk_packages ?? null,
  });

  // Optional Unified API probe
  const unifiedBase = (process.env.DEXMOND_UNIFIED_API_URL || 'https://api.dexmond.com').replace(/\/+$/, '');
  const unifiedProbe = await probeUrl(`${unifiedBase}/v1/health`, 5000);
  checks.push({
    check: 'unified_api_health',
    status: unifiedProbe.ok ? 'pass' : 'warn',
    url: `${unifiedBase}/v1/health`,
    http_status: unifiedProbe.status,
    latency_ms: unifiedProbe.latency_ms,
    api_version: unifiedProbe.json?.version ?? unifiedProbe.json?.api_version ?? null,
    note: unifiedProbe.ok ? 'Unified API v1.4 reachable' : 'Optional Unified API /v1/health not active at this endpoint (Commerce Gateway remains primary)',
  });

  // Optional loopback edge bridges (SSRF-safe: strictly 127.0.0.1 / localhost / [::1])
  for (const [label, envVar, defaultUrl] of [
    ['prolab_local_bridge', 'PROLAB_BRIDGE_URL', 'http://127.0.0.1:18765'],
    ['sentinel_edge_bridge', 'SENTINEL_BRIDGE_URL', 'http://127.0.0.1:18766'],
  ]) {
    const raw = (process.env[envVar] || defaultUrl).replace(/\/+$/, '');
    if (!isLoopbackUrl(raw)) {
      checks.push({ check: label, status: 'fail', url: raw, note: `SSRF_BLOCKED: ${envVar} must target loopback only (127.0.0.1/localhost/[::1])` });
      continue;
    }
    const p = await probeUrl(`${raw}/v1/health`, 1500);
    checks.push({
      check: label,
      status: p.ok ? 'pass' : 'info',
      url: `${raw}/v1/health`,
      running: p.ok,
      latency_ms: p.latency_ms,
      version: p.json?.version ?? null,
      mutations_enabled: p.json?.mutations_enabled ?? p.json?.enforce_enabled ?? null,
      note: p.ok ? 'Local loopback bridge online' : 'Not running locally (optional — start when using local hardware/firewall edge tools)',
    });
  }

  // Optional live authenticated echo if key present
  if (validFormat) {
    try {
      const echo = await client.echo();
      checks.push({
        check: 'authenticated_balance',
        status: echo?.ok ? 'pass' : 'fail',
        plan: echo?.plan ?? echo?.data?.plan ?? null,
        available_credits: echo?.available_credits ?? echo?.data?.available_credits ?? null,
      });
    } catch (err) {
      checks.push({ check: 'authenticated_balance', status: 'fail', error: String(err.message || err), http_status: err.status || 0 });
    }
  }

  const failed = checks.filter((c) => c.status === 'fail').length;
  return {
    ok: failed === 0,
    cli_version: '3.5.2',
    passed: checks.filter((c) => c.status === 'pass').length,
    warnings: checks.filter((c) => c.status === 'warn').length,
    failed,
    checks,
  };
}

async function runMcpCheck(targetUrl, apiKey) {
  const rawBase = String(targetUrl || process.env.DEXMOND_UNIFIED_API_URL || 'https://api.dexmond.com')
    .trim()
    .replace(/\/+$/, '')
    .replace(/\/v1\/mcp$|\/mcp$/, '');
  const u = new DexmondUnifiedClient({ baseUrl: rawBase, apiKey });
  const t0 = Date.now();
  const init = await u.mcpInitialize({ name: 'dexmond-cli', version: '3.6.1' });
  const tools = await u.mcpListTools();
  const secretArgRe = /^(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|private[_-]?key)$/i;
  const missingAnnotations = [];
  const credentialArgWarnings = [];
  let readOnlyCount = 0;
  let mutatingCount = 0;
  for (const t of tools) {
    const ann = t && t.annotations;
    if (!ann || typeof ann.readOnlyHint !== 'boolean' || typeof ann.destructiveHint !== 'boolean') {
      missingAnnotations.push(t?.name || '(unnamed)');
    } else if (ann.readOnlyHint) {
      readOnlyCount += 1;
    } else {
      mutatingCount += 1;
    }
    const props = t?.inputSchema?.properties || {};
    for (const k of Object.keys(props)) {
      if (secretArgRe.test(k)) credentialArgWarnings.push(`${t?.name || '(unnamed)'}.${k}`);
    }
  }
  return {
    ok: missingAnnotations.length === 0 && credentialArgWarnings.length === 0,
    endpoint: `${rawBase}/v1/mcp`,
    latency_ms: Date.now() - t0,
    protocol_version: init?.protocolVersion || null,
    server_info: init?.serverInfo || null,
    tool_count: tools.length,
    annotated_count: tools.length - missingAnnotations.length,
    read_only_count: readOnlyCount,
    mutating_count: mutatingCount,
    missing_annotations: missingAnnotations,
    credential_arg_warnings: credentialArgWarnings,
  };
}

async function main() {
  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    console.log(`Dexmond CLI v3.6.1 — Operational Infrastructure for AI Agents
Setup & Diagnostics:
  dexmond init --key dx_live_... [--base https://dexmond.com]
  dexmond doctor                   Verify Node runtime, API key, live modules & loopback bridges
  dexmond modules [module_id]      Discover verified commercial modules & safety classifications
  dexmond mcp-check [url]          Verify a Streamable-HTTP MCP server (annotations & key-leak audit)
  dexmond mcp-audit <file.json>    Audit an MCP tools/list JSON manifest via shield.mcp_audit
  dexmond balance                  Check plan & available prepaid credits
  dexmond status                   Check live platform & feed telemetry
  dexmond catalog                  List all active Dexmond API products
  dexmond install-mcp              Print Claude / Cursor / Antigravity MCP JSON

Security & Forensics:
  dexmond dlp "<text|file>"        Shield DLP & GDPR PII secret scanner
  dexmond prompt-guard "<text>"    Shield AI prompt injection firewall
  dexmond domain <example.com>     External TLS / DNS / security header grader
  dexmond mie <file-path>          DEXMOND MIE V1.0 static malware scan
  dexmond hash <md5|sha1|sha256>   MIE hash reputation lookup
  dexmond apk <apk-path>           Android ProLab static APK security audit
  dexmond encrypt "<text>" "<pw>"  CypherNight zero-persistence AES-256-GCM
  dexmond decrypt '<env>' "<pw>"   CypherNight envelope decryption
  dexmond sign "<message>"         CypherNight Ed25519 detached signature

Engineering, Compliance & Analytics:
  dexmond sql-audit "<sql|file>"   Agent SQL-Alpha SQLi & PostgreSQL RLS audit
  dexmond gdpr "<text|file>"       Agent Law EU GDPR & EU AI Act screener
  dexmond elysium <alt> [kg] [m2]  Project Elysium LEO orbital decay forecast
  dexmond sentinel '<rules-json>'  Sentinel 2.0 UFW/nftables/WAF compiler
  dexmond intellidex <SYM> <p,...> IntelliDex quant analytics [Analysis Only]

Jobs & Universal Caller:
  dexmond jobs [job-uuid]          List or inspect Tier-B async worker jobs
  dexmond call <svc> <op> '<json>' Invoke any Dexmond commercial API operation`);
    return;
  }

  if (cmd === 'init') {
    let key = '';
    let base = '';
    for (let i = 0; i < args.length; i++) {
      if ((args[i] === '--key' || args[i] === '-k') && args[i + 1]) key = args[++i];
      else if ((args[i] === '--base' || args[i] === '-b') && args[i + 1]) base = args[++i];
      else if (!key && args[i].startsWith('dx_live_')) key = args[i];
    }
    if (!key || !key.startsWith('dx_live_')) {
      throw new Error('Provide a valid key: dexmond init --key dx_live_... (create one at https://dexmond.com/dashboard.html#developer)');
    }
    const dir = path.dirname(CONFIG_PATH);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const cfg = { apiKey: key, baseUrl: base || 'https://dexmond.com', savedAt: new Date().toISOString() };
    fs.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2) + '\n', { mode: 0o600 });
    fs.chmodSync(CONFIG_PATH, 0o600);
    return out({ ok: true, config_path: CONFIG_PATH, base_url: cfg.baseUrl, note: 'Saved with chmod 0600. Run "dexmond doctor" or "dexmond balance" to verify.' });
  }

  const saved = readConfig();
  const client = new DexmondClient({
    apiKey: process.env.DEXMOND_API_KEY || saved.apiKey || '',
    baseUrl: process.env.DEXMOND_API_BASE || saved.baseUrl || 'https://dexmond.com',
  });

  if (cmd === 'doctor') {
    const report = await runDoctor(client);
    out(report);
    process.exit(report.ok ? 0 : 1);
  }

  if (cmd === 'modules') {
    return out(args[0] ? await client.modules.get(args[0]) : await client.modules.list());
  }

  if (cmd === 'mcp-check') {
    const report = await runMcpCheck(args[0], client.apiKey);
    out(report);
    process.exit(report.ok ? 0 : 1);
  }
  if (cmd === 'mcp-audit') {
    const raw = readFileOrText(args.join(' '));
    return out(await client.shield.mcpAudit(raw));
  }

  if (cmd === 'install-mcp') {
    const mcpPath = path.resolve(__dirname, '../../../mcp/dexmond-mcp/index.mjs');
    return out({
      mcpServers: {
        dexmond: {
          command: 'node',
          args: [mcpPath],
          env: {
            DEXMOND_API_KEY: client.apiKey || 'dx_live_REPLACE_WITH_YOUR_KEY',
            DEXMOND_API_URL: `${client.baseUrl}/api/v1/commerce.php`,
          },
        },
      },
    });
  }

  if (cmd === 'status') return out(await client.status());
  if (cmd === 'echo' || cmd === 'balance') return out(await client.echo());
  if (cmd === 'catalog') return out(await client.catalog());
  if (cmd === 'dlp') return out(await client.shield.dlpScan(readFileOrText(args.join(' '))));
  if (cmd === 'prompt-guard') return out(await client.shield.promptGuard(readFileOrText(args.join(' '))));
  if (cmd === 'domain') return out(await client.shield.domainAudit(args[0] || ''));
  if (cmd === 'hash') return out(await client.mie.hashReputation(args[0] || ''));
  if (cmd === 'mie') {
    const fp = args[0];
    if (!fp || !fs.existsSync(fp)) throw new Error('File path required.');
    return out(await client.mie.scanStatic({ filename: path.basename(fp), content_base64: fs.readFileSync(fp).toString('base64') }));
  }
  if (cmd === 'apk') {
    const fp = args[0];
    if (!fp || !fs.existsSync(fp)) throw new Error('APK/ZIP file path required.');
    return out(await client.prolab.apkInspect(fs.readFileSync(fp).toString('base64')));
  }
  if (cmd === 'encrypt') return out(await client.cyphernight.encrypt({ plaintext: args[0] || '', passphrase: args[1] || '' }));
  if (cmd === 'decrypt') return out(await client.cyphernight.decrypt({ envelope: JSON.parse(args[0] || '{}'), passphrase: args[1] || '' }));
  if (cmd === 'sign') return out(await client.cyphernight.sign({ message: readFileOrText(args.join(' ')) }));
  if (cmd === 'sql-audit') return out(await client.sqlalpha.audit(readFileOrText(args.join(' '))));
  if (cmd === 'gdpr') return out(await client.law.gdprScreen(readFileOrText(args.join(' '))));
  if (cmd === 'elysium') {
    return out(await client.elysium.decayForecast({
      altitude_km: Number(args[0] || 410),
      mass_kg: Number(args[1] || 260),
      area_m2: Number(args[2] || 2.2),
    }));
  }
  if (cmd === 'sentinel') return out(await client.sentinel.policyCompile(JSON.parse(args.join(' ') || '{}')));
  if (cmd === 'intellidex') {
    const symbol = args[0] || 'SERIES';
    const prices = String(args[1] || '').split(',').map(Number).filter((n) => Number.isFinite(n) && n > 0);
    return out(await client.intellidex.analyze({ symbol, prices }));
  }
  if (cmd === 'jobs') return out(args[0] ? await client.jobs.get(args[0]) : await client.jobs.list());
  if (cmd === 'call') {
    const [svc, op, rawJson] = args;
    if (!svc || !op) throw new Error('Usage: dexmond call <service> <operation> [json]');
    return out(await client.call(svc, op, rawJson ? JSON.parse(rawJson) : {}));
  }
  throw new Error(`Unknown command: ${cmd}. Run "dexmond --help".`);
}

main().catch((err) => {
  console.error(JSON.stringify({ ok: false, error: err.message, status: err.status || 1 }, null, 2));
  process.exit(1);
});

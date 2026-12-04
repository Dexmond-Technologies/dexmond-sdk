#!/usr/bin/env node
/**
 * Official Dexmond CLI v3.2 — Zero-Dependency Wrangler-Grade Terminal Interface
 * Access all 41 Dexmond Commercial API capabilities directly from your terminal.
 *
 * Config priority: DEXMOND_API_KEY env -> ~/.dexmond/config.json (chmod 0600, created via `dexmond init`)
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DexmondClient } from '../index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONFIG_PATH = process.env.DEXMOND_CONFIG_PATH || path.join(os.homedir(), '.dexmond', 'config.json');
const [, , cmd = 'help', ...args] = process.argv;

function out(obj) {
  process.stdout.write(JSON.stringify(obj, null, 2) + '\n');
}

function readConfig() {
  try {
    if (fs.existsSync(CONFIG_PATH)) return JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
  } catch (_) {}
  return {};
}

function readFileOrText(arg) {
  if (!arg) return '';
  if (fs.existsSync(arg) && fs.statSync(arg).isFile()) return fs.readFileSync(arg, 'utf8');
  return arg;
}

async function main() {
  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    console.log(`Dexmond CLI v3.2 — One CLI for All 41 Dexmond API Capabilities
Setup:
  dexmond init --key dx_live_... [--base https://dexmond.com]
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
  dexmond polyclaw '<outcomes>'    PolyClaw probability math [Analysis Only]

Jobs & Universal Caller:
  dexmond jobs [job-uuid]          List or inspect Tier-B async worker jobs
  dexmond call <svc> <op> '<json>' Invoke any of the 41 Dexmond API operations`);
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
    return out({ ok: true, config_path: CONFIG_PATH, base_url: cfg.baseUrl, note: 'Saved with chmod 0600. Run "dexmond balance" to verify.' });
  }

  const saved = readConfig();
  const client = new DexmondClient({
    apiKey: process.env.DEXMOND_API_KEY || saved.apiKey || '',
    baseUrl: process.env.DEXMOND_API_BASE || saved.baseUrl || 'https://dexmond.com',
  });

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
  if (cmd === 'polyclaw') return out(await client.polyclaw.analyze({ outcomes: JSON.parse(args.join(' ') || '[]') }));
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

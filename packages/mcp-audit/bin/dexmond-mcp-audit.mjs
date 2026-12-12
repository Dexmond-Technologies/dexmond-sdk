#!/usr/bin/env node
/**
 * dexmond-mcp-audit CLI v1.0.0 (Zero Runtime Dependencies)
 * Usage:
 *   npx dexmond-mcp-audit                           # Auto-discover & audit project MCP configs
 *   npx dexmond-mcp-audit --global                  # Also audit user Cursor/Claude/Windsurf configs
 *   npx dexmond-mcp-audit .cursor/mcp.json          # Audit specific config file(s)
 *   npx dexmond-mcp-audit --tools ./tools.json      # Audit a raw MCP tools/list JSON export
 *   npx dexmond-mcp-audit --stdio "npx -y @dexmond/mcp-server"
 *   npx dexmond-mcp-audit --write-lock              # Write cryptographic mcp-lock.json (zero secrets)
 *   npx dexmond-mcp-audit --verify-lock             # Fail (exit 2) on rug-pull / schema drift
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  SEVERITY_ORDER,
  auditMcpConfig,
  auditToolDefinitions,
  computeTrustScore,
  buildSarifReport,
} from '../lib/analyzer.mjs';
import {
  buildLockfile,
  writeLockfile,
  readLockfile,
  verifyAgainstLockfile,
} from '../lib/lockfile.mjs';
import {
  discoverMcpConfigFiles,
  loadJsonFile,
  probeStdioMcpServer,
  probeRemoteMcpServer,
} from '../lib/discover.mjs';
import { runShadowMcpAudit } from '../lib/shadowScan.mjs';

const VERSION = '1.1.1';
const USE_COLOR = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
const c = (code, txt) => (USE_COLOR ? `\x1b[${code}m${txt}\x1b[0m` : String(txt));

function printHelp() {
  console.log(`dexmond-mcp-audit v${VERSION} — Deterministic MCP Security Auditor & Rug-Pull Lockfile Verifier

Usage:
  dexmond-mcp-audit [paths...] [options]

Options:
  --global               Also scan user-home Cursor, Claude, Windsurf & VS Code MCP configs
  --scan-dir <root>      Recursively scan a multi-repo workspace for Shadow-MCP configs (refuses symlinks)
  --allowlist <file>     Organization allowlist JSON for --scan-dir (flags unapproved Shadow-MCP servers)
  --tools <file>         Audit a JSON file containing MCP tools/list output (array or { tools })
  --stdio <command>      Probe a local stdio MCP server via JSON-RPC tools/list and audit its tools
  --url <https-url>      Probe a remote Streamable-HTTP MCP server via JSON-RPC tools/list
  --write-lock [file]    Write SHA-256 mcp-lock.json (default: mcp-lock.json; zero secret values)
  --verify-lock [file]   Verify current configs/tools against mcp-lock.json (exit 2 on rug-pull)
  --fail-on <level>      Fail exit 1 at severity >= critical|high|medium|low|none (default: high)
  --json                 Emit structured JSON report to stdout
  --sarif <file>         Write SARIF 2.1.0 report for GitHub Code Scanning
  -v, --version          Print version
  -h, --help             Show this help`);
}

function parseCliArgs(argv) {
  const opts = {
    paths: [],
    includeGlobal: false,
    scanDir: null,
    allowlistPath: null,
    toolsFiles: [],
    stdioCmds: [],
    urls: [],
    writeLock: null,
    verifyLock: null,
    failOn: 'high',
    json: false,
    sarifOut: null,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '-v' || a === '--version') opts.version = true;
    else if (a === '--global') opts.includeGlobal = true;
    else if (a === '--scan-dir') opts.scanDir = argv[++i];
    else if (a === '--allowlist') opts.allowlistPath = argv[++i];
    else if (a === '--json') opts.json = true;
    else if (a === '--tools') opts.toolsFiles.push(argv[++i]);
    else if (a === '--stdio') opts.stdioCmds.push(argv[++i]);
    else if (a === '--url') opts.urls.push(argv[++i]);
    else if (a === '--sarif') opts.sarifOut = argv[++i];
    else if (a === '--fail-on') opts.failOn = String(argv[++i] || 'high').toLowerCase();
    else if (a === '--write-lock') {
      const next = argv[i + 1];
      if (next && !next.startsWith('-')) {
        opts.writeLock = next;
        i++;
      } else {
        opts.writeLock = 'mcp-lock.json';
      }
    } else if (a === '--verify-lock') {
      const next = argv[i + 1];
      if (next && !next.startsWith('-')) {
        opts.verifyLock = next;
        i++;
      } else {
        opts.verifyLock = 'mcp-lock.json';
      }
    } else if (!a.startsWith('-')) {
      opts.paths.push(a);
    } else {
      throw new Error(`Unknown option: ${a}`);
    }
  }
  return opts;
}

function sevBadge(sev) {
  if (sev === 'critical') return c('31;1', '[CRITICAL]');
  if (sev === 'high') return c('33;1', '[HIGH]    ');
  if (sev === 'medium') return c('36', '[MEDIUM]  ');
  return c('90', '[LOW]     ');
}

async function main() {
  let opts;
  try {
    opts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }

  if (opts.help) {
    printHelp();
    process.exit(0);
  }
  if (opts.version) {
    console.log(VERSION);
    process.exit(0);
  }

  const findings = [];
  const serversMap = {};
  const toolsByServer = {};
  const scannedSources = [];

  // 1. Discover & audit MCP config files (skip auto-discovery only if explicit non-config probes were requested with no paths)
  const hasExplicitProbesOnly =
    opts.paths.length === 0 &&
    !opts.includeGlobal &&
    !opts.scanDir &&
    (opts.toolsFiles.length > 0 || opts.stdioCmds.length > 0 || opts.urls.length > 0);

  let shadowInventory = null;
  if (opts.scanDir) {
    const shadow = runShadowMcpAudit(opts.scanDir, { allowlistPath: opts.allowlistPath });
    findings.push(...shadow.findings);
    for (const [k, v] of Object.entries(shadow.serversMap)) {
      serversMap[k] = v;
    }
    scannedSources.push(`scan-dir:${opts.scanDir} (${shadow.configFilesFound} config files)`);
    shadowInventory = shadow.inventory;
  } else if (!hasExplicitProbesOnly) {
    const configFiles = discoverMcpConfigFiles({
      explicitPaths: opts.paths,
      includeGlobal: opts.includeGlobal,
    });
    for (const filePath of configFiles) {
      const rel = path.relative(process.cwd(), filePath) || filePath;
      scannedSources.push(rel);
      try {
        const parsed = loadJsonFile(filePath);
        const res = auditMcpConfig(parsed, rel);
        findings.push(...res.findings);
        for (const [sName, sMeta] of Object.entries(res.servers)) {
          serversMap[sName] = sMeta;
        }
      } catch (err) {
        findings.push({
          ruleId: 'MCP_CONFIG_PARSE_ERROR',
          severity: 'medium',
          source: rel,
          message: `Failed to parse JSON config ${rel}: ${err.message}`,
          remediation: 'Fix invalid JSON syntax in MCP configuration file.',
        });
      }
    }
  }

  // 2. Audit explicit --tools JSON exports
  for (const tf of opts.toolsFiles) {
    if (!tf) throw new Error('--tools requires a file path');
    scannedSources.push(tf);
    const parsed = loadJsonFile(tf);
    const tools = Array.isArray(parsed)
      ? parsed
      : (Array.isArray(parsed?.tools) ? parsed.tools : (Array.isArray(parsed?.result?.tools) ? parsed.result.tools : []));
    const serverName = parsed?.serverName || path.basename(tf, path.extname(tf));
    if (!serversMap[serverName]) serversMap[serverName] = { source: tf, command: '', args: [], url: '', envKeys: [], headerKeys: [] };
    toolsByServer[serverName] = tools;
    findings.push(...auditToolDefinitions(tools, { source: tf, serverName }));
  }

  // 3. Opt-in live --stdio probes
  for (const cmd of opts.stdioCmds) {
    if (!cmd) throw new Error('--stdio requires a command string');
    const probed = await probeStdioMcpServer(cmd);
    const serverName = probed.serverInfo?.name || `stdio:${probed.command}`;
    scannedSources.push(`stdio:${cmd}`);
    serversMap[serverName] = {
      source: `stdio:${cmd}`,
      command: probed.command,
      args: probed.args,
      url: '',
      envKeys: [],
      headerKeys: [],
    };
    toolsByServer[serverName] = probed.tools;
    findings.push(...auditToolDefinitions(probed.tools, { source: `stdio:${cmd}`, serverName }));
  }

  // 4. Opt-in live --url probes
  for (const u of opts.urls) {
    if (!u) throw new Error('--url requires an https:// or http:// URL');
    const probed = await probeRemoteMcpServer(u);
    const serverName = new URL(probed.url).host;
    scannedSources.push(probed.url);
    serversMap[serverName] = {
      source: probed.url,
      command: '',
      args: [],
      url: probed.url,
      envKeys: [],
      headerKeys: [],
    };
    toolsByServer[serverName] = probed.tools;
    findings.push(...auditToolDefinitions(probed.tools, { source: probed.url, serverName }));
  }

  // 5. Lockfile generation or verification
  const currentLock = buildLockfile(serversMap, toolsByServer);
  let lockStatus = null;
  let rugPullDetected = false;

  if (opts.writeLock) {
    writeLockfile(opts.writeLock, currentLock);
    lockStatus = { action: 'written', path: opts.writeLock, servers: Object.keys(currentLock.servers).length };
  }

  if (opts.verifyLock) {
    const expectedLock = readLockfile(opts.verifyLock);
    const drifts = verifyAgainstLockfile(expectedLock, currentLock, opts.verifyLock);
    findings.push(...drifts);
    rugPullDetected = drifts.length > 0;
    lockStatus = {
      action: 'verified',
      path: opts.verifyLock,
      ok: drifts.length === 0,
      driftCount: drifts.length,
    };
  }

  const { score, grade } = computeTrustScore(findings);

  if (opts.sarifOut) {
    const sarif = buildSarifReport(findings, VERSION);
    fs.writeFileSync(opts.sarifOut, JSON.stringify(sarif, null, 2) + '\n', 'utf8');
  }

  const report = {
    tool: 'dexmond-mcp-audit',
    version: VERSION,
    scannedSources,
    serversAudited: Object.keys(serversMap).length,
    toolsAudited: Object.values(toolsByServer).reduce((sum, arr) => sum + arr.length, 0),
    trustScore: score,
    grade,
    findingsCount: findings.length,
    lockStatus,
    ...(shadowInventory ? { shadowInventory } : {}),
    findings,
  };

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(c('36;1', `\nDexmond MCP Security Audit v${VERSION}`));
    console.log(`Sources: ${scannedSources.length ? scannedSources.join(', ') : '(none found in CWD — pass a path, --global, --tools, --stdio, or --url)'}`);
    console.log(`Servers: ${report.serversAudited} · Tools: ${report.toolsAudited} · Trust Score: ${c(score >= 75 ? '32;1' : '31;1', `${score}/100 (Grade ${grade})`)}`);
    if (lockStatus) {
      if (lockStatus.action === 'written') {
        console.log(c('32', `Lockfile written: ${lockStatus.path} (${lockStatus.servers} server(s), zero secrets stored)`));
      } else {
        console.log(lockStatus.ok
          ? c('32;1', `Lockfile VERIFIED: ${lockStatus.path} (0 rug-pull/drift events)`)
          : c('31;1', `Lockfile FAILED: ${lockStatus.driftCount} rug-pull/drift event(s) vs ${lockStatus.path}`));
      }
    }

    if (findings.length === 0) {
      console.log(c('32', 'PASS — 0 security findings detected.\n'));
    } else {
      console.log('');
      for (const f of findings) {
        const loc = [f.server, f.tool, f.field].filter(Boolean).join(' > ');
        console.log(`${sevBadge(f.severity)} ${c('1', f.ruleId)} (${f.source}${loc ? ` · ${loc}` : ''})`);
        console.log(`           ${f.message}`);
        if (f.remediation) console.log(c('90', `           Fix: ${f.remediation}`));
      }
      console.log('');
    }
  }

  if (rugPullDetected) process.exit(2);

  const threshold = opts.failOn === 'none' ? 99 : (SEVERITY_ORDER[opts.failOn] ?? SEVERITY_ORDER.high);
  const failing = findings.some((f) => (SEVERITY_ORDER[f.severity] ?? 0) >= threshold);
  process.exit(failing ? 1 : 0);
}

main().catch((err) => {
  console.error(`dexmond-mcp-audit error: ${err.message}`);
  process.exit(1);
});

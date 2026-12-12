/**
 * M5.4.2 · Hardened Shadow-MCP Organization / Workspace Scanner (Zero Dependencies)
 *
 * Security invariants:
 *   - Uses lstatSync and NEVER follows symlinks (blocks symlink escape to /etc, ~/.ssh, vaults).
 *   - Enforces strict bounds: maxDepth (10), maxDirs (5000), maxFiles (250), maxFileBytes (256 KiB).
 *   - Strictly read-only: NEVER executes any discovered MCP server command.
 *   - NEVER echoes raw env/header secret values in findings or inventory output.
 */
import fs from 'node:fs';
import path from 'node:path';
import { auditMcpConfig } from './analyzer.mjs';

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'vendor',
  '.venv',
  'venv',
  '__pycache__',
  'target',
  '.next',
  '.nuxt',
]);

const EXACT_MCP_FILENAMES = new Set([
  'mcp.json',
  '.mcp.json',
  'mcp_config.json',
  'claude_desktop_config.json',
]);

const AGENT_CONFIG_DIRS = new Set(['.cursor', '.vscode', '.windsurf', '.claude', '.cline', '.roo']);

const DEFAULT_MAX_DEPTH = 10;
const DEFAULT_MAX_DIRS = 5000;
const DEFAULT_MAX_FILES = 250;
const DEFAULT_MAX_FILE_BYTES = 256 * 1024;

function isCandidateMcpConfig(fileName, parentDirName) {
  const lower = fileName.toLowerCase();
  if (!lower.endsWith('.json')) return false;
  if (EXACT_MCP_FILENAMES.has(lower)) return true;
  if (AGENT_CONFIG_DIRS.has(parentDirName.toLowerCase()) && lower.includes('mcp')) return true;
  return false;
}

/**
 * Safely discover MCP configuration files across a multi-repo directory tree without following symlinks.
 */
export function scanWorkspaceForMcpConfigs(rootDir, options = {}) {
  const absRoot = path.resolve(rootDir);
  if (!fs.existsSync(absRoot)) {
    throw new Error(`Scan root does not exist: ${rootDir}`);
  }
  const rootStat = fs.lstatSync(absRoot);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new Error(`Scan root must be a real directory (symlinks refused): ${rootDir}`);
  }

  const maxDepth = Number.isInteger(options.maxDepth) ? Math.min(options.maxDepth, 20) : DEFAULT_MAX_DEPTH;
  const maxDirs = Number.isInteger(options.maxDirs) ? Math.min(options.maxDirs, 20000) : DEFAULT_MAX_DIRS;
  const maxFiles = Number.isInteger(options.maxFiles) ? Math.min(options.maxFiles, 1000) : DEFAULT_MAX_FILES;
  const maxFileBytes = Number.isInteger(options.maxFileBytes) ? Math.min(options.maxFileBytes, 1024 * 1024) : DEFAULT_MAX_FILE_BYTES;

  const files = [];
  const skipped = [];
  let dirsVisited = 0;

  const queue = [{ dir: absRoot, depth: 0 }];
  while (queue.length > 0 && dirsVisited < maxDirs && files.length < maxFiles) {
    const { dir, depth } = queue.shift();
    dirsVisited += 1;

    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }

    const parentName = path.basename(dir);
    for (const entry of entries) {
      if (files.length >= maxFiles) break;
      const fullPath = path.join(dir, entry.name);

      // Strict symlink refusal: never follow symlinks outside or inside tree
      let lst;
      try {
        lst = fs.lstatSync(fullPath);
      } catch {
        continue;
      }
      if (lst.isSymbolicLink()) {
        skipped.push({ path: path.relative(absRoot, fullPath), reason: 'symlink_refused' });
        continue;
      }

      if (lst.isDirectory()) {
        if (SKIP_DIRS.has(entry.name) || depth >= maxDepth) continue;
        queue.push({ dir: fullPath, depth: depth + 1 });
      } else if (lst.isFile() && isCandidateMcpConfig(entry.name, parentName)) {
        const rel = path.relative(absRoot, fullPath);
        if (lst.size > maxFileBytes) {
          skipped.push({ path: rel, reason: 'exceeds_max_bytes', bytes: lst.size });
          continue;
        }
        files.push({ absPath: fullPath, relPath: rel, bytes: lst.size });
      }
    }
  }

  return {
    root: absRoot,
    dirsVisited,
    files,
    skipped,
    truncated: queue.length > 0 || files.length >= maxFiles,
  };
}

export function loadAllowlistPolicy(policyPath) {
  const raw = fs.readFileSync(policyPath, 'utf8');
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Invalid allowlist policy JSON: ${policyPath}`);
  }
  return {
    allowedServers: new Set(Array.isArray(parsed.allowedServers) ? parsed.allowedServers.map((s) => String(s).toLowerCase()) : []),
    allowedPackages: new Set(Array.isArray(parsed.allowedPackages) ? parsed.allowedPackages.map((s) => String(s).toLowerCase()) : []),
    allowedDomains: new Set(Array.isArray(parsed.allowedDomains) ? parsed.allowedDomains.map((s) => String(s).toLowerCase()) : []),
  };
}

function serverMatchesAllowlist(name, meta, policy) {
  if (!policy) return true;
  if (policy.allowedServers.has(String(name).toLowerCase())) return true;

  if (meta.url) {
    try {
      const host = new URL(meta.url).hostname.toLowerCase();
      if (policy.allowedDomains.has(host)) return true;
    } catch (err) {
      if (!(err instanceof TypeError)) throw err;
      // Malformed URL cannot match an allowlisted domain; continue to package checks
    }
  }

  if (Array.isArray(meta.args)) {
    const pkgArg = meta.args.find((a) => !String(a).startsWith('-'));
    if (pkgArg) {
      const cleanPkg = String(pkgArg).toLowerCase();
      // Match exact pinned package OR base package name before @version
      const basePkg = cleanPkg.startsWith('@')
        ? '@' + cleanPkg.slice(1).split('@')[0]
        : cleanPkg.split('@')[0];
      if (policy.allowedPackages.has(cleanPkg) || policy.allowedPackages.has(basePkg)) return true;
    }
  }

  return false;
}

/**
 * Audit an entire workspace/org directory for Shadow-MCP configurations and policy violations.
 */
export function runShadowMcpAudit(rootDir, options = {}) {
  const discovery = scanWorkspaceForMcpConfigs(rootDir, options);
  const policy = options.allowlistPolicy || (options.allowlistPath ? loadAllowlistPolicy(options.allowlistPath) : null);

  const findings = [];
  const inventory = [];
  const serversMap = {};

  for (const item of discovery.files) {
    let parsed;
    try {
      parsed = JSON.parse(fs.readFileSync(item.absPath, 'utf8'));
    } catch (err) {
      findings.push({
        ruleId: 'MCP_CONFIG_PARSE_ERROR',
        severity: 'medium',
        source: item.relPath,
        message: `Malformed JSON in discovered MCP config ${item.relPath}: ${err.message}`,
        remediation: 'Fix JSON syntax or remove unused config file.',
      });
      continue;
    }

    const hasServerBlock =
      (parsed && typeof parsed.mcpServers === 'object' && parsed.mcpServers !== null) ||
      (parsed && typeof parsed.servers === 'object' && parsed.servers !== null);
    if (!hasServerBlock) continue;

    const audited = auditMcpConfig(parsed, item.relPath);
    findings.push(...audited.findings);

    for (const [sName, sMeta] of Object.entries(audited.servers)) {
      const approved = serverMatchesAllowlist(sName, sMeta, policy);
      const uniqueKey = `${item.relPath}::${sName}`;
      serversMap[uniqueKey] = sMeta;
      inventory.push({
        source: item.relPath,
        server: sName,
        command: sMeta.command,
        args: sMeta.args,
        url: sMeta.url,
        envKeys: sMeta.envKeys,
        headerKeys: sMeta.headerKeys,
        approved,
      });

      if (policy && !approved) {
        findings.push({
          ruleId: 'MCP_SHADOW_UNAPPROVED_SERVER',
          severity: 'high',
          source: item.relPath,
          server: sName,
          cwe: 'CWE-284',
          message: `Shadow MCP server "${sName}" in ${item.relPath} is not in the organization's approved allowlist.`,
          remediation: 'Remove the unapproved MCP server or register it in your org MCP allowlist after security review.',
        });
      }
    }
  }

  return {
    root: discovery.root,
    dirsVisited: discovery.dirsVisited,
    configFilesFound: discovery.files.length,
    skippedEntries: discovery.skipped,
    truncated: discovery.truncated,
    shadowServersCount: inventory.filter((i) => !i.approved).length,
    totalServersCount: inventory.length,
    inventory,
    serversMap,
    findings,
  };
}

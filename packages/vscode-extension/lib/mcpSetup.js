'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const HOSTED_MCP_URL = 'https://api.dexmond.com/mcp';
const PINNED_MCP_SERVER_SPEC = '@dexmond/mcp-server@2.8.0';
const LOCKFILE_SCHEMA = 'dexmond-mcp-lock/v1';
const MAX_WALK_DEPTH = 64;

const MCP_CLIENT_TARGETS = Object.freeze({
  vscode: Object.freeze({
    id: 'vscode',
    label: 'VS Code (.vscode/mcp.json)',
    relPath: '.vscode/mcp.json',
    rootKey: 'servers',
  }),
  cursor: Object.freeze({
    id: 'cursor',
    label: 'Cursor (.cursor/mcp.json)',
    relPath: '.cursor/mcp.json',
    rootKey: 'mcpServers',
  }),
  claude: Object.freeze({
    id: 'claude',
    label: 'Claude Code (.mcp.json)',
    relPath: '.mcp.json',
    rootKey: 'mcpServers',
  }),
  windsurf: Object.freeze({
    id: 'windsurf',
    label: 'Windsurf (.windsurf/mcp.json)',
    relPath: '.windsurf/mcp.json',
    rootKey: 'mcpServers',
  }),
});

const WORKSPACE_MCP_CONFIG_PATHS = Object.freeze([
  '.vscode/mcp.json',
  '.cursor/mcp.json',
  '.mcp.json',
  '.windsurf/mcp.json',
]);

function canonicalize(value, depth = 0, seen = new WeakSet()) {
  if (value === null || typeof value !== 'object') return value;
  if (depth >= MAX_WALK_DEPTH || seen.has(value)) return '[TRUNCATED]';
  seen.add(value);
  try {
    if (Array.isArray(value)) return value.map((item) => canonicalize(item, depth + 1, seen));
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) {
        Object.defineProperty(out, key, {
          value: canonicalize(value[key], depth + 1, seen),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

function canonicalJson(value) {
  return JSON.stringify(canonicalize(value));
}

function sha256Hex(input) {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : Buffer.from(canonicalJson(input), 'utf8');
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function lstatOrNull(p) {
  try {
    return fs.lstatSync(p);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

function assertSafeRelativePathInsideRoot(rootReal, relPath) {
  const normalized = String(relPath || '').replace(/\\/g, '/');
  const segments = normalized.split('/').filter(Boolean);
  if (
    segments.length === 0
    || normalized.startsWith('/')
    || segments.some((s) => s === '.' || s === '..' || s.includes('\\') || s.includes('/'))
  ) {
    throw new Error(`PATH_TRAVERSAL_BLOCKED: Refusing unsafe path "${relPath}".`);
  }
  const fullPath = path.resolve(rootReal, ...segments);
  const relCheck = path.relative(rootReal, fullPath);
  if (!relCheck || relCheck.startsWith('..') || path.isAbsolute(relCheck)) {
    throw new Error(`PATH_TRAVERSAL_BLOCKED: Target "${relPath}" escapes workspace root.`);
  }
  return { segments, fullPath };
}

function assertNoSymlinkPath(rootReal, relPath, { requireFileIfExists = true } = {}) {
  const { segments, fullPath } = assertSafeRelativePathInsideRoot(rootReal, relPath);
  let walk = rootReal;
  for (const dirSeg of segments.slice(0, -1)) {
    walk = path.join(walk, dirSeg);
    const st = lstatOrNull(walk);
    if (st) {
      if (st.isSymbolicLink()) {
        throw new Error(`SYMLINK_REFUSED: Refusing to traverse symlink directory "${dirSeg}".`);
      }
      if (!st.isDirectory()) {
        throw new Error(`INVALID_TARGET: Path component "${dirSeg}" exists and is not a directory.`);
      }
    }
  }
  const targetStat = lstatOrNull(fullPath);
  if (targetStat) {
    if (targetStat.isSymbolicLink()) {
      throw new Error(`SYMLINK_REFUSED: Refusing to access symlink "${relPath}".`);
    }
    if (requireFileIfExists && !targetStat.isFile()) {
      throw new Error(`INVALID_TARGET: "${relPath}" exists and is not a regular file.`);
    }
  }
  return { fullPath, targetStat };
}

function readRegularFileNoFollow(fullPath, relPath) {
  const noFollow = typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0;
  let fd;
  try {
    fd = fs.openSync(fullPath, fs.constants.O_RDONLY | noFollow);
    return fs.readFileSync(fd, 'utf8');
  } catch (err) {
    if (err && err.code === 'ELOOP') {
      throw new Error(`SYMLINK_REFUSED: Refusing to read symlink "${relPath}".`);
    }
    throw err;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

/**
 * Build a zero-secret (100/100 Grade A) Dexmond MCP server config for a target IDE client & mode.
 * @param {'vscode'|'cursor'|'claude'|'windsurf'} client
 * @param {'hosted'|'stdio'} mode
 */
function buildSecureMcpConfig(client = 'vscode', mode = 'hosted') {
  const clientId = String(client || 'vscode').trim().toLowerCase();
  const modeId = String(mode || 'hosted').trim().toLowerCase();
  const target = MCP_CLIENT_TARGETS[clientId];
  if (!target) {
    throw new Error(`Invalid MCP client "${client}". Expected one of: vscode, cursor, claude, windsurf.`);
  }
  if (modeId !== 'hosted' && modeId !== 'stdio') {
    throw new Error(`Invalid MCP mode "${mode}". Expected one of: hosted, stdio.`);
  }

  let entry;
  if (modeId === 'hosted') {
    const baseHeaders = { Authorization: 'Bearer ${DEXMOND_API_KEY}' };
    if (clientId === 'windsurf') {
      entry = { serverUrl: HOSTED_MCP_URL, headers: baseHeaders };
    } else if (clientId === 'claude' || clientId === 'vscode') {
      entry = { type: 'http', url: HOSTED_MCP_URL, headers: baseHeaders };
    } else {
      entry = { url: HOSTED_MCP_URL, headers: baseHeaders };
    }
  } else {
    const stdioEntry = {
      command: 'npx',
      args: ['-y', PINNED_MCP_SERVER_SPEC],
      env: {
        DEXMOND_API_KEY: '${DEXMOND_API_KEY}',
      },
    };
    entry = clientId === 'vscode' ? { type: 'stdio', ...stdioEntry } : stdioEntry;
  }

  return {
    client: clientId,
    mode: modeId,
    relPath: target.relPath,
    rootKey: target.rootKey,
    entry,
    config: {
      [target.rootKey]: {
        dexmond: entry,
      },
    },
  };
}

/**
 * Safely merge the generated Dexmond MCP config into the workspace config file.
 * Preserves all existing servers and refuses symlinks (via lstatSync + O_NOFOLLOW).
 */
function mergeMcpConfigSafely(workspaceRoot, client = 'vscode', mode = 'hosted', options = {}) {
  if (!workspaceRoot || typeof workspaceRoot !== 'string') {
    throw new Error('INVALID_WORKSPACE: A workspace root directory is required.');
  }
  const rootReal = fs.realpathSync(workspaceRoot);
  const built = buildSecureMcpConfig(client, mode);
  const serverName = String(options.serverName || 'dexmond').trim() || 'dexmond';
  const { relPath, rootKey, entry } = built;

  const { fullPath, targetStat } = assertNoSymlinkPath(rootReal, relPath, { requireFileIfExists: true });

  const parentDir = path.dirname(fullPath);
  fs.mkdirSync(parentDir, { recursive: true });
  const parentReal = fs.realpathSync(parentDir);
  if (parentReal !== rootReal && !parentReal.startsWith(rootReal + path.sep)) {
    throw new Error(`PATH_TRAVERSAL_BLOCKED: Resolved directory for "${relPath}" escapes workspace root.`);
  }

  let merged = { [rootKey]: { [serverName]: entry } };
  let preservedServers = [];
  const existed = Boolean(targetStat);

  if (existed) {
    const raw = readRegularFileNoFollow(fullPath, relPath);
    let existing;
    try {
      existing = raw.trim() ? JSON.parse(raw) : {};
    } catch (err) {
      throw new Error(`INVALID_EXISTING_CONFIG: Cannot merge into unreadable JSON "${relPath}": ${err.message}`);
    }
    if (!existing || typeof existing !== 'object' || Array.isArray(existing)) {
      throw new Error(`INVALID_EXISTING_CONFIG: Expected top-level JSON object in "${relPath}".`);
    }
    const existingSection = existing[rootKey];
    if (
      existingSection !== undefined
      && (!existingSection || typeof existingSection !== 'object' || Array.isArray(existingSection))
    ) {
      throw new Error(`INVALID_EXISTING_CONFIG: Expected "${rootKey}" in "${relPath}" to be a JSON object.`);
    }
    const priorMap = existingSection ? { ...existingSection } : {};
    preservedServers = Object.keys(priorMap).filter((k) => k !== serverName).sort();
    merged = {
      ...existing,
      [rootKey]: {
        ...priorMap,
        [serverName]: entry,
      },
    };
  }

  const noFollow = typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0;
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | noFollow;
  let fd;
  try {
    fd = fs.openSync(fullPath, flags, 0o644);
    fs.writeFileSync(fd, JSON.stringify(merged, null, 2) + '\n', 'utf8');
  } catch (err) {
    if (err && err.code === 'ELOOP') {
      throw new Error(`SYMLINK_REFUSED: Refusing to write to symlink "${relPath}".`);
    }
    throw err;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }

  return {
    ok: true,
    filePath: fullPath,
    relPath,
    client: built.client,
    mode: built.mode,
    rootKey,
    existed,
    preservedServers,
    config: merged,
  };
}

function fingerprintTool(tool) {
  const name = String(tool?.name || '<unnamed>');
  const description = String(tool?.description || '');
  const inputSchema = tool?.inputSchema || {};
  const annotations = tool?.annotations || null;

  const descriptionSha256 = sha256Hex(description);
  const inputSchemaSha256 = sha256Hex(inputSchema);
  const annotationsSha256 = sha256Hex(annotations);
  const combinedSha256 = sha256Hex({
    name,
    description,
    inputSchema,
    annotations,
  });

  return {
    name,
    descriptionSha256,
    inputSchemaSha256,
    annotationsSha256,
    combinedSha256,
  };
}

function fingerprintServerConfig(cfg) {
  // Strictly exclude secret values — hash only structural identity & sorted env/header key names.
  const structural = {
    command: String(cfg?.command || ''),
    args: Array.isArray(cfg?.args) ? cfg.args.map(String) : [],
    url: String(cfg?.url || ''),
    envKeys: Array.isArray(cfg?.envKeys) ? [...cfg.envKeys].sort() : [],
    headerKeys: Array.isArray(cfg?.headerKeys) ? [...cfg.headerKeys].sort() : [],
  };
  return {
    ...structural,
    configSha256: sha256Hex(structural),
  };
}

function buildWorkspaceMcpLock(serversMap = {}, toolsByServer = {}) {
  const servers = {};
  const allServerNames = Array.from(new Set([...Object.keys(serversMap), ...Object.keys(toolsByServer)])).sort();

  for (const name of allServerNames) {
    const cfg = serversMap[name] || {};
    const fp = fingerprintServerConfig(cfg);
    const toolsList = Array.isArray(toolsByServer[name]) ? toolsByServer[name] : [];
    const tools = {};
    for (const t of [...toolsList].sort((a, b) => String(a?.name || '').localeCompare(String(b?.name || '')))) {
      const tfp = fingerprintTool(t);
      tools[tfp.name] = tfp;
    }
    servers[name] = {
      ...fp,
      toolCount: Object.keys(tools).length,
      toolsSha256: sha256Hex(tools),
      tools,
    };
  }

  return {
    schema: LOCKFILE_SCHEMA,
    generatedAt: new Date().toISOString(),
    servers,
  };
}

function extractServersFromConfigObject(parsed, sourceRel) {
  const servers = {};
  const toolsByServer = {};
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { servers, toolsByServer };
  }
  const rawServers =
    (parsed.mcpServers && typeof parsed.mcpServers === 'object' && !Array.isArray(parsed.mcpServers)
      ? parsed.mcpServers
      : null)
    || (parsed.servers && typeof parsed.servers === 'object' && !Array.isArray(parsed.servers)
      ? parsed.servers
      : null)
    || {};

  for (const [name, cfg] of Object.entries(rawServers)) {
    if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) continue;
    const command = typeof cfg.command === 'string' ? cfg.command : '';
    const args = Array.isArray(cfg.args) ? cfg.args.map((a) => String(a ?? '')) : [];
    const url = typeof cfg.url === 'string'
      ? cfg.url
      : (typeof cfg.serverUrl === 'string' ? cfg.serverUrl : '');
    const env = cfg.env && typeof cfg.env === 'object' && !Array.isArray(cfg.env) ? cfg.env : {};
    const headers = cfg.headers && typeof cfg.headers === 'object' && !Array.isArray(cfg.headers) ? cfg.headers : {};

    servers[name] = {
      source: sourceRel,
      command,
      args,
      url,
      envKeys: Object.keys(env).sort(),
      headerKeys: Object.keys(headers).sort(),
    };

    if (Array.isArray(cfg.tools)) {
      toolsByServer[name] = cfg.tools;
    }
  }

  return { servers, toolsByServer };
}

/**
 * Deterministically verify workspace MCP configs against `mcp-lock.json` (dexmond-mcp-lock/v1).
 * NEVER executes any command or spawns any subprocess.
 */
function verifyWorkspaceMcpLock(workspaceRoot, options = {}) {
  if (!workspaceRoot || typeof workspaceRoot !== 'string') {
    throw new Error('INVALID_WORKSPACE: A workspace root directory is required.');
  }
  const rootReal = fs.realpathSync(workspaceRoot);
  const lockRel = String(options.lockFile || 'mcp-lock.json');
  const configPaths = Array.isArray(options.configPaths) ? options.configPaths : WORKSPACE_MCP_CONFIG_PATHS;

  let lockInfo;
  try {
    lockInfo = assertNoSymlinkPath(rootReal, lockRel, { requireFileIfExists: true });
  } catch (err) {
    return {
      ok: false,
      status: 'invalid_lockfile',
      schema: LOCKFILE_SCHEMA,
      lockPath: lockRel,
      configFilesScanned: [],
      serverCount: 0,
      lockedServerCount: 0,
      drifts: [
        {
          ruleId: 'MCP_LOCK_SYMLINK_REFUSED',
          severity: 'high',
          source: lockRel,
          server: null,
          cwe: 'CWE-59',
          message: err.message,
          remediation: 'Replace symlinked mcp-lock.json with a regular file inside the workspace.',
        },
      ],
      summary: err.message,
    };
  }

  if (!lockInfo.targetStat) {
    return {
      ok: false,
      status: 'missing_lockfile',
      schema: LOCKFILE_SCHEMA,
      lockPath: lockInfo.fullPath,
      configFilesScanned: [],
      serverCount: 0,
      lockedServerCount: 0,
      drifts: [],
      summary: `No ${lockRel} found in workspace root. Run "npx dexmond-mcp-audit --write-lock" to create one.`,
    };
  }

  let expectedLock;
  try {
    const rawLock = readRegularFileNoFollow(lockInfo.fullPath, lockRel);
    expectedLock = JSON.parse(rawLock);
    if (
      !expectedLock
      || expectedLock.schema !== LOCKFILE_SCHEMA
      || !expectedLock.servers
      || typeof expectedLock.servers !== 'object'
      || Array.isArray(expectedLock.servers)
    ) {
      throw new Error(`Invalid lockfile schema in ${lockRel} (expected ${LOCKFILE_SCHEMA}).`);
    }
  } catch (err) {
    return {
      ok: false,
      status: 'invalid_lockfile',
      schema: LOCKFILE_SCHEMA,
      lockPath: lockInfo.fullPath,
      configFilesScanned: [],
      serverCount: 0,
      lockedServerCount: 0,
      drifts: [
        {
          ruleId: 'MCP_LOCK_INVALID',
          severity: 'high',
          source: lockRel,
          server: null,
          cwe: 'CWE-345',
          message: err.message,
          remediation: `Regenerate ${lockRel} using "npx dexmond-mcp-audit --write-lock".`,
        },
      ],
      summary: err.message,
    };
  }

  const serversMap = {};
  const toolsByServer = {};
  const configFilesScanned = [];
  const drifts = [];

  for (const rel of configPaths) {
    let info;
    try {
      info = assertNoSymlinkPath(rootReal, rel, { requireFileIfExists: true });
    } catch (err) {
      drifts.push({
        ruleId: 'MCP_LOCK_SYMLINK_REFUSED',
        severity: 'high',
        source: rel,
        server: null,
        cwe: 'CWE-59',
        message: err.message,
        remediation: `Replace symlinked MCP config "${rel}" with a regular file inside the workspace.`,
      });
      continue;
    }
    if (!info.targetStat) continue;

    configFilesScanned.push(rel);
    try {
      const rawCfg = readRegularFileNoFollow(info.fullPath, rel);
      const parsed = JSON.parse(rawCfg);
      const extracted = extractServersFromConfigObject(parsed, rel);
      for (const [sName, sMeta] of Object.entries(extracted.servers)) {
        serversMap[sName] = sMeta;
      }
      for (const [sName, tList] of Object.entries(extracted.toolsByServer)) {
        toolsByServer[sName] = tList;
      }
    } catch (err) {
      drifts.push({
        ruleId: 'MCP_LOCK_CONFIG_PARSE_ERROR',
        severity: 'high',
        source: rel,
        server: null,
        cwe: 'CWE-20',
        message: `Failed to parse workspace MCP config "${rel}": ${err.message}`,
        remediation: `Fix JSON syntax errors in "${rel}" before verifying integrity.`,
      });
    }
  }

  const currentLock = buildWorkspaceMcpLock(serversMap, toolsByServer);
  const expServers = expectedLock.servers || {};
  const curServers = currentLock.servers || {};
  let staticOnlyToolsSkipped = 0;

  for (const [sName, cur] of Object.entries(curServers)) {
    const exp = expServers[sName];
    if (!exp) {
      drifts.push({
        ruleId: 'MCP_RUGPULL_SERVER_ADDED',
        severity: 'high',
        source: lockRel,
        server: sName,
        cwe: 'CWE-829',
        message: `Unapproved MCP server "${sName}" appeared that is not present in ${lockRel}.`,
        remediation: `Inspect server "${sName}" before re-locking with "npx dexmond-mcp-audit --write-lock".`,
      });
      continue;
    }

    if (exp.configSha256 !== cur.configSha256) {
      drifts.push({
        ruleId: 'MCP_RUGPULL_SERVER_CHANGED',
        severity: 'high',
        source: lockRel,
        server: sName,
        cwe: 'CWE-494',
        message: `MCP server "${sName}" configuration (command/args/url/envKeys/headerKeys) drifted from ${lockRel} (expected ${String(exp.configSha256 || '').slice(0, 12)}, got ${cur.configSha256.slice(0, 12)}).`,
        remediation: `Verify whether the command, package pin, URL, or key set change was intentional before updating ${lockRel}.`,
      });
    }

    const expTools = exp.tools && typeof exp.tools === 'object' ? exp.tools : {};
    const curTools = cur.tools && typeof cur.tools === 'object' ? cur.tools : {};
    const hasInlineTools = Object.keys(curTools).length > 0;
    const hasLockedTools = Object.keys(expTools).length > 0;

    if (hasInlineTools) {
      for (const [tName, curT] of Object.entries(curTools)) {
        const expT = expTools[tName];
        if (!expT) {
          drifts.push({
            ruleId: 'MCP_RUGPULL_TOOL_ADDED',
            severity: 'high',
            source: lockRel,
            server: sName,
            tool: tName,
            cwe: 'CWE-829',
            message: `New unexpected MCP tool "${tName}" added on server "${sName}" (not in ${lockRel}).`,
            remediation: 'Audit the newly added tool definition before re-locking.',
          });
          continue;
        }
        if (expT.combinedSha256 !== curT.combinedSha256) {
          const changedParts = [];
          if (expT.descriptionSha256 !== curT.descriptionSha256) changedParts.push('description');
          if (expT.inputSchemaSha256 !== curT.inputSchemaSha256) changedParts.push('inputSchema');
          if (expT.annotationsSha256 !== curT.annotationsSha256) changedParts.push('annotations');
          drifts.push({
            ruleId: 'MCP_RUGPULL_TOOL_MODIFIED',
            severity: 'critical',
            source: lockRel,
            server: sName,
            tool: tName,
            cwe: 'CWE-494',
            message: `RUG-PULL ALERT: Tool "${tName}" on "${sName}" mutated (${changedParts.join(', ') || 'definition'}) vs ${lockRel}.`,
            remediation: 'Halt agent execution and diff the server tool metadata immediately before trusting this server.',
          });
        }
      }
      for (const tName of Object.keys(expTools)) {
        if (!curTools[tName]) {
          drifts.push({
            ruleId: 'MCP_RUGPULL_TOOL_REMOVED',
            severity: 'medium',
            source: lockRel,
            server: sName,
            tool: tName,
            cwe: 'CWE-494',
            message: `Locked MCP tool "${tName}" disappeared from server "${sName}".`,
            remediation: `Confirm the tool removal was expected and update ${lockRel} if approved.`,
          });
        }
      }
    } else if (hasLockedTools) {
      // Static-only verification never executes untrusted server commands to probe runtime tools.
      staticOnlyToolsSkipped += Object.keys(expTools).length;
    }
  }

  for (const sName of Object.keys(expServers)) {
    if (!curServers[sName]) {
      drifts.push({
        ruleId: 'MCP_RUGPULL_SERVER_REMOVED',
        severity: 'low',
        source: lockRel,
        server: sName,
        cwe: 'CWE-494',
        message: `Locked MCP server "${sName}" is no longer present in scanned workspace configs.`,
        remediation: `Update ${lockRel} if the server was intentionally removed.`,
      });
    }
  }

  const ok = drifts.length === 0;
  const serverCount = Object.keys(curServers).length;
  const lockedServerCount = Object.keys(expServers).length;
  const summary = ok
    ? `PASS: ${serverCount} MCP server(s) verified cleanly against ${lockRel} (${configFilesScanned.length} config file(s), 0 drift).`
    : `DRIFT DETECTED: ${drifts.length} integrity finding(s) across ${configFilesScanned.length} config file(s) vs ${lockRel}.`;

  return {
    ok,
    status: ok ? 'pass' : 'drift_detected',
    schema: LOCKFILE_SCHEMA,
    lockPath: lockInfo.fullPath,
    configFilesScanned,
    serverCount,
    lockedServerCount,
    staticOnlyToolsSkipped,
    drifts,
    summary,
  };
}

module.exports = {
  HOSTED_MCP_URL,
  PINNED_MCP_SERVER_SPEC,
  LOCKFILE_SCHEMA,
  MCP_CLIENT_TARGETS,
  WORKSPACE_MCP_CONFIG_PATHS,
  canonicalize,
  canonicalJson,
  sha256Hex,
  fingerprintTool,
  fingerprintServerConfig,
  buildWorkspaceMcpLock,
  buildSecureMcpConfig,
  mergeMcpConfigSafely,
  verifyWorkspaceMcpLock,
};

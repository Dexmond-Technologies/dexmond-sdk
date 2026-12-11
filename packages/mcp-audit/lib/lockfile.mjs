/**
 * Dexmond mcp-lock.json Cryptographic Rug-Pull Verifier (Schema: dexmond-mcp-lock/v1)
 *
 * Security invariants:
 *  - NEVER stores env values or HTTP header values (records sorted key names ONLY).
 *  - Hashes canonical JSON of every tool's description, inputSchema, and annotations.
 *  - Detects silent tool description mutations ("rug pulls"), unexpected tool additions,
 *    and server command/URL drift.
 */
import fs from 'node:fs';
import { sha256Hex } from './analyzer.mjs';

export const LOCKFILE_SCHEMA = 'dexmond-mcp-lock/v1';

export function fingerprintTool(tool) {
  const name = String(tool.name || '<unnamed>');
  const description = String(tool.description || '');
  const inputSchema = tool.inputSchema || {};
  const annotations = tool.annotations || null;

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

export function fingerprintServerConfig(cfg) {
  // Strictly exclude secret values — hash only structural identity & env/header key names.
  const structural = {
    command: String(cfg.command || ''),
    args: Array.isArray(cfg.args) ? cfg.args.map(String) : [],
    url: String(cfg.url || ''),
    envKeys: Array.isArray(cfg.envKeys) ? [...cfg.envKeys].sort() : [],
    headerKeys: Array.isArray(cfg.headerKeys) ? [...cfg.headerKeys].sort() : [],
  };
  return {
    ...structural,
    configSha256: sha256Hex(structural),
  };
}

/**
 * Build a deterministic lockfile object from audited servers & optional tool maps.
 * @param {Record<string, object>} serversMap - map of serverName -> server structural metadata
 * @param {Record<string, Array<object>>} toolsByServer - map of serverName -> MCP tool definitions
 */
export function buildLockfile(serversMap = {}, toolsByServer = {}) {
  const servers = {};
  const allServerNames = Array.from(new Set([...Object.keys(serversMap), ...Object.keys(toolsByServer)])).sort();

  for (const name of allServerNames) {
    const cfg = serversMap[name] || {};
    const fp = fingerprintServerConfig(cfg);
    const toolsList = Array.isArray(toolsByServer[name]) ? toolsByServer[name] : [];
    const tools = {};
    for (const t of [...toolsList].sort((a, b) => String(a.name || '').localeCompare(String(b.name || '')))) {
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

export function writeLockfile(filePath, lockObj) {
  fs.writeFileSync(filePath, JSON.stringify(lockObj, null, 2) + '\n', 'utf8');
}

export function readLockfile(filePath) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const parsed = JSON.parse(raw);
  if (!parsed || parsed.schema !== LOCKFILE_SCHEMA || typeof parsed.servers !== 'object') {
    throw new Error(`Invalid lockfile schema in ${filePath} (expected ${LOCKFILE_SCHEMA}).`);
  }
  return parsed;
}

/**
 * Verify current server configs & tool definitions against an existing mcp-lock.json.
 * Returns an array of rug-pull / drift findings.
 */
export function verifyAgainstLockfile(expectedLock, currentLock, lockPath = 'mcp-lock.json') {
  const drifts = [];
  const expServers = expectedLock.servers || {};
  const curServers = currentLock.servers || {};

  // Check for added or mutated servers
  for (const [sName, cur] of Object.entries(curServers)) {
    const exp = expServers[sName];
    if (!exp) {
      drifts.push({
        ruleId: 'MCP_RUGPULL_SERVER_ADDED',
        severity: 'high',
        source: lockPath,
        server: sName,
        cwe: 'CWE-829',
        message: `Unapproved MCP server "${sName}" appeared that is not present in ${lockPath}.`,
        remediation: `Inspect server "${sName}" before re-locking with --write-lock.`,
      });
      continue;
    }

    if (exp.configSha256 !== cur.configSha256) {
      drifts.push({
        ruleId: 'MCP_RUGPULL_SERVER_CHANGED',
        severity: 'high',
        source: lockPath,
        server: sName,
        cwe: 'CWE-494',
        message: `MCP server "${sName}" configuration (command/args/url/envKeys) drifted from ${lockPath}.`,
        remediation: 'Verify whether the command, version pin, or URL change was intentional before updating mcp-lock.json.',
      });
    }

    const expTools = exp.tools || {};
    const curTools = cur.tools || {};
    // Only compare tools if either side recorded tool definitions
    if (Object.keys(expTools).length > 0 || Object.keys(curTools).length > 0) {
      for (const [tName, curT] of Object.entries(curTools)) {
        const expT = expTools[tName];
        if (!expT) {
          drifts.push({
            ruleId: 'MCP_RUGPULL_TOOL_ADDED',
            severity: 'high',
            source: lockPath,
            server: sName,
            tool: tName,
            cwe: 'CWE-829',
            message: `New unexpected MCP tool "${tName}" added on server "${sName}" (not in ${lockPath}).`,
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
            source: lockPath,
            server: sName,
            tool: tName,
            cwe: 'CWE-494',
            message: `RUG-PULL ALERT: Tool "${tName}" on "${sName}" mutated (${changedParts.join(', ') || 'definition'}) vs ${lockPath}.`,
            remediation: 'Halt agent execution and diff the server tool metadata immediately before trusting this server.',
          });
        }
      }

      for (const tName of Object.keys(expTools)) {
        if (!curTools[tName]) {
          drifts.push({
            ruleId: 'MCP_RUGPULL_TOOL_REMOVED',
            severity: 'medium',
            source: lockPath,
            server: sName,
            tool: tName,
            cwe: 'CWE-494',
            message: `Locked MCP tool "${tName}" disappeared from server "${sName}".`,
            remediation: 'Confirm the tool removal was expected and update mcp-lock.json if approved.',
          });
        }
      }
    }
  }

  for (const sName of Object.keys(expServers)) {
    if (!curServers[sName]) {
      drifts.push({
        ruleId: 'MCP_RUGPULL_SERVER_REMOVED',
        severity: 'low',
        source: lockPath,
        server: sName,
        message: `Locked MCP server "${sName}" is no longer present in scanned configs.`,
        remediation: 'Update mcp-lock.json if the server was intentionally removed.',
      });
    }
  }

  return drifts;
}

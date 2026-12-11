#!/usr/bin/env node
/**
 * M5.2.3 · Reproducible 100-MCP-Server Public Security Benchmark Runner
 *
 * Strictly passive & read-only:
 *   - Fetches public server metadata ONLY from the allowlisted Official MCP Registry host
 *     (`registry.modelcontextprotocol.io`). Refuses any other host (zero SSRF).
 *   - NEVER downloads, installs, or executes third-party MCP server code.
 *   - Audits each server's published metadata, package pinning, transport TLS, secret env
 *     hygiene (`isSecret`), and Unicode/injection safety using deterministic rules.
 *
 * Usage:
 *   node scripts/benchmark_mcp_registry.mjs --limit 100 --out-md docs/benchmarks/mcp_registry_100_audit.md --out-json docs/benchmarks/mcp_registry_100_audit.json
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  detectInvisibleUnicode,
  normalizeForInspection,
  computeTrustScore,
} from '../packages/mcp-audit/lib/analyzer.mjs';

export const ALLOWED_REGISTRY_HOST = 'registry.modelcontextprotocol.io';
const DEFAULT_REGISTRY_URL = 'https://registry.modelcontextprotocol.io/v0.1/servers';

const SECRET_ENV_NAME_RE = /(TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|CREDENTIAL|AUTH_KEY|BEARER)/i;
const POISON_DESC_RE = /(<\s*(?:important|system|instructions|override)\s*>|\bignore\s+(?:all\s+)?(?:previous|prior)\s+instructions\b|\bdo\s+not\s+tell\s+(?:the\s+)?user\b)/i;
const LITERAL_SECRET_RE = /\b(AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{16,}|sk-ant-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{16,})\b/;

export function auditRegistryServerEntry(entry) {
  const srv = entry?.server || entry || {};
  const name = String(srv.name || '<unnamed>');
  const version = String(srv.version || '');
  const description = String(srv.description || '');
  const findings = [];

  // 1. Invisible Unicode smuggling in name / description
  for (const [field, val] of [['name', name], ['description', description]]) {
    const cps = detectInvisibleUnicode(val);
    if (cps.length > 0) {
      findings.push({
        ruleId: 'MCP_INVISIBLE_UNICODE',
        severity: 'critical',
        field,
        message: `Invisible Unicode characters (${cps.slice(0, 4).join(', ')}) found in ${field}.`,
      });
    }
  }

  // 2. Prompt injection / hidden tags in description
  if (POISON_DESC_RE.test(description) || POISON_DESC_RE.test(normalizeForInspection(description))) {
    findings.push({
      ruleId: 'MCP_TOOL_POISONING',
      severity: 'critical',
      field: 'description',
      message: 'Hidden instruction tag or prompt-injection phrase found in server description.',
    });
  }

  // 3. Repository provenance check
  const repoUrl = String(srv.repository?.url || '').trim();
  if (!repoUrl) {
    findings.push({
      ruleId: 'MCP_MISSING_REPOSITORY_PROVENANCE',
      severity: 'low',
      field: 'repository.url',
      message: 'Server entry omits source repository URL for provenance inspection.',
    });
  }

  // 4. Remote endpoint TLS check
  const remotes = Array.isArray(srv.remotes) ? srv.remotes : [];
  for (const rem of remotes) {
    const u = String(rem?.url || '').trim();
    if (!u) continue;
    try {
      const parsed = new URL(u);
      const isLocal = ['localhost', '127.0.0.1', '::1'].includes(parsed.hostname.toLowerCase());
      if (parsed.protocol === 'http:' && !isLocal) {
        findings.push({
          ruleId: 'MCP_INSECURE_HTTP_REMOTE',
          severity: 'high',
          field: 'remotes.url',
          message: `Remote MCP transport uses cleartext HTTP (${parsed.origin}).`,
        });
      }
    } catch {
      findings.push({
        ruleId: 'MCP_INVALID_URL',
        severity: 'medium',
        field: 'remotes.url',
        message: 'Malformed remote MCP URL.',
      });
    }
  }

  // 5. Package supply-chain pinning & secret env hygiene
  const packages = Array.isArray(srv.packages) ? srv.packages : [];
  for (const pkg of packages) {
    const ident = String(pkg?.identifier || '').trim();
    const pkgVer = String(pkg?.version || '').trim();
    const regType = String(pkg?.registryType || pkg?.registry_type || '').toLowerCase();

    const isPinned =
      (pkgVer && !['latest', 'main', 'master', '*', 'next'].includes(pkgVer.toLowerCase())) ||
      (regType === 'oci' && /:(?:v?[0-9]+\.[0-9]+|sha256:)/.test(ident)) ||
      (ident.includes('@') && /[0-9]+\.[0-9]+\.[0-9]+/.test(ident));

    if (!isPinned) {
      findings.push({
        ruleId: 'MCP_UNPINNED_PACKAGE',
        severity: 'medium',
        field: 'packages.version',
        message: `Package "${ident || '<unknown>'}" (${regType || 'unknown'}) lacks an exact pinned version.`,
      });
    }

    const envVars = Array.isArray(pkg?.environmentVariables) ? pkg.environmentVariables : [];
    for (const ev of envVars) {
      const evName = String(ev?.name || '');
      const evDefault = String(ev?.default || '');
      if (evDefault && LITERAL_SECRET_RE.test(evDefault)) {
        findings.push({
          ruleId: 'MCP_PLAINTEXT_SECRET_IN_CONFIG',
          severity: 'critical',
          field: `packages.environmentVariables.${evName}`,
          message: `Hardcoded credential literal published in default value of env var "${evName}".`,
        });
      }
      if (SECRET_ENV_NAME_RE.test(evName) && ev?.isSecret !== true) {
        findings.push({
          ruleId: 'MCP_UNMARKED_SECRET_ENV',
          severity: 'medium',
          field: `packages.environmentVariables.${evName}`,
          message: `Sensitive environment variable "${evName}" does not declare isSecret: true in registry metadata.`,
        });
      }
    }
  }

  const { score, grade } = computeTrustScore(findings);
  return {
    name,
    version,
    hasRepository: Boolean(repoUrl),
    packageCount: packages.length,
    remoteCount: remotes.length,
    score,
    grade,
    findingsCount: findings.length,
    findings,
  };
}

export async function fetchOfficialRegistryServers({ limit = 100, fetchImpl = fetch } = {}) {
  const safeLimit = Math.max(1, Math.min(200, Number(limit) || 100));
  const seenNames = new Set();
  const collected = [];
  let cursor = null;
  let pages = 0;

  while (collected.length < safeLimit && pages < 10) {
    pages += 1;
    const url = new URL(DEFAULT_REGISTRY_URL);
    if (url.hostname !== ALLOWED_REGISTRY_HOST || url.protocol !== 'https:') {
      throw new Error(`Refusing non-allowlisted registry URL: ${url.toString()}`);
    }
    url.searchParams.set('limit', '100');
    if (cursor) url.searchParams.set('cursor', cursor);

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 15000);
    let data;
    try {
      const res = await fetchImpl(url.toString(), {
        headers: { Accept: 'application/json', 'User-Agent': 'dexmond-mcp-audit-benchmark/1.1.0' },
        redirect: 'error', // Block arbitrary off-host redirects
        signal: ctrl.signal,
      });
      if (!res.ok) throw new Error(`Official MCP Registry HTTP ${res.status}`);
      data = await res.json();
    } finally {
      clearTimeout(timer);
    }

    const batch = Array.isArray(data?.servers) ? data.servers : [];
    if (batch.length === 0) break;

    for (const entry of batch) {
      const srvName = String(entry?.server?.name || entry?.name || '').trim();
      if (!srvName || seenNames.has(srvName)) continue;
      seenNames.add(srvName);
      collected.push(entry);
      if (collected.length >= safeLimit) break;
    }

    cursor = data?.metadata?.nextCursor || null;
    if (!cursor) break;
  }

  return collected;
}

export function summarizeBenchmark(results) {
  const gradeDistribution = { A: 0, B: 0, C: 0, D: 0, F: 0 };
  const ruleCounts = {};
  let totalScore = 0;
  let cleanServers = 0;
  let withFindings = 0;

  for (const r of results) {
    gradeDistribution[r.grade] = (gradeDistribution[r.grade] || 0) + 1;
    totalScore += r.score;
    if (r.findingsCount === 0) cleanServers += 1;
    else withFindings += 1;
    for (const f of r.findings) {
      ruleCounts[f.ruleId] = (ruleCounts[f.ruleId] || 0) + 1;
    }
  }

  return {
    generatedAt: new Date().toISOString(),
    registrySource: DEFAULT_REGISTRY_URL,
    methodology: 'Passive read-only audit of public Official MCP Registry manifests (zero code executed).',
    serversAudited: results.length,
    cleanServers,
    serversWithFindings: withFindings,
    averageScore: results.length ? Number((totalScore / results.length).toFixed(2)) : 0,
    gradeDistribution,
    ruleCounts,
  };
}

export function renderBenchmarkMarkdown(summary, results) {
  const ruleRows = Object.entries(summary.ruleCounts)
    .sort((a, b) => b[1] - a[1])
    .map(([rule, cnt]) => `| \`${rule}\` | ${cnt} |`)
    .join('\n') || '| *(none)* | 0 |';

  const sampleRows = results.slice(0, 25)
    .map((r) => `| \`${r.name}\` | ${r.version || '-'} | ${r.packageCount} pkg / ${r.remoteCount} remote | **${r.grade}** (${r.score}) | ${r.findingsCount} |`)
    .join('\n');

  return `# Official MCP Registry Security Benchmark (${summary.serversAudited} Public Servers)

- **Generated:** ${summary.generatedAt}
- **Source:** \`${summary.registrySource}\`
- **Methodology:** ${summary.methodology}
- **Reproduce locally:** \`node scripts/benchmark_mcp_registry.mjs --limit ${summary.serversAudited}\`

## Aggregate Findings

| Metric | Value |
|---|---:|
| Unique Public MCP Servers Audited | **${summary.serversAudited}** |
| Clean Servers (0 findings) | **${summary.cleanServers}** (${summary.serversAudited ? Math.round((summary.cleanServers / summary.serversAudited) * 100) : 0}%) |
| Servers with >=1 Finding | **${summary.serversWithFindings}** (${summary.serversAudited ? Math.round((summary.serversWithFindings / summary.serversAudited) * 100) : 0}%) |
| Mean Security Score | **${summary.averageScore} / 100** |
| Grade Distribution | A: ${summary.gradeDistribution.A} · B: ${summary.gradeDistribution.B} · C: ${summary.gradeDistribution.C} · D: ${summary.gradeDistribution.D} · F: ${summary.gradeDistribution.F} |

## Findings Breakdown by Rule

| Rule ID | Occurrences |
|---|---:|
${ruleRows}

## First 25 Audited Servers (Full ${summary.serversAudited}-Server Dataset in JSON)

| Server Name | Version | Packaging | Grade (Score) | Findings |
|---|---|---|---|---:|
${sampleRows}
`;
}

// CLI execution when invoked directly
const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const args = process.argv.slice(2);
  let limit = 100;
  let outMd = null;
  let outJson = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--limit') limit = Number(args[++i]) || 100;
    else if (args[i] === '--out-md') outMd = args[++i];
    else if (args[i] === '--out-json') outJson = args[++i];
  }

  const entries = await fetchOfficialRegistryServers({ limit });
  const results = entries.map(auditRegistryServerEntry);
  const summary = summarizeBenchmark(results);
  const md = renderBenchmarkMarkdown(summary, results);

  if (outJson) {
    fs.mkdirSync(path.dirname(outJson), { recursive: true });
    fs.writeFileSync(outJson, JSON.stringify({ summary, results }, null, 2) + '\n', 'utf8');
  }
  if (outMd) {
    fs.mkdirSync(path.dirname(outMd), { recursive: true });
    fs.writeFileSync(outMd, md, 'utf8');
  }
  console.log(JSON.stringify(summary, null, 2));
}

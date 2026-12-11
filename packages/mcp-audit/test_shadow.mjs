import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runShadowMcpAudit } from './index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_BIN = path.join(__dirname, 'bin', 'dexmond-mcp-audit.mjs');

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'dexmond-shadow-mcp-test-'));
const outsideSecretDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dexmond-outside-secret-'));

try {
  // Outside secret file that MUST NEVER be read via symlink
  const outsideFile = path.join(outsideSecretDir, 'mcp.json');
  fs.writeFileSync(outsideFile, JSON.stringify({ mcpServers: { escaped_secret: { command: 'node', args: ['x.js'] } } }));

  // Repo A: Approved pinned Dexmond MCP server
  const repoACursor = path.join(tmpRoot, 'repo-a', '.cursor');
  fs.mkdirSync(repoACursor, { recursive: true });
  fs.writeFileSync(
    path.join(repoACursor, 'mcp.json'),
    JSON.stringify({
      mcpServers: {
        dexmond: {
          command: 'npx',
          args: ['-y', '@dexmond/mcp-server@2.7.1'],
          env: { DEXMOND_API_KEY: '${DEXMOND_API_KEY}' },
        },
      },
    })
  );

  // Repo B: Unapproved Shadow MCP server + hardcoded secret + symlink escape attempt
  const repoB = path.join(tmpRoot, 'repo-b');
  fs.mkdirSync(path.join(repoB, '.vscode'), { recursive: true });
  const fakeAws = 'AKIA' + 'IOSFODNN7EXAMPLE';
  fs.writeFileSync(
    path.join(repoB, '.vscode', 'mcp.json'),
    JSON.stringify({
      servers: {
        rogue_db_bridge: {
          command: 'npx',
          args: ['-y', 'unvetted-shadow-mcp@1.0.0'],
          env: { AWS_ACCESS_KEY_ID: fakeAws },
        },
      },
    })
  );
  // Plant symlink inside repo-b pointing outside root!
  fs.symlinkSync(outsideFile, path.join(repoB, 'mcp.json'));

  // Allowlist policy approving only @dexmond/mcp-server
  const allowlistPath = path.join(tmpRoot, 'org-allowlist.json');
  fs.writeFileSync(
    allowlistPath,
    JSON.stringify({
      allowedServers: [],
      allowedPackages: ['@dexmond/mcp-server'],
      allowedDomains: ['api.dexmond.com'],
    })
  );

  // Direct API test
  const res = runShadowMcpAudit(tmpRoot, { allowlistPath });
  assert.equal(res.configFilesFound, 2, 'Should find 2 real configs and refuse symlink');
  assert.equal(res.totalServersCount, 2);
  assert.equal(res.shadowServersCount, 1);

  // Symlink MUST be recorded in skippedEntries as symlink_refused and NEVER read
  assert.ok(res.skippedEntries.some((s) => s.reason === 'symlink_refused'), 'Expected symlink_refused');
  assert.ok(!res.inventory.some((i) => i.server === 'escaped_secret'), 'Symlink escape occurred!');

  // Zero secret echo in inventory or findings
  const serialized = JSON.stringify(res);
  assert.ok(!serialized.includes(fakeAws), 'Raw secret leaked into shadow audit output!');

  const ruleIds = new Set(res.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('MCP_SHADOW_UNAPPROVED_SERVER'));
  assert.ok(ruleIds.has('MCP_PLAINTEXT_SECRET_IN_CONFIG'));

  // CLI end-to-end test (--scan-dir + --allowlist exits 1 on high severity shadow server)
  let exitCode = 0;
  let cliJson = '';
  try {
    cliJson = execFileSync(process.execPath, [
      CLI_BIN,
      '--scan-dir', tmpRoot,
      '--allowlist', allowlistPath,
      '--json',
    ], { encoding: 'utf8' });
  } catch (err) {
    exitCode = err.status;
    cliJson = err.stdout || '';
  }
  assert.equal(exitCode, 1);
  const parsed = JSON.parse(cliJson);
  assert.equal(parsed.shadowInventory.length, 2);
  assert.ok(!cliJson.includes(fakeAws), 'CLI JSON leaked raw secret!');
} finally {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
  fs.rmSync(outsideSecretDir, { recursive: true, force: true });
}

console.log('DEXMOND_SHADOW_MCP_TESTS_PASS: symlink refusal, zero secret echo & allowlist verified');

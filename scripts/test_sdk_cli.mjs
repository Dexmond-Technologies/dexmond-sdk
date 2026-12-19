#!/usr/bin/env node
/**
 * Automated CLI Integration Tests for @dexmond/sdk (`packages/sdk/bin/dexmond.mjs`)
 * Verifies --help, offline commands (install-mcp, init validation), input validation,
 * local loopback mock API calls, and SSRF guard in `doctor` with zero live network secrets.
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditMcpConfig, computeTrustScore } from '../packages/mcp-audit/lib/analyzer.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_BIN = path.join(ROOT, 'packages', 'sdk', 'bin', 'dexmond.mjs');

function runCli(args, env = {}, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_BIN, ...args], {
      cwd: opts.cwd || ROOT,
      env: { ...process.env, DEXMOND_API_KEY: '', ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => { stdout += c.toString('utf8'); });
    child.stderr.on('data', (c) => { stderr += c.toString('utf8'); });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`CLI timed out for args=${JSON.stringify(args)}`));
    }, 10000);
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (status) => {
      clearTimeout(timer);
      resolve({ status, stdout, stderr });
    });
  });
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dexmond-sdk-cli-test-'));
const tmpCfgPath = path.join(tmpDir, 'config.json');

// Local ephemeral loopback mock server for offline integration tests
let mockDegradedMode = false;
let observedDiscoveryAuthHeader = false;

const mockServer = http.createServer((req, res) => {
  if (
    req.url?.startsWith('/v1/openai/models')
    || req.url?.startsWith('/v1/anthropic/models')
    || req.url?.startsWith('/v1/gemini/models')
    || req.url === '/v1/modules'
    || req.url === '/v1/catalog'
    || req.url === '/mcp'
  ) {
    if (req.headers.authorization || req.headers['x-api-key']) {
      observedDiscoveryAuthHeader = true;
    }
  }

  if (req.url === '/api/status.php') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, status: 'operational', source: 'mock-loopback' }));
    return;
  }
  if (req.url && req.url.startsWith('/api/v1/modules.php')) {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, module_count: 12, modules: [{ module_id: 'shield' }] }));
    return;
  }
  if (req.url === '/v1/health') {
    if (mockDegradedMode) {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'degraded', error: 'upstream_unavailable' }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      status: 'ok',
      service: 'dexmond-unified-api',
      version: '1.4.0-mock',
      openai_provider_enabled: true,
      anthropic_provider_enabled: true,
      gemini_provider_enabled: false,
    }));
    return;
  }
  if (req.url === '/v1/catalog') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      api_version: 'v1-frontier',
      release: '1.4.0-mock',
      published_service_count: 43,
      total_catalog_services: 44,
      services: [{ id: 'B-01' }, { id: 'I-11' }],
    }));
    return;
  }
  if (req.url === '/v1/modules') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      ok: true,
      module_count: 15,
      modules: [
        { module_id: 'shield', display_name: 'Dexmond Shield', operations: [] },
        {
          module_id: 'spacexsi',
          display_name: 'SpaceXSI — Text, Search, Imagine, Voice, and Code',
          operations: [
            { service_id: 'I-11', slug: 'spacexsi-text', name: 'SpaceXSI Text (BYOK)', mode: 'sync', credits: 10, tool_name: 'dexmond_spacexsi_text' },
            { service_id: 'I-14', slug: 'spacexsi-video', name: 'SpaceXSI Video (BYOK)', mode: 'async', credits: 12, tool_name: 'dexmond_spacexsi_video' },
          ],
        },
      ],
    }));
    return;
  }
  if (req.url === '/v1/openai/models') {
    if (mockDegradedMode) {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'openai_catalog_down' }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      provider: 'openai',
      source: 'curated_allowlist',
      models: {
        responses: ['gpt-5.4', 'gpt-5.4-mini'],
        embeddings: ['text-embedding-3-small'],
      },
    }));
    return;
  }
  if (req.url === '/v1/anthropic/models') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      ok: true,
      provider: 'anthropic',
      model_count: 2,
      models: [
        { id: 'claude-sonnet-4-6', tier: 'balanced', status: 'active', context_window: 200000, max_output_tokens: 64000 },
        { id: 'claude-opus-5-5', tier: 'flagship', status: 'active', context_window: 1000000, max_output_tokens: 128000 },
      ],
    }));
    return;
  }
  if (req.url === '/v1/gemini/models') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      ok: true,
      provider: 'gemini',
      model_count: 2,
      models: [
        { id: 'gemini-2.5-flash', modality: 'generate', status: 'active', context_window: 1048576, max_output_tokens: 65536 },
        { id: 'gemini-embedding-001', modality: 'embed', status: 'active', context_window: 2048 },
      ],
    }));
    return;
  }
  if (req.url === '/mcp' && req.method === 'POST') {
    let body = '';
    req.on('data', (chunk) => { body += chunk.toString('utf8'); });
    req.on('end', () => {
      let rpc = {};
      try { rpc = JSON.parse(body); } catch { rpc = {}; }
      if (mockDegradedMode) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id ?? 1, error: { code: -32000, message: 'mcp_degraded' } }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (rpc.method === 'initialize') {
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: rpc.id ?? 1,
          result: {
            protocolVersion: '2025-06-18',
            serverInfo: { name: 'dexmond-unified-mcp', version: '1.4.0-mock' },
            capabilities: { tools: {} },
          },
        }));
        return;
      }
      if (rpc.method === 'tools/list') {
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: rpc.id ?? 1,
          result: {
            tools: [
              { name: 'dexmond_discover_modules' },
              { name: 'dexmond_shield_dlp' },
              { name: 'dexmond_prompt_guard' },
            ],
          },
        }));
        return;
      }
      res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id ?? 1, error: { code: -32601, message: 'Method not found' } }));
    });
    return;
  }
  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ ok: false, error: 'not_found' }));
});

await new Promise((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
const { port } = mockServer.address();
const mockBaseUrl = `http://127.0.0.1:${port}`;

try {
  // 1. Help variants (--help, -h, help, no args)
  for (const helpArgs of [['--help'], ['-h'], ['help'], []]) {
    const r = await runCli(helpArgs, { DEXMOND_CONFIG_PATH: tmpCfgPath });
    assert.equal(r.status, 0, `Expected exit 0 for ${JSON.stringify(helpArgs)}, stderr=${r.stderr}`);
    assert.ok(r.stdout.includes('Dexmond CLI v3.11.0'), 'Help output missing v3.11.0 title');
    assert.ok(r.stdout.includes('dexmond init-mcp'), 'Help output missing init-mcp command');
    assert.ok(r.stdout.includes('dexmond models'), 'Help output missing models command');
    assert.ok(r.stdout.includes('dexmond probe'), 'Help output missing probe command');
    assert.ok(r.stdout.includes('dexmond doctor'), 'Help output missing doctor command');
    assert.ok(r.stdout.includes('dexmond install-mcp'), 'Help output missing install-mcp command');
  }

  // 2. Offline install-mcp outputs valid MCP config JSON with placeholder key
  {
    const r = await runCli(['install-mcp'], { DEXMOND_CONFIG_PATH: tmpCfgPath });
    assert.equal(r.status, 0, `install-mcp failed: ${r.stderr}`);
    const doc = JSON.parse(r.stdout);
    assert.equal(doc.mcpServers?.dexmond?.command, 'node');
    assert.equal(doc.mcpServers?.dexmond?.env?.DEXMOND_API_KEY, 'dx_live_REPLACE_WITH_YOUR_KEY');
  }

  // 3. init rejects invalid key prefix & writes valid config when synthetic dx_live_ key provided
  {
    const bad = await runCli(['init', '--key', 'bad_prefix_key'], { DEXMOND_CONFIG_PATH: tmpCfgPath });
    assert.notEqual(bad.status, 0);
    const errDoc = JSON.parse(bad.stderr);
    assert.equal(errDoc.ok, false);
    assert.ok(errDoc.error.includes('dx_live_'));

    const syntheticKey = 'dx_live_' + 'testcli0123456789';
    const good = await runCli(['init', '--key', syntheticKey, '--base', mockBaseUrl], { DEXMOND_CONFIG_PATH: tmpCfgPath });
    assert.equal(good.status, 0, `init failed: ${good.stderr}`);
    const outDoc = JSON.parse(good.stdout);
    assert.equal(outDoc.ok, true);
    assert.equal(outDoc.base_url, mockBaseUrl);
    assert.ok(fs.existsSync(tmpCfgPath));
    if (process.platform !== 'win32') {
      const mode = fs.statSync(tmpCfgPath).mode & 0o777;
      assert.equal(mode, 0o600, `Expected 0600 permissions, got 0${mode.toString(8)}`);
    }
  }

  // 4. Validation errors for unknown command, missing call args, missing file paths
  {
    const unk = await runCli(['totally-unknown-cmd'], { DEXMOND_CONFIG_PATH: tmpCfgPath });
    assert.notEqual(unk.status, 0);
    assert.ok(JSON.parse(unk.stderr).error.includes('Unknown command'));

    const badCall = await runCli(['call', 'shield'], { DEXMOND_CONFIG_PATH: tmpCfgPath });
    assert.notEqual(badCall.status, 0);
    assert.ok(JSON.parse(badCall.stderr).error.includes('Usage: dexmond call'));

    const badMie = await runCli(['mie', path.join(tmpDir, 'does-not-exist.bin')], { DEXMOND_CONFIG_PATH: tmpCfgPath });
    assert.notEqual(badMie.status, 0);
    assert.ok(JSON.parse(badMie.stderr).error.includes('File path required'));

    const badApk = await runCli(['apk', path.join(tmpDir, 'missing.apk')], { DEXMOND_CONFIG_PATH: tmpCfgPath });
    assert.notEqual(badApk.status, 0);
    assert.ok(JSON.parse(badApk.stderr).error.includes('APK/ZIP file path required'));
  }

  // 5. Offline loopback integration for `status` & `modules`
  {
    const st = await runCli(['status'], { DEXMOND_CONFIG_PATH: tmpCfgPath, DEXMOND_API_BASE: mockBaseUrl });
    assert.equal(st.status, 0, `status failed: ${st.stderr}`);
    const stJson = JSON.parse(st.stdout);
    assert.equal(stJson.ok, true);
    assert.equal(stJson.source, 'mock-loopback');

    const mods = await runCli(['modules'], { DEXMOND_CONFIG_PATH: tmpCfgPath, DEXMOND_API_BASE: mockBaseUrl });
    assert.equal(mods.status, 0, `modules failed: ${mods.stderr}`);
    const modsJson = JSON.parse(mods.stdout);
    assert.equal(modsJson.ok, true);
    assert.equal(modsJson.module_count, 12);
  }

  // 6. `doctor` SSRF protection blocks non-loopback bridge URLs offline
  {
    const emptyCfg = path.join(tmpDir, 'no-key.json');
    const docRun = await runCli(['doctor'], {
      DEXMOND_CONFIG_PATH: emptyCfg,
      DEXMOND_API_BASE: mockBaseUrl,
      DEXMOND_UNIFIED_API_URL: mockBaseUrl,
      PROLAB_BRIDGE_URL: 'http://169.254.169.254/latest/meta-data',
      SENTINEL_BRIDGE_URL: mockBaseUrl,
    });
    assert.equal(docRun.status, 1, 'doctor must exit 1 when SSRF bridge URL is blocked');
    const report = JSON.parse(docRun.stdout);
    assert.equal(report.ok, false);
    const prolabCheck = report.checks.find((c) => c.check === 'prolab_local_bridge');
    assert.equal(prolabCheck?.status, 'fail');
    assert.ok(String(prolabCheck?.note || '').includes('SSRF_BLOCKED'));
  }

  // 7. `init-mcp`: ALL 4 clients x 2 modes MUST score 100/100 Grade A (0 findings) in auditMcpConfig()
  {
    const decoySecret = 'dx_live_' + 'DEC0YSECRET0123456789ABCDEF';
    const clientExpectations = [
      { client: 'cursor', relPath: '.cursor/mcp.json', rootKey: 'mcpServers' },
      { client: 'claude', relPath: '.mcp.json', rootKey: 'mcpServers' },
      { client: 'vscode', relPath: '.vscode/mcp.json', rootKey: 'servers' },
      { client: 'windsurf', relPath: '.windsurf/mcp.json', rootKey: 'mcpServers' },
    ];

    // Default invocation (cursor + hosted preview)
    const defRun = await runCli(['init-mcp'], { DEXMOND_API_KEY: decoySecret, DEXMOND_CONFIG_PATH: tmpCfgPath });
    assert.equal(defRun.status, 0, `init-mcp default failed: ${defRun.stderr}`);
    const defCfg = JSON.parse(defRun.stdout);
    assert.equal(defCfg.mcpServers?.dexmond?.url, 'https://api.dexmond.com/mcp');
    const defAudit = auditMcpConfig(defCfg, '.cursor/mcp.json');
    assert.equal(defAudit.findings.length, 0, `Default init-mcp had findings: ${JSON.stringify(defAudit.findings)}`);
    assert.deepEqual(computeTrustScore(defAudit.findings), { score: 100, grade: 'A' });

    for (const { client, relPath, rootKey } of clientExpectations) {
      for (const mode of ['hosted', 'stdio']) {
        const r = await runCli(
          ['init-mcp', '--client', client, '--mode', mode],
          { DEXMOND_API_KEY: decoySecret, DEXMOND_CONFIG_PATH: tmpCfgPath }
        );
        assert.equal(r.status, 0, `init-mcp --client ${client} --mode ${mode} failed: ${r.stderr}`);
        assert.ok(!r.stdout.includes(decoySecret), `init-mcp leaked literal DEXMOND_API_KEY for ${client}/${mode}`);
        assert.ok(r.stdout.includes('${DEXMOND_API_KEY}'), `init-mcp missing \${DEXMOND_API_KEY} placeholder for ${client}/${mode}`);
        assert.ok(!/X-Dexmond-Confirm-Action|autoApprove|alwaysAllow/i.test(r.stdout), `init-mcp emitted forbidden approval key for ${client}/${mode}`);

        const cfg = JSON.parse(r.stdout);
        const server = cfg[rootKey]?.dexmond;
        assert.ok(server, `Missing ${rootKey}.dexmond for ${client}/${mode}`);
        if (mode === 'hosted') {
          const endpoint = server.url || server.serverUrl;
          assert.equal(endpoint, 'https://api.dexmond.com/mcp');
          assert.equal(server.headers?.Authorization, 'Bearer ${DEXMOND_API_KEY}');
        } else {
          assert.equal(server.command, 'npx');
          assert.deepEqual(server.args, ['-y', '@dexmond/mcp-server@2.9.0']);
          assert.equal(server.env?.DEXMOND_API_KEY, '${DEXMOND_API_KEY}');
        }

        const audit = auditMcpConfig(cfg, relPath);
        const score = computeTrustScore(audit.findings);
        assert.equal(
          audit.findings.length,
          0,
          `init-mcp ${client}/${mode} failed mcp-audit with findings: ${JSON.stringify(audit.findings)}`
        );
        assert.deepEqual(score, { score: 100, grade: 'A' });
      }
    }

    // Invalid flag / client / mode rejection
    const badClient = await runCli(['init-mcp', '--client', 'notepad']);
    assert.notEqual(badClient.status, 0);
    assert.ok(JSON.parse(badClient.stderr).error.includes('Invalid --client'));

    const badMode = await runCli(['init-mcp', '--mode', 'telnet']);
    assert.notEqual(badMode.status, 0);
    assert.ok(JSON.parse(badMode.stderr).error.includes('Invalid --mode'));
  }

  // 8. `init-mcp --write`: safe merge preservation + symlink refusal + corrupt JSON refusal
  {
    const wsDir = fs.mkdtempSync(path.join(tmpDir, 'mcp-write-ws-'));
    const outsideDir = fs.mkdtempSync(path.join(tmpDir, 'mcp-outside-'));
    const outsideFile = path.join(outsideDir, 'target.json');
    fs.writeFileSync(outsideFile, JSON.stringify({ untouched: true }), 'utf8');

    // 8a. Cursor merge preserves existing servers & top-level keys
    fs.mkdirSync(path.join(wsDir, '.cursor'), { recursive: true });
    fs.writeFileSync(
      path.join(wsDir, '.cursor', 'mcp.json'),
      JSON.stringify({
        customFlag: 'keep-me',
        mcpServers: {
          github: { url: 'https://api.githubcopilot.com/mcp/', headers: { Authorization: 'Bearer ${GITHUB_TOKEN}' } },
        },
      }, null, 2),
      'utf8'
    );
    const wrCursor = await runCli(['init-mcp', '--client', 'cursor', '--mode', 'hosted', '--write'], {}, { cwd: wsDir });
    assert.equal(wrCursor.status, 0, `init-mcp --write cursor failed: ${wrCursor.stderr}`);
    const wrCursorJson = JSON.parse(wrCursor.stdout);
    assert.equal(wrCursorJson.ok, true);
    assert.equal(wrCursorJson.merged, true);
    assert.deepEqual(wrCursorJson.preserved_servers, ['github']);
    const onDiskCursor = JSON.parse(fs.readFileSync(path.join(wsDir, '.cursor', 'mcp.json'), 'utf8'));
    assert.equal(onDiskCursor.customFlag, 'keep-me');
    assert.ok(onDiskCursor.mcpServers.github, 'Existing github server was clobbered');
    assert.equal(onDiskCursor.mcpServers.dexmond?.url, 'https://api.dexmond.com/mcp');
    const diskAuditCursor = auditMcpConfig(onDiskCursor, '.cursor/mcp.json');
    assert.equal(diskAuditCursor.findings.length, 0);
    assert.deepEqual(computeTrustScore(diskAuditCursor.findings), { score: 100, grade: 'A' });

    // 8b. VS Code merge preserves existing `servers` entries & uses stdio pinned spec
    fs.mkdirSync(path.join(wsDir, '.vscode'), { recursive: true });
    fs.writeFileSync(
      path.join(wsDir, '.vscode', 'mcp.json'),
      JSON.stringify({ servers: { docs: { type: 'http', url: 'https://docs.example.com/mcp' } } }, null, 2),
      'utf8'
    );
    const wrVscode = await runCli(['init-mcp', '--client', 'vscode', '--mode', 'stdio', '--write'], {}, { cwd: wsDir });
    assert.equal(wrVscode.status, 0, `init-mcp --write vscode failed: ${wrVscode.stderr}`);
    const onDiskVscode = JSON.parse(fs.readFileSync(path.join(wsDir, '.vscode', 'mcp.json'), 'utf8'));
    assert.ok(onDiskVscode.servers.docs, 'Existing vscode server was clobbered');
    assert.deepEqual(onDiskVscode.servers.dexmond?.args, ['-y', '@dexmond/mcp-server@2.9.0']);
    assert.equal(auditMcpConfig(onDiskVscode, '.vscode/mcp.json').findings.length, 0);

    // 8c. Fresh create for claude (`.mcp.json`)
    const wrClaude = await runCli(['init-mcp', '--client', 'claude', '--mode', 'hosted', '--write'], {}, { cwd: wsDir });
    assert.equal(wrClaude.status, 0, `init-mcp --write claude failed: ${wrClaude.stderr}`);
    assert.equal(JSON.parse(wrClaude.stdout).merged, false);
    assert.ok(fs.existsSync(path.join(wsDir, '.mcp.json')));

    // 8d. Corrupt existing JSON refused without overwriting
    fs.mkdirSync(path.join(wsDir, '.windsurf'), { recursive: true });
    fs.writeFileSync(path.join(wsDir, '.windsurf', 'mcp.json'), '{not-valid-json', 'utf8');
    const badJsonRun = await runCli(['init-mcp', '--client', 'windsurf', '--write'], {}, { cwd: wsDir });
    assert.notEqual(badJsonRun.status, 0);
    assert.ok(JSON.parse(badJsonRun.stderr).error.includes('INVALID_EXISTING_CONFIG'));
    assert.equal(fs.readFileSync(path.join(wsDir, '.windsurf', 'mcp.json'), 'utf8'), '{not-valid-json');

    // 8e. Symlink refusal (file symlink, dangling file symlink, and parent directory symlink)
    const symWs = fs.mkdtempSync(path.join(tmpDir, 'mcp-symlink-ws-'));
    let canCreateSymlinks = true;
    try {
      fs.symlinkSync(outsideFile, path.join(symWs, '.mcp.json'));
    } catch (err) {
      if (process.platform === 'win32' && (err.code === 'EPERM' || err.code === 'EACCES')) {
        canCreateSymlinks = false;
      } else {
        throw err;
      }
    }
    if (canCreateSymlinks) {
      const symFileRun = await runCli(['init-mcp', '--client', 'claude', '--write'], {}, { cwd: symWs });
      assert.notEqual(symFileRun.status, 0, 'init-mcp --write must refuse symlinked target file');
      assert.ok(JSON.parse(symFileRun.stderr).error.includes('SYMLINK_REFUSED'));
      assert.equal(JSON.parse(fs.readFileSync(outsideFile, 'utf8')).untouched, true);

      // Dangling symlink target file
      fs.mkdirSync(path.join(symWs, '.windsurf'), { recursive: true });
      fs.symlinkSync(path.join(outsideDir, 'does-not-exist.json'), path.join(symWs, '.windsurf', 'mcp.json'));
      const danglingRun = await runCli(['init-mcp', '--client', 'windsurf', '--write'], {}, { cwd: symWs });
      assert.notEqual(danglingRun.status, 0, 'init-mcp --write must refuse dangling symlink target file');
      assert.ok(JSON.parse(danglingRun.stderr).error.includes('SYMLINK_REFUSED'));
      assert.equal(fs.existsSync(path.join(outsideDir, 'does-not-exist.json')), false);

      // Symlinked parent directory (.cursor -> outsideDir)
      fs.symlinkSync(outsideDir, path.join(symWs, '.cursor'), 'dir');
      const symDirRun = await runCli(['init-mcp', '--client', 'cursor', '--write'], {}, { cwd: symWs });
      assert.notEqual(symDirRun.status, 0, 'init-mcp --write must refuse symlinked parent directory');
      assert.ok(JSON.parse(symDirRun.stderr).error.includes('SYMLINK_REFUSED'));
      assert.equal(fs.existsSync(path.join(outsideDir, 'mcp.json')), false);
    }
  }

  // 9. `models`: JSON output, table output, single-provider filter, degraded exit 1 & SSRF refusal
  {
    observedDiscoveryAuthHeader = false;
    const decoyKey = 'dx_live_' + 'SHOULDNOTBESENT0123456789';

    const allJsonRun = await runCli(
      ['models', '--base-url', mockBaseUrl, '--json'],
      { DEXMOND_API_KEY: decoyKey }
    );
    assert.equal(allJsonRun.status, 0, `models --json failed: ${allJsonRun.stderr}`);
    assert.equal(observedDiscoveryAuthHeader, false, 'models must query public endpoints with zero auth headers');
    const allDoc = JSON.parse(allJsonRun.stdout);
    assert.equal(allDoc.ok, true);
    assert.equal(allDoc.provider_filter, 'all');
    assert.equal(allDoc.providers.openai.count, 3);
    assert.equal(allDoc.providers.anthropic.count, 2);
    assert.equal(allDoc.providers.gemini.count, 2);
    assert.equal(allDoc.providers.spacexsi.count, 2);
    assert.equal(allDoc.total_count, 9);

    const tableRun = await runCli(['models', '--base-url', mockBaseUrl]);
    assert.equal(tableRun.status, 0, `models table failed: ${tableRun.stderr}`);
    assert.ok(tableRun.stdout.includes('PROVIDER'), 'Missing table header PROVIDER');
    assert.ok(tableRun.stdout.includes('gpt-5.4-mini'), 'Missing OpenAI model in table');
    assert.ok(tableRun.stdout.includes('claude-sonnet-4-6'), 'Missing Anthropic model in table');
    assert.ok(tableRun.stdout.includes('gemini-2.5-flash'), 'Missing Gemini model in table');
    assert.ok(tableRun.stdout.includes('spacexsi-text'), 'Missing SpaceXSI operation in table');

    const anthropicOnly = await runCli(['models', '--provider', 'anthropic', '--base-url', mockBaseUrl, '--json']);
    assert.equal(anthropicOnly.status, 0);
    const anthDoc = JSON.parse(anthropicOnly.stdout);
    assert.deepEqual(Object.keys(anthDoc.providers), ['anthropic']);
    assert.equal(anthDoc.total_count, 2);

    // Degraded provider endpoint exits 1
    mockDegradedMode = true;
    try {
      const degModels = await runCli(['models', '--provider', 'openai', '--base-url', mockBaseUrl, '--json']);
      assert.equal(degModels.status, 1, 'models must exit 1 when provider endpoint fails');
      const degDoc = JSON.parse(degModels.stdout);
      assert.equal(degDoc.ok, false);
      assert.equal(degDoc.providers.openai.ok, false);
    } finally {
      mockDegradedMode = false;
    }

    // SSRF & non-HTTPS remote URL refusal
    for (const [badUrl, expectedCode] of [
      ['http://169.254.169.254/latest/meta-data', 'SSRF_BLOCKED'],
      ['https://metadata.google.internal', 'SSRF_BLOCKED'],
      ['http://10.0.0.5:8080', 'SSRF_BLOCKED'],
      ['http://api.dexmond.com', 'INSECURE_URL'],
    ]) {
      const blocked = await runCli(['models', '--base-url', badUrl]);
      assert.notEqual(blocked.status, 0, `models must refuse ${badUrl}`);
      assert.ok(JSON.parse(blocked.stderr).error.includes(expectedCode), `Expected ${expectedCode} for ${badUrl}, got ${blocked.stderr}`);
    }
  }

  // 10. `probe`: healthy JSON & table output, degraded exit 1 & SSRF refusal
  {
    observedDiscoveryAuthHeader = false;
    const probeJsonRun = await runCli(['probe', '--base-url', mockBaseUrl, '--json']);
    assert.equal(probeJsonRun.status, 0, `probe --json failed: ${probeJsonRun.stderr}`);
    assert.equal(observedDiscoveryAuthHeader, false, 'probe must work with zero auth headers');
    const pDoc = JSON.parse(probeJsonRun.stdout);
    assert.equal(pDoc.ok, true);
    assert.equal(pDoc.status, 'healthy');
    assert.equal(pDoc.cli_version, '3.11.0');
    assert.deepEqual(pDoc.providers, { openai: true, anthropic: true, gemini: false });
    assert.equal(pDoc.service_count, 43);
    assert.equal(pDoc.module_count, 15);
    assert.equal(pDoc.mcp_tool_count, 3);
    assert.equal(pDoc.mcp.protocol_version, '2025-06-18');
    assert.equal(typeof pDoc.checks.health.latency_ms, 'number');
    assert.equal(typeof pDoc.checks.mcp_tools_list.latency_ms, 'number');

    const probeTableRun = await runCli(['probe', '--base-url', mockBaseUrl]);
    assert.equal(probeTableRun.status, 0, `probe table failed: ${probeTableRun.stderr}`);
    assert.ok(probeTableRun.stdout.includes('[HEALTHY]'), 'Missing [HEALTHY] header');
    assert.ok(probeTableRun.stdout.includes('GET /v1/health'), 'Missing health row');
    assert.ok(probeTableRun.stdout.includes('POST /mcp (tools/list)'), 'Missing MCP tools/list row');
    assert.ok(probeTableRun.stdout.includes('openai=enabled, anthropic=enabled, gemini=disabled'), 'Missing provider availability line');
    assert.ok(probeTableRun.stdout.includes('services=43, modules=15, mcp_tools=3'), 'Missing counts summary line');

    // Degraded exit code 1
    mockDegradedMode = true;
    try {
      const degProbe = await runCli(['probe', '--base-url', mockBaseUrl, '--json']);
      assert.equal(degProbe.status, 1, 'probe must exit 1 when API or MCP is degraded');
      const degDoc = JSON.parse(degProbe.stdout);
      assert.equal(degDoc.ok, false);
      assert.equal(degDoc.status, 'degraded');
      assert.equal(degDoc.checks.health.ok, false);
      assert.equal(degDoc.checks.mcp_initialize.ok, false);
    } finally {
      mockDegradedMode = false;
    }

    // SSRF & non-HTTPS remote URL refusal
    for (const [badUrl, expectedCode] of [
      ['http://169.254.169.254', 'SSRF_BLOCKED'],
      ['https://metadata.google.internal', 'SSRF_BLOCKED'],
      ['http://example.com', 'INSECURE_URL'],
    ]) {
      const blocked = await runCli(['probe', '--base-url', badUrl]);
      assert.notEqual(blocked.status, 0, `probe must refuse ${badUrl}`);
      assert.ok(JSON.parse(blocked.stderr).error.includes(expectedCode), `Expected ${expectedCode} for ${badUrl}, got ${blocked.stderr}`);
    }
  }

  console.log('SDK CLI INTEGRATION TESTS PASS: v3.11.0 help, init-mcp (8/8 Grade-A mcp-audit + merge + symlink guard), models, probe, doctor SSRF & loopback API verified');
} finally {
  mockServer.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

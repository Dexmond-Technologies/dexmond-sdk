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

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_BIN = path.join(ROOT, 'packages', 'sdk', 'bin', 'dexmond.mjs');

function runCli(args, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_BIN, ...args], {
      cwd: ROOT,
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
const mockServer = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  if (req.url === '/api/status.php') {
    res.end(JSON.stringify({ ok: true, status: 'operational', source: 'mock-loopback' }));
    return;
  }
  if (req.url && req.url.startsWith('/api/v1/modules.php')) {
    res.end(JSON.stringify({ ok: true, module_count: 12, modules: [{ module_id: 'shield' }] }));
    return;
  }
  if (req.url === '/v1/health') {
    res.end(JSON.stringify({ ok: true, version: '1.4.0-mock' }));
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
    assert.ok(r.stdout.includes('Dexmond CLI'), 'Help output missing title');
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

  console.log('SDK CLI INTEGRATION TESTS PASS: help, install-mcp, init, validation, loopback API & doctor SSRF guard verified');
} finally {
  mockServer.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

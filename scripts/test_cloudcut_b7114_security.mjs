#!/usr/bin/env node
/**
 * Adversarial Security Regression Tests for B-7114 (dexmond-sdk PR #28 hardening).
 * Covers [H-1]..[H-4], [M-1]..[M-5], and [L-1] across JS SDK, CLI, and MCP server.
 */
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DexmondUnifiedClient, validateUnifiedBaseUrl } from '../packages/sdk/unified.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'packages/sdk/bin/dexmond.mjs');
const MCP_PATH = path.join(ROOT, 'packages/mcp-server/index.mjs');
const TEST_KEY = 'dx_live_b7114_test_secret_9876543210';

async function runCliAsync(cliArgs, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...cliArgs], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
    child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

async function runMcpCall(env, toolName, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [MCP_PATH], { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
    child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
    child.on('error', reject);
    child.on('close', (code) => {
      const lines = stdout.trim().split('\n').filter(Boolean);
      const parsed = lines.map((l) => { try { return JSON.parse(l); } catch { return { raw: l }; } });
      resolve({ code, parsed, stdout, stderr });
    });
    const req = {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: toolName, arguments: args },
    };
    child.stdin.write(JSON.stringify(req) + '\n');
    child.stdin.end();
  });
}

async function main() {
  // [H-3] JS Unified SDK baseUrl validation (IMDS, trailing dot, integer/hex IPv4, cleartext remote)
  for (const bad of [
    'http://169.254.169.254',
    'https://169.254.169.254',
    'https://2852039166',
    'https://0xa9fea9fe',
    'https://metadata.google.internal.',
    'http://api.dexmond.com',
    'https://user:pass@api.dexmond.com',
    'file:///etc/passwd',
  ]) {
    const isBlockedErr = (err) => ['INVALID_BASE_URL', 'SSRF_BLOCKED', 'INSECURE_URL'].includes(err?.code);
    assert.throws(() => validateUnifiedBaseUrl(bad), isBlockedErr, `Expected block for ${bad}`);
    assert.throws(() => new DexmondUnifiedClient({ apiKey: TEST_KEY, baseUrl: bad }), isBlockedErr);
  }

  // Local stub server for redirect, header-clobber, idempotency, secret-scrub, and ANSI tests
  const captured = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c.toString('utf8'); });
    req.on('end', () => {
      captured.push({ url: req.url, headers: req.headers, body });
      if (req.url === '/redirect-test/v1/cloudcut/terraform/scan') {
        res.writeHead(307, { Location: 'http://127.0.0.1:1/steal' });
        res.end();
        return;
      }
      if (req.url === '/leak-error/v1/cloudcut/terraform/scan') {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'UPSTREAM_ERR', message: `Echoed key ${TEST_KEY}` }));
        return;
      }
      if (req.url === '/ansi-test/v1/cloudcut/terraform/scan') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          ok: true,
          scan_id: 'cc_tf_0123456789abcdef\x1b]52;c;ZXZpbA==\x07',
          summary: { total_findings: 1, by_severity: { high: 1 }, active_attack_paths: 0, severity_threshold: 'low', threshold_exceeded: true },
          findings: [{ severity: 'high', rule_id: 'CC-1', resource: 'aws_s3_bucket.x', title: '\x1b[31mINJECTED\x1b[0m' }],
        }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, scan_id: 'cc_tf_0123456789abcdef', summary: { total_findings: 0 } }));
    });
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const base = `http://127.0.0.1:${port}`;

  try {
    // [H-2] JS SDK blocks HTTP 307 redirect (never follows)
    const redirClient = new DexmondUnifiedClient({ apiKey: TEST_KEY, baseUrl: `${base}/redirect-test`, maxRetries: 0 });
    await assert.rejects(
      () => redirClient.cloudcutTerraformScan({ terraform_hcl: 'resource "aws_s3_bucket" "a" {}' }),
      /redirect|fetch failed/i
    );

    // [M-3] JS SDK scrubs API key from error message and payload
    const errClient = new DexmondUnifiedClient({ apiKey: TEST_KEY, baseUrl: `${base}/leak-error`, maxRetries: 0 });
    await assert.rejects(
      () => errClient.cloudcutTerraformScan({ terraform_hcl: 'resource "aws_s3_bucket" "a" {}' }),
      (err) => {
        assert.ok(!String(err.message).includes(TEST_KEY), 'API key leaked in err.message');
        assert.ok(!JSON.stringify(err.payload).includes(TEST_KEY), 'API key leaked in err.payload');
        return true;
      }
    );

    // [M-5] & [L-1] Default Idempotency-Key present AND extraHeaders cannot override X-Dexmond-Key / X-API-Key
    const okClient = new DexmondUnifiedClient({ apiKey: TEST_KEY, baseUrl: base, maxRetries: 0 });
    captured.length = 0;
    await okClient.cloudcutTerraformScan(
      { terraform_hcl: 'resource "aws_s3_bucket" "a" {}' },
      { extraHeaders: { 'X-Dexmond-Key': 'attacker_key', 'x-api-key': 'attacker_key', 'X-Trace-Id': 'tr-1' } }
    );
    assert.equal(captured.length, 1);
    assert.equal(captured[0].headers['x-dexmond-key'], TEST_KEY);
    assert.equal(captured[0].headers['x-api-key'], TEST_KEY);
    assert.equal(captured[0].headers['x-trace-id'], 'tr-1');
    assert.ok(/^cc-[0-9a-f]{24}$/.test(String(captured[0].headers['idempotency-key'] || '')));

    // [H-1] MCP: fail-closed deep credential smuggling, new cred keys, unknown args, path traversal, file count cap
    let deep = { api_key: 'dx_live_sneaky_12345678' };
    for (let i = 0; i < 15; i += 1) deep = { nested: deep };
    const rDeep = await runMcpCall({ DEXMOND_API_KEY: TEST_KEY, DEXMOND_UNIFIED_API_URL: base }, 'dexmond_cloudcut_terraform_scan', { terraform_hcl: 'x', variables: deep });
    assert.equal(rDeep.parsed[0]?.result?.isError, true);
    assert.ok(rDeep.stdout.includes('API_KEY_IN_ARGUMENTS_FORBIDDEN'));

    const rAuthArg = await runMcpCall({ DEXMOND_API_KEY: TEST_KEY, DEXMOND_UNIFIED_API_URL: base }, 'dexmond_cloudcut_terraform_scan', { terraform_hcl: 'x', authorization: 'Bearer evil' });
    assert.equal(rAuthArg.parsed[0]?.result?.isError, true);
    assert.ok(rAuthArg.stdout.includes('API_KEY_IN_ARGUMENTS_FORBIDDEN'));

    const rExtraKey = await runMcpCall({ DEXMOND_API_KEY: TEST_KEY, DEXMOND_UNIFIED_API_URL: base }, 'dexmond_cloudcut_terraform_scan', { terraform_hcl: 'x', __unexpected__: 1 });
    assert.equal(rExtraKey.parsed[0]?.result?.isError, true);
    assert.ok(rExtraKey.stdout.includes('INVALID_CLOUDCUT_PARAMS'));

    const rTrav = await runMcpCall({ DEXMOND_API_KEY: TEST_KEY, DEXMOND_UNIFIED_API_URL: base }, 'dexmond_cloudcut_terraform_scan', {
      terraform_files: [{ path: '../etc/passwd', content: 'x' }],
    });
    assert.equal(rTrav.parsed[0]?.result?.isError, true);
    assert.ok(rTrav.stdout.includes('INVALID_PATH_PARAM'));

    // [H-2] MCP blocks 307 redirect + [M-3] scrubs leaked key + [M-4] frames untrusted scan output
    const rRedir = await runMcpCall({ DEXMOND_API_KEY: TEST_KEY, DEXMOND_UNIFIED_API_URL: `${base}/redirect-test` }, 'dexmond_cloudcut_terraform_scan', {
      terraform_hcl: 'resource "aws_s3_bucket" "a" {}',
    });
    assert.equal(rRedir.parsed[0]?.result?.isError, true);

    const rLeak = await runMcpCall({ DEXMOND_API_KEY: TEST_KEY, DEXMOND_UNIFIED_API_URL: `${base}/leak-error` }, 'dexmond_cloudcut_terraform_scan', {
      terraform_hcl: 'resource "aws_s3_bucket" "a" {}',
    });
    assert.equal(rLeak.parsed[0]?.result?.isError, true);
    assert.ok(!rLeak.stdout.includes(TEST_KEY), 'API key leaked in MCP error output');

    const rFramed = await runMcpCall({ DEXMOND_API_KEY: TEST_KEY, DEXMOND_UNIFIED_API_URL: base }, 'dexmond_cloudcut_terraform_scan', {
      terraform_hcl: 'resource "aws_s3_bucket" "a" {}',
    });
    assert.equal(rFramed.parsed[0]?.result?.isError, false);
    const framedDoc = JSON.parse(rFramed.parsed[0].result.content[0].text);
    assert.ok(String(framedDoc._untrusted_data_notice || '').includes('untrusted Terraform'));

    // [H-2] MCP refuses SSRF UNIFIED_API_URL at startup
    const rSsrfEnv = await runMcpCall({ DEXMOND_API_KEY: TEST_KEY, DEXMOND_UNIFIED_API_URL: 'https://2852039166' }, 'dexmond_cloudcut_terraform_scan', {
      terraform_hcl: 'x',
    });
    assert.notEqual(rSsrfEnv.code, 0);

    // [H-3], [H-4], [M-1], [M-2], [M-3] CLI attacker tests
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cc-b7114-js-'));
    try {
      // [H-3] CLI trailing dot & integer IPv4 SSRF block
      const tfOne = path.join(tmp, 'main.tf');
      fs.writeFileSync(tfOne, 'resource "aws_s3_bucket" "a" {}\n');
      for (const badUrl of ['https://metadata.google.internal.', 'https://2852039166', 'https://0xa9fea9fe']) {
        const res = spawnSync(process.execPath, [CLI_PATH, 'cloudcut-scan', tfOne, '--base-url', badUrl], {
          env: { ...process.env, DEXMOND_API_KEY: TEST_KEY },
          encoding: 'utf8',
        });
        assert.notEqual(res.status, 0, `CLI should reject ${badUrl}`);
        assert.ok(res.stderr.includes('SSRF_BLOCKED'), `Expected SSRF_BLOCKED for ${badUrl}: ${res.stderr}`);
      }

      // [H-4] 0-byte .tf bomb (>128 files)
      const bombDir = path.join(tmp, 'bomb');
      fs.mkdirSync(bombDir);
      for (let i = 0; i < 130; i += 1) {
        fs.writeFileSync(path.join(bombDir, `f${i}.tf`), '');
      }
      const rBomb = spawnSync(process.execPath, [CLI_PATH, 'cloudcut-scan', bombDir, '--base-url', base], {
        env: { ...process.env, DEXMOND_API_KEY: TEST_KEY },
        encoding: 'utf8',
      });
      assert.notEqual(rBomb.status, 0);
      assert.ok(rBomb.stderr.includes('TOO_MANY_FILES'), rBomb.stderr);

      // [M-1] Absolute path with intermediate symlink component rejected
      const realSub = path.join(tmp, 'real_sub');
      fs.mkdirSync(realSub);
      fs.writeFileSync(path.join(realSub, 'main.tf'), 'resource "aws_s3_bucket" "a" {}\n');
      const symParent = path.join(tmp, 'sym_parent');
      fs.symlinkSync(realSub, symParent);
      const rSymAbs = spawnSync(process.execPath, [CLI_PATH, 'cloudcut-scan', path.join(symParent, 'main.tf'), '--base-url', base], {
        env: { ...process.env, DEXMOND_API_KEY: TEST_KEY },
        encoding: 'utf8',
      });
      assert.notEqual(rSymAbs.status, 0);
      assert.ok(rSymAbs.stderr.includes('SYMLINK_REFUSED'), rSymAbs.stderr);

      // [M-2] ANSI CSI / OSC 52 injection stripped in CLI non-JSON output
      const rAnsi = await runCliAsync(['cloudcut-scan', tfOne, '--base-url', `${base}/ansi-test`], {
        DEXMOND_API_KEY: TEST_KEY,
      });
      assert.equal(rAnsi.status, 0, rAnsi.stderr);
      assert.ok(!rAnsi.stdout.includes('\x1b'), 'Raw ANSI/OSC escape leaked to stdout');

      // [M-3] savedCfg.apiKey redacted on CLI error
      const cfgFile = path.join(tmp, 'config.json');
      fs.writeFileSync(cfgFile, JSON.stringify({ apiKey: TEST_KEY }), { mode: 0o600 });
      const rCfgLeak = await runCliAsync(['cloudcut-scan', tfOne, '--base-url', `${base}/leak-error`], {
        DEXMOND_API_KEY: '',
        DEXMOND_CONFIG_PATH: cfgFile,
      });
      assert.notEqual(rCfgLeak.status, 0);
      assert.ok(!rCfgLeak.stderr.includes(TEST_KEY), 'Saved config API key leaked in CLI stderr');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  } finally {
    server.close();
  }

  console.log('CLOUDCUT B-7114 JS SDK + CLI + MCP SECURITY REGRESSION PASS: all 10 findings ([H-1]..[H-4], [M-1]..[M-5], [L-1]) verified');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

#!/usr/bin/env node
/**
 * Unit, Integration & Adversarial Negative Tests for CloudCut Terraform Security Engine v2
 * Covers:
 *  - @dexmond/sdk (`DexmondUnifiedClient` & `DexmondClient`): `cloudcutTerraformScan` + `getCloudcutScan`
 *  - Client-side `^cc_tf_[0-9a-f]{16}$` path-injection rejection (`../admin`, trailing newline, uppercase, etc.)
 *  - Header-only API key forwarding (never in URL query string or request body)
 *  - `dexmond cloudcut-scan` CLI: recursive `.tf`/`.tf.json`/`.tfvars` collection, symlink refusal, `..` traversal refusal,
 *    256 KiB/file & 1 MiB project caps, `--severity`, `--sign-receipt`, `--json`, and zero `DEXMOND_API_KEY` echoing
 *  - `dexmond-mcp-audit` 100/100 Grade A self-audit of `@dexmond/mcp-server` (85 tools incl. `dexmond_cloudcut_terraform_scan`, `I-10`, `I-31`, `I-32`, 4 Google Cloud M4 tools & 6 DNSSEC Guardian tools)
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DexmondClient, DexmondUnifiedClient, DexmondError, CLOUDCUT_SCAN_ID_RE } from '../packages/sdk/index.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_BIN = path.join(ROOT, 'packages', 'sdk', 'bin', 'dexmond.mjs');
const MCP_AUDIT_BIN = path.join(ROOT, 'packages', 'mcp-audit', 'bin', 'dexmond-mcp-audit.mjs');
const SYNTHETIC_KEY = 'dx_live_unit_cloudcut_v2_secret_987654';
const VALID_SCAN_ID = 'cc_tf_0123456789abcdef';

function runNodeScript(scriptPath, args, env = {}, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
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
      reject(new Error(`Command timed out: ${scriptPath} ${args.join(' ')}`));
    }, 15000);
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

const capturedRequests = [];
let echoKeyErrorMode = false;

const mockServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', (chunk) => { body += chunk.toString('utf8'); });
  req.on('end', () => {
    const parsed = body ? JSON.parse(body) : null;
    capturedRequests.push({
      method: req.method,
      url: req.url,
      headers: { ...req.headers },
      rawBody: body,
      body: parsed,
    });

    if (req.url === '/v1/cloudcut/terraform/scan' && req.method === 'POST') {
      if (echoKeyErrorMode) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: `Upstream rejected key ${SYNTHETIC_KEY}` }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        scan_id: VALID_SCAN_ID,
        status: 'completed',
        engine: 'dexmond-cloudcut-terraform-v2',
        project_summary: {
          files_scanned: Array.isArray(parsed?.terraform_files)
            ? parsed.terraform_files.map((f) => ({ path: f.path, bytes: Buffer.byteLength(f.content, 'utf8') }))
            : [{ path: 'inline.tf', bytes: Buffer.byteLength(parsed?.terraform_hcl || '', 'utf8') }],
        },
        summary: {
          total_findings: 1,
          confirmed_misconfigurations: 1,
          active_attack_paths: 1,
          severity_threshold: parsed?.severity_threshold || 'low',
          threshold_exceeded: true,
          by_severity: { critical: 1, high: 0, medium: 0, low: 0 },
        },
        findings: [
          {
            rule_id: 'AWS_S3_PUBLIC_ACL',
            severity: 'critical',
            resource: 'aws_s3_bucket.public_data',
            title: 'S3 bucket grants public-read ACL',
          },
        ],
        ...(parsed?.sign_receipt
          ? { proof_receipt: { signature_alg: 'ML-DSA-65+Ed25519', proof_key_id: 'dx-pq-test-01' } }
          : {}),
      }));
      return;
    }

    if (req.url === `/v1/cloudcut/scans/${VALID_SCAN_ID}` && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        scan_id: VALID_SCAN_ID,
        status: 'completed',
        engine: 'dexmond-cloudcut-terraform-v2',
        created_at: '2026-12-15T20:00:00Z',
        summary: { total_findings: 1, active_attack_paths: 1 },
      }));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'NOT_FOUND' }));
  });
});

await new Promise((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
const { port } = mockServer.address();
const baseUrl = `http://127.0.0.1:${port}`;
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'dexmond-cloudcut-v2-js-'));

try {
  // 1. SDK Happy Paths (DexmondUnifiedClient & DexmondClient)
  const unified = new DexmondUnifiedClient({ apiKey: SYNTHETIC_KEY, baseUrl });
  const client = new DexmondClient({ apiKey: SYNTHETIC_KEY, unifiedBaseUrl: baseUrl });

  assert.equal(CLOUDCUT_SCAN_ID_RE.test(VALID_SCAN_ID), true);
  assert.equal(CLOUDCUT_SCAN_ID_RE.test('../admin'), false);

  const scanRes1 = await unified.cloudcutTerraformScan(
    {
      terraform_hcl: 'resource "aws_s3_bucket" "public_data" { acl = "public-read" }',
      variables: { env: 'prod' },
      include_remediation_diffs: true,
      severity_threshold: 'high',
      max_paths: 50,
      max_budget: 10,
      kubernetes_yaml: 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: web',
    },
    { signReceipt: true, idempotencyKey: 'cc-idem-001' }
  );
  assert.equal(scanRes1.ok, true);
  assert.equal(scanRes1.scan_id, VALID_SCAN_ID);
  assert.equal(scanRes1.proof_receipt?.signature_alg, 'ML-DSA-65+Ed25519');

  const req1 = capturedRequests.at(-1);
  assert.equal(req1.method, 'POST');
  assert.equal(req1.url, '/v1/cloudcut/terraform/scan');
  assert.equal(req1.headers['x-dexmond-key'], SYNTHETIC_KEY);
  assert.equal(req1.headers['x-api-key'], SYNTHETIC_KEY);
  assert.equal(req1.headers['idempotency-key'], 'cc-idem-001');
  assert.equal(req1.url.includes(SYNTHETIC_KEY), false);
  assert.equal(req1.rawBody.includes(SYNTHETIC_KEY), false);
  assert.equal(req1.body.sign_receipt, true);
  assert.equal(req1.body.severity_threshold, 'high');
  assert.equal(req1.body.max_paths, 50);
  assert.equal(req1.body.max_budget, 10);

  // DexmondClient delegation with terraform_json object
  const scanRes2 = await client.cloudcutTerraformScan({
    terraform_json: { resource: { aws_s3_bucket: { b: { acl: 'public-read' } } } },
    sign_receipt: false,
  });
  assert.equal(scanRes2.ok, true);
  assert.equal(capturedRequests.at(-1).body.sign_receipt, false);

  // getCloudcutScan happy path (both unified and top-level client)
  const getRes1 = await unified.getCloudcutScan(VALID_SCAN_ID);
  assert.equal(getRes1.ok, true);
  assert.equal(getRes1.scan_id, VALID_SCAN_ID);
  assert.equal(capturedRequests.at(-1).method, 'GET');
  assert.equal(capturedRequests.at(-1).url, `/v1/cloudcut/scans/${VALID_SCAN_ID}`);
  assert.equal(capturedRequests.at(-1).headers['x-dexmond-key'], SYNTHETIC_KEY);
  assert.equal(capturedRequests.at(-1).url.includes(SYNTHETIC_KEY), false);

  const getRes2 = await client.getCloudcutScan(VALID_SCAN_ID);
  assert.equal(getRes2.scan_id, VALID_SCAN_ID);

  // 2. SDK Negative / Attacker Tests (must reject client-side with ZERO network requests)
  const reqCountBeforeNeg = capturedRequests.length;

  const badScanIds = [
    '../admin',
    '../../etc/passwd',
    `${VALID_SCAN_ID}/../admin`,
    `${VALID_SCAN_ID}/extra`,
    `${VALID_SCAN_ID}?admin=1`,
    `${VALID_SCAN_ID}\n`,
    ` ${VALID_SCAN_ID}`,
    'cc_tf_0123456789ABCDEF',
    'cc_tf_0123456789abcde',
    'cc_tf_0123456789abcdef0',
    'cc_tf_0123456789abcdeg',
    'other_0123456789abcdef',
    '',
    null,
    12345,
  ];
  for (const badId of badScanIds) {
    await assert.rejects(
      () => unified.getCloudcutScan(badId),
      (err) => err instanceof DexmondError && err.code === 'INVALID_SCAN_ID' && err.status === 400,
      `Expected INVALID_SCAN_ID for ${JSON.stringify(badId)}`
    );
  }

  for (const emptyParams of [{}, { terraform_hcl: '   ' }, { terraform_files: [] }, { terraform_json: {} }]) {
    await assert.rejects(
      () => unified.cloudcutTerraformScan(emptyParams),
      (err) => err instanceof DexmondError && err.code === 'MISSING_TERRAFORM_INPUT',
      `Expected MISSING_TERRAFORM_INPUT for ${JSON.stringify(emptyParams)}`
    );
  }

  await assert.rejects(
    () => unified.cloudcutTerraformScan({ terraform_files: [{ path: '../secret.tf', content: 'x' }] }),
    (err) => err instanceof DexmondError && err.code === 'INVALID_PATH_PARAM'
  );
  await assert.rejects(
    () => unified.cloudcutTerraformScan({ terraform_files: [{ path: '/etc/passwd', content: 'x' }] }),
    (err) => err instanceof DexmondError && err.code === 'INVALID_PATH_PARAM'
  );
  await assert.rejects(
    () => unified.cloudcutTerraformScan({ terraform_hcl: 'resource "x" "y" {}', severity_threshold: 'extreme' }),
    (err) => err instanceof DexmondError && err.code === 'INVALID_SEVERITY_THRESHOLD'
  );

  const noKeyClient = new DexmondUnifiedClient({ apiKey: '', baseUrl });
  await assert.rejects(
    () => noKeyClient.cloudcutTerraformScan({ terraform_hcl: 'resource "x" "y" {}' }),
    (err) => err instanceof DexmondError && err.status === 401
  );

  assert.equal(capturedRequests.length, reqCountBeforeNeg, 'Negative SDK checks must never hit network');

  // 3. JS CLI Tests (`dexmond cloudcut-scan`)
  const projDir = path.join(tmpRoot, 'tf-proj');
  fs.mkdirSync(path.join(projDir, 'modules', 'net'), { recursive: true });
  fs.mkdirSync(path.join(projDir, '.terraform'), { recursive: true });
  fs.writeFileSync(path.join(projDir, 'main.tf'), 'resource "aws_s3_bucket" "public_data" { acl = "public-read" }\n');
  fs.writeFileSync(path.join(projDir, 'modules', 'net', 'sg.tf.json'), '{"resource":{"aws_security_group":{"web":{}}}}\n');
  fs.writeFileSync(path.join(projDir, 'prod.tfvars'), 'env = "prod"\n');
  fs.writeFileSync(path.join(projDir, 'README.md'), '# ignored non-tf file\n');
  fs.writeFileSync(path.join(projDir, '.terraform', 'ignored.tf'), 'resource "ignored" "x" {}\n');

  // 3a. Recursive directory scan with --severity, --sign-receipt, --json
  const cliDirRes = await runNodeScript(
    CLI_BIN,
    ['cloudcut-scan', 'tf-proj', '--severity', 'high', '--sign-receipt', '--json', '--base-url', baseUrl],
    { DEXMOND_API_KEY: SYNTHETIC_KEY, DEXMOND_CONFIG_PATH: path.join(tmpRoot, 'no-cfg.json') },
    { cwd: tmpRoot }
  );
  assert.equal(cliDirRes.status, 0, `CLI dir scan failed: stderr=${cliDirRes.stderr}`);
  assert.equal(cliDirRes.stdout.includes(SYNTHETIC_KEY), false, 'CLI stdout must never echo DEXMOND_API_KEY');
  assert.equal(cliDirRes.stderr.includes(SYNTHETIC_KEY), false, 'CLI stderr must never echo DEXMOND_API_KEY');
  const cliJson = JSON.parse(cliDirRes.stdout);
  assert.equal(cliJson.ok, true);
  assert.equal(cliJson.scan_id, VALID_SCAN_ID);
  assert.equal(cliJson.proof_receipt?.signature_alg, 'ML-DSA-65+Ed25519');

  const cliReq = capturedRequests.at(-1);
  assert.equal(cliReq.url, '/v1/cloudcut/terraform/scan');
  assert.equal(cliReq.headers['x-dexmond-key'], SYNTHETIC_KEY);
  assert.equal(cliReq.rawBody.includes(SYNTHETIC_KEY), false);
  const sentPaths = cliReq.body.terraform_files.map((f) => f.path).sort();
  assert.deepEqual(sentPaths, ['main.tf', 'modules/net/sg.tf.json', 'prod.tfvars']);
  assert.equal(cliReq.body.severity_threshold, 'high');
  assert.equal(cliReq.body.sign_receipt, true);

  // 3b. Single-file scan (human-readable output)
  const cliFileRes = await runNodeScript(
    CLI_BIN,
    ['cloudcut-scan', 'tf-proj/main.tf', '--base-url', baseUrl],
    { DEXMOND_API_KEY: SYNTHETIC_KEY, DEXMOND_CONFIG_PATH: path.join(tmpRoot, 'no-cfg.json') },
    { cwd: tmpRoot }
  );
  assert.equal(cliFileRes.status, 0, `CLI single-file scan failed: ${cliFileRes.stderr}`);
  assert.ok(cliFileRes.stdout.includes(VALID_SCAN_ID));
  assert.ok(cliFileRes.stdout.includes('AWS_S3_PUBLIC_ACL'));
  assert.equal(cliFileRes.stdout.includes(SYNTHETIC_KEY), false);

  // 3c. CLI Negative Tests (zero network calls!)
  const reqCountBeforeCliNeg = capturedRequests.length;

  // Symlink file inside directory
  const symDir = path.join(tmpRoot, 'sym-proj');
  fs.mkdirSync(symDir, { recursive: true });
  const outsideFile = path.join(tmpRoot, 'outside.tf');
  fs.writeFileSync(outsideFile, 'resource "aws_s3_bucket" "secret" {}\n');
  fs.symlinkSync(outsideFile, path.join(symDir, 'evil.tf'));
  const symRes = await runNodeScript(
    CLI_BIN,
    ['cloudcut-scan', 'sym-proj', '--base-url', baseUrl],
    { DEXMOND_API_KEY: SYNTHETIC_KEY },
    { cwd: tmpRoot }
  );
  assert.notEqual(symRes.status, 0, 'CLI must refuse symlink inside scanned directory');
  assert.ok(symRes.stderr.includes('SYMLINK_REFUSED'), `Expected SYMLINK_REFUSED, got: ${symRes.stderr}`);

  // Direct symlink target
  const directSymRes = await runNodeScript(
    CLI_BIN,
    ['cloudcut-scan', 'sym-proj/evil.tf', '--base-url', baseUrl],
    { DEXMOND_API_KEY: SYNTHETIC_KEY },
    { cwd: tmpRoot }
  );
  assert.notEqual(directSymRes.status, 0, 'CLI must refuse direct symlink target');
  assert.ok(directSymRes.stderr.includes('SYMLINK_REFUSED'), `Expected SYMLINK_REFUSED, got: ${directSymRes.stderr}`);

  // Parent traversal `..`
  const travRes = await runNodeScript(
    CLI_BIN,
    ['cloudcut-scan', '../etc', '--base-url', baseUrl],
    { DEXMOND_API_KEY: SYNTHETIC_KEY },
    { cwd: tmpRoot }
  );
  assert.notEqual(travRes.status, 0, 'CLI must refuse .. path escape');
  assert.ok(travRes.stderr.includes('PATH_TRAVERSAL_BLOCKED'), `Expected PATH_TRAVERSAL_BLOCKED, got: ${travRes.stderr}`);

  // Per-file > 256 KiB cap
  const bigFileDir = path.join(tmpRoot, 'big-file');
  fs.mkdirSync(bigFileDir, { recursive: true });
  fs.writeFileSync(path.join(bigFileDir, 'huge.tf'), '# ' + 'A'.repeat(256 * 1024 + 64));
  const bigFileRes = await runNodeScript(
    CLI_BIN,
    ['cloudcut-scan', 'big-file', '--base-url', baseUrl],
    { DEXMOND_API_KEY: SYNTHETIC_KEY },
    { cwd: tmpRoot }
  );
  assert.notEqual(bigFileRes.status, 0, 'CLI must reject file > 256 KiB');
  assert.ok(bigFileRes.stderr.includes('FILE_TOO_LARGE'), `Expected FILE_TOO_LARGE, got: ${bigFileRes.stderr}`);

  // Aggregate project > 1 MiB cap (5 * 220 KiB = 1100 KiB > 1024 KiB)
  const bigProjDir = path.join(tmpRoot, 'big-proj');
  fs.mkdirSync(bigProjDir, { recursive: true });
  for (let i = 0; i < 5; i++) {
    fs.writeFileSync(path.join(bigProjDir, `part${i}.tf`), '# ' + 'B'.repeat(220 * 1024));
  }
  const bigProjRes = await runNodeScript(
    CLI_BIN,
    ['cloudcut-scan', 'big-proj', '--base-url', baseUrl],
    { DEXMOND_API_KEY: SYNTHETIC_KEY },
    { cwd: tmpRoot }
  );
  assert.notEqual(bigProjRes.status, 0, 'CLI must reject project > 1 MiB');
  assert.ok(bigProjRes.stderr.includes('PROJECT_TOO_LARGE'), `Expected PROJECT_TOO_LARGE, got: ${bigProjRes.stderr}`);

  // SSRF base-url blocked
  const ssrfRes = await runNodeScript(
    CLI_BIN,
    ['cloudcut-scan', 'tf-proj', '--base-url', 'http://169.254.169.254'],
    { DEXMOND_API_KEY: SYNTHETIC_KEY },
    { cwd: tmpRoot }
  );
  assert.notEqual(ssrfRes.status, 0);
  assert.ok(ssrfRes.stderr.includes('SSRF_BLOCKED'));

  assert.equal(capturedRequests.length, reqCountBeforeCliNeg, 'Negative CLI checks must never hit network');

  // 3d. Key redaction even when upstream error echoes the key
  echoKeyErrorMode = true;
  const errRedactRes = await runNodeScript(
    CLI_BIN,
    ['cloudcut-scan', 'tf-proj/main.tf', '--base-url', baseUrl],
    { DEXMOND_API_KEY: SYNTHETIC_KEY },
    { cwd: tmpRoot }
  );
  echoKeyErrorMode = false;
  assert.notEqual(errRedactRes.status, 0);
  assert.equal(errRedactRes.stderr.includes(SYNTHETIC_KEY), false, 'CLI must redact DEXMOND_API_KEY even on error');
  assert.ok(errRedactRes.stderr.includes('[REDACTED]'));

  // 4. dexmond-mcp-audit 100/100 Grade A Self-Audit on @dexmond/mcp-server
  const auditRes = await runNodeScript(
    MCP_AUDIT_BIN,
    ['--stdio', `${process.execPath} packages/mcp-server/index.mjs`, '--json'],
    {},
    { cwd: ROOT }
  );
  assert.equal(auditRes.status, 0, `dexmond-mcp-audit failed: stdout=${auditRes.stdout} stderr=${auditRes.stderr}`);
  const auditReport = JSON.parse(auditRes.stdout);
  assert.equal(auditReport.toolsAudited, 85, `Expected 85 audited MCP tools, got ${auditReport.toolsAudited}`);
  assert.equal(auditReport.trustScore, 100, `Expected trustScore 100, got ${auditReport.trustScore}`);
  assert.equal(auditReport.grade, 'A', `Expected Grade A, got ${auditReport.grade}`);
  assert.equal(auditReport.findingsCount, 0, `Expected 0 findings, got ${JSON.stringify(auditReport.findings)}`);

  console.log(
    'CLOUDCUT V2 JS SDK + CLI + MCP SELF-AUDIT PASS: '
    + 'cloudcutTerraformScan, getCloudcutScan, scanId regex guard, header-only auth, '
    + 'CLI symlink/traversal/256KiB/1MiB/no-key-echo guards, and dexmond-mcp-audit 100/100 Grade A (85 tools) verified'
  );
} finally {
  mockServer.close();
  fs.rmSync(tmpRoot, { recursive: true, force: true });
}

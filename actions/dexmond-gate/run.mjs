#!/usr/bin/env node
/**
 * Dexmond Security Gate GitHub Action Runner (Zero Runtime Dependencies)
 * Scans target source/SQL files using Dexmond shield.dlp_batch + sqlalpha.audit.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const API_KEY = process.env.DEXMOND_API_KEY || '';
const API_BASE = (process.env.DEXMOND_API_BASE || 'https://dexmond.com').replace(/\/+$/, '');
const SCAN_PATHS = (process.env.DEXMOND_SCAN_PATHS || '.').split(',').map((s) => s.trim()).filter(Boolean);
const FAIL_ON_FINDINGS = (process.env.DEXMOND_FAIL_ON_FINDINGS || 'true') !== 'false';

if (!API_KEY) {
  console.error('DEXMOND_API_KEY is required.');
  process.exit(1);
}

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', 'vendor', '.venv']);
const ALLOWED_EXT = new Set(['.js', '.mjs', '.ts', '.tsx', '.py', '.php', '.sql', '.json', '.yml', '.yaml', '.env', '.sh']);

function collectFiles(target, out = []) {
  if (!fs.existsSync(target) || out.length >= 40) return out;
  const st = fs.statSync(target);
  if (st.isFile()) {
    if (st.size <= 32768 && ALLOWED_EXT.has(path.extname(target).toLowerCase())) out.push(target);
    return out;
  }
  for (const entry of fs.readdirSync(target, { withFileTypes: true })) {
    if (out.length >= 40) break;
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(target, entry.name);
    if (entry.isDirectory()) collectFiles(full, out);
    else if (entry.isFile()) collectFiles(full, out);
  }
  return out;
}

async function dexCall(service, operation, input) {
  const res = await fetch(`${API_BASE}/api/v1/commerce.php`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-API-Key': API_KEY,
      'Idempotency-Key': 'gha-' + crypto.randomBytes(10).toString('hex'),
    },
    body: JSON.stringify({ service, operation, input }),
  });
  const json = await res.json();
  if (!res.ok || !json.ok) throw new Error(json.error || `HTTP ${res.status}`);
  return json;
}

async function main() {
  const files = [];
  for (const p of SCAN_PATHS) collectFiles(p, files);
  if (!files.length) {
    console.log(JSON.stringify({ ok: true, files_scanned: 0, total_findings: 0 }));
    return;
  }

  const dlpItems = files.slice(0, 50).map((f) => ({ id: f, text: fs.readFileSync(f, 'utf8').slice(0, 8000) }));
  const dlpRes = await dexCall('shield', 'dlp_batch', { items: dlpItems, include_pii: false });
  let totalFindings = Number(dlpRes.data?.total_findings || 0);

  const sqlAudits = [];
  for (const f of files.filter((x) => x.toLowerCase().endsWith('.sql')).slice(0, 5)) {
    const aud = await dexCall('sqlalpha', 'audit', { sql: fs.readFileSync(f, 'utf8').slice(0, 16000) });
    if (aud.data?.safe_for_execution === false) {
      totalFindings += Number(aud.data?.findings_count || 1);
      sqlAudits.push({ file: f, grade: aud.data.grade, findings: aud.data.findings });
    }
  }

  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `total_findings=${totalFindings}\n`);
  }

  const summary = {
    ok: totalFindings === 0,
    files_scanned: files.length,
    total_findings: totalFindings,
    dlp_high_risk_items: dlpRes.data?.high_risk_items || 0,
    sql_audit_failures: sqlAudits.length,
  };
  console.log(JSON.stringify(summary, null, 2));

  if (FAIL_ON_FINDINGS && totalFindings > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('Dexmond Security Gate error:', err.message);
  process.exit(1);
});

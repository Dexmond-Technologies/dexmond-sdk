#!/usr/bin/env node
/**
 * Dexmond APK Security Gate (Zero-Dependency Pure Node.js Runner)
 *
 * - Hosted mode (when APK_GATE_API_KEY is set): calls POST https://api.dexmond.com/v1/execute
 *   with service "B-13" (android-apk-inspect), include_sarif: true, and optional ML-DSA-65 receipt.
 * - Offline / demo mode (when APK_GATE_API_KEY is empty): runs pure-memory ZIP Central Directory,
 *   APK Signature Scheme v1/v2/v3, AndroidManifest.xml, network_security_config.xml, DEX WebView
 *   JS-Bridge, and dangerous permission checks locally with zero network calls.
 * - Writes SARIF 2.1.0 for GitHub Code Scanning and enforces fail_on severity gate.
 */
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';

const SEV_RANK = { none: 99, critical: 4, high: 3, medium: 2, low: 1 };
const MAX_HOSTED_APK_BYTES = 7 * 1024 * 1024;
const MAX_ENTRIES = 5000;
const MAX_TOTAL_UNCOMPRESSED = 256 * 1024 * 1024;
const MAX_RATIO = 100;
const APK_SIG_BLOCK_MAGIC = Buffer.from('APK Sig Block 42', 'ascii');

const DANGEROUS_PERMISSIONS = [
  { perm: 'android.permission.BIND_ACCESSIBILITY_SERVICE', severity: 'critical', weight: 25, reason: 'Full UI automation and screen reading privilege.' },
  { perm: 'android.permission.BIND_DEVICE_ADMIN', severity: 'critical', weight: 25, reason: 'Device administrator / lock / wipe privilege.' },
  { perm: 'android.permission.REQUEST_INSTALL_PACKAGES', severity: 'high', weight: 15, reason: 'Can prompt installation of arbitrary third-party APKs.' },
  { perm: 'android.permission.SYSTEM_ALERT_WINDOW', severity: 'high', weight: 15, reason: 'Overlay drawing across other apps (tapjacking/phishing vector).' },
  { perm: 'android.permission.READ_SMS', severity: 'high', weight: 15, reason: 'Reads SMS messages including 2FA/OTP codes.' },
  { perm: 'android.permission.RECEIVE_SMS', severity: 'high', weight: 15, reason: 'Intercepts incoming SMS messages.' },
  { perm: 'android.permission.SEND_SMS', severity: 'high', weight: 15, reason: 'Can send outbound/premium SMS messages.' },
  { perm: 'android.permission.READ_CALL_LOG', severity: 'high', weight: 12, reason: 'Reads user call history.' },
  { perm: 'android.permission.MANAGE_EXTERNAL_STORAGE', severity: 'high', weight: 12, reason: 'Broad access to all shared storage files.' },
  { perm: 'android.permission.ACCESS_BACKGROUND_LOCATION', severity: 'high', weight: 12, reason: 'Continuous background geolocation tracking.' },
  { perm: 'android.permission.ACCESS_FINE_LOCATION', severity: 'medium', weight: 6, reason: 'Precise GPS location access.' },
  { perm: 'android.permission.READ_CONTACTS', severity: 'medium', weight: 6, reason: 'Reads device contacts.' },
  { perm: 'android.permission.RECORD_AUDIO', severity: 'medium', weight: 8, reason: 'Microphone audio capture.' },
  { perm: 'android.permission.CAMERA', severity: 'medium', weight: 6, reason: 'Camera capture access.' },
  { perm: 'android.permission.WRITE_SETTINGS', severity: 'medium', weight: 8, reason: 'Modifies system settings.' },
];

function resolveWorkspacePath(relPath, workspaceRoot) {
  if (!relPath || typeof relPath !== 'string') {
    throw new Error('apk_path is required.');
  }
  const abs = path.resolve(workspaceRoot, relPath);
  const rel = path.relative(workspaceRoot, abs);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Path escapes workspace root: ${relPath}`);
  }
  return abs;
}

function readEntryBuffer(buf, entry, maxBytes) {
  if (entry.uncompSize > maxBytes) return null;
  const off = entry.localHeaderOff;
  if (off + 30 > buf.length || buf.readUInt32LE(off) !== 0x04034b50) return null;
  const nameLen = buf.readUInt16LE(off + 26);
  const extraLen = buf.readUInt16LE(off + 28);
  const dataStart = off + 30 + nameLen + extraLen;
  const dataEnd = dataStart + entry.compSize;
  if (dataEnd > buf.length) return null;
  const slice = buf.subarray(dataStart, dataEnd);
  if (entry.method === 0) return slice.length <= maxBytes ? slice : null;
  if (entry.method === 8) {
    try {
      return zlib.inflateRawSync(slice, { maxOutputLength: maxBytes });
    } catch {
      return null;
    }
  }
  return null;
}

function extractManifestStrings(manifestBuf) {
  if (!manifestBuf || manifestBuf.length === 0) return '';
  const head = manifestBuf.subarray(0, Math.min(64, manifestBuf.length)).toString('utf8').trimStart();
  if (head.startsWith('<')) return manifestBuf.toString('utf8');
  const utf8View = manifestBuf.toString('latin1').replace(/[^\x20-\x7e]+/g, '\n');
  const utf16View = manifestBuf.toString('utf16le').replace(/[^\x20-\x7e]+/g, '\n');
  return `${utf8View}\n${utf16View}`;
}

export function buildSarif(findings, filename) {
  const rulesMap = new Map();
  const results = [];
  for (const f of findings) {
    const code = f.code || 'APK_FINDING';
    const level = (f.severity === 'critical' || f.severity === 'high') ? 'error' : 'warning';
    if (!rulesMap.has(code)) {
      rulesMap.set(code, {
        id: code,
        name: code,
        shortDescription: { text: code },
        defaultConfiguration: { level },
        properties: { tags: ['security', 'android', 'dexmond-apk-gate'] },
      });
    }
    results.push({
      ruleId: code,
      level,
      message: { text: f.message || code },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.location || filename },
            region: { startLine: 1 },
          },
        },
      ],
    });
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'dexmond-apk-gate',
            version: '1.0.0',
            informationUri: 'https://dexmond.com/apk-gate.html',
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}

export function inspectApkLocal(apkBuf, filename) {
  const sha256 = crypto.createHash('sha256').update(apkBuf).digest('hex');
  let eocdOff = -1;
  const minOff = Math.max(0, apkBuf.length - 65557);
  for (let i = apkBuf.length - 22; i >= minOff; i -= 1) {
    if (apkBuf.readUInt32LE(i) === 0x06054b50) {
      eocdOff = i;
      break;
    }
  }
  if (eocdOff < 0) throw new Error('Invalid APK archive: ZIP EOCD signature not found.');
  const cdSize = apkBuf.readUInt32LE(eocdOff + 12);
  const cdOffset = apkBuf.readUInt32LE(eocdOff + 16);
  const hasV2Plus = cdOffset >= 16 && apkBuf.subarray(cdOffset - 16, cdOffset).equals(APK_SIG_BLOCK_MAGIC);

  const entries = [];
  let pos = cdOffset;
  let totalUncompressed = 0;
  let totalCompressed = 0;
  while (pos < cdOffset + cdSize) {
    if (pos + 46 > apkBuf.length || apkBuf.readUInt32LE(pos) !== 0x02014b50) {
      throw new Error('Malformed APK archive: invalid Central Directory header.');
    }
    const method = apkBuf.readUInt16LE(pos + 10);
    const compSize = apkBuf.readUInt32LE(pos + 20);
    const uncompSize = apkBuf.readUInt32LE(pos + 24);
    const nameLen = apkBuf.readUInt16LE(pos + 28);
    const extraLen = apkBuf.readUInt16LE(pos + 30);
    const commentLen = apkBuf.readUInt16LE(pos + 32);
    const localHeaderOff = apkBuf.readUInt32LE(pos + 42);
    const name = apkBuf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
    totalUncompressed += uncompSize;
    totalCompressed += compSize;
    entries.push({ name, method, compSize, uncompSize, localHeaderOff });
    if (entries.length > MAX_ENTRIES) throw new Error(`APK entry count exceeds ${MAX_ENTRIES}.`);
    pos += 46 + nameLen + extraLen + commentLen;
  }

  const ratio = totalCompressed > 0 ? totalUncompressed / totalCompressed : 1;
  const findings = [];
  let riskScore = 0;

  if (totalUncompressed > MAX_TOTAL_UNCOMPRESSED || ratio > MAX_RATIO) {
    findings.push({ severity: 'critical', code: 'APK_ZIP_BOMB_RISK', message: `Archive expansion exceeds threshold (${totalUncompressed} bytes, ratio ${ratio.toFixed(1)}:1).` });
    riskScore += 50;
  }

  let manifestEntry = null;
  const dexEntries = [];
  const nscEntries = [];
  const v1SigFiles = [];
  const traversalEntries = [];

  for (const e of entries) {
    if (e.name.startsWith('/') || e.name.includes('..\\') || e.name.split('/').includes('..')) {
      traversalEntries.push(e.name);
      continue;
    }
    if (e.name === 'AndroidManifest.xml') manifestEntry = e;
    else if (/^classes\d*\.dex$/.test(e.name)) dexEntries.push(e);
    else if (/^res\/xml\/.*network.*security.*\.xml$/i.test(e.name)) nscEntries.push(e);
    else if (/^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(e.name)) v1SigFiles.push(e.name);
  }

  if (traversalEntries.length > 0) {
    findings.push({ severity: 'critical', code: 'APK_ZIP_SLIP_PATH_TRAVERSAL', message: `Detected ${traversalEntries.length} path-traversal archive entry(ies).` });
    riskScore += 45;
  }
  if (!manifestEntry) {
    findings.push({ severity: 'high', code: 'MISSING_ANDROID_MANIFEST', message: 'Archive does not contain AndroidManifest.xml.' });
    riskScore += 20;
  }
  if (v1SigFiles.length === 0 && !hasV2Plus) {
    findings.push({ severity: 'medium', code: 'APK_UNSIGNED', message: 'No v1 JAR or v2/v3 APK Signature Block detected.' });
    riskScore += 10;
  }

  if (manifestEntry && totalUncompressed <= MAX_TOTAL_UNCOMPRESSED && ratio <= MAX_RATIO) {
    const manifestBuf = readEntryBuffer(apkBuf, manifestEntry, 2 * 1024 * 1024);
    if (manifestBuf) {
      const text = extractManifestStrings(manifestBuf);
      for (const rule of DANGEROUS_PERMISSIONS) {
        if (text.includes(rule.perm)) {
          findings.push({ severity: rule.severity, code: `PERM_${rule.perm.split('.').pop()}`, message: `${rule.perm}: ${rule.reason}`, location: 'AndroidManifest.xml' });
          riskScore += rule.weight;
        }
      }
      if (/android:debuggable\s*=\s*["']true["']/i.test(text) || (/\bdebuggable\b/.test(text) && !/android:debuggable\s*=\s*["']false["']/i.test(text))) {
        findings.push({ severity: 'high', code: 'ANDROID_DEBUGGABLE_DETECTED', message: 'Manifest sets android:debuggable="true"; production APKs must disable debugging.', location: 'AndroidManifest.xml' });
        riskScore += 20;
      }
      if (/android:allowBackup\s*=\s*["']true["']/i.test(text)) {
        findings.push({ severity: 'medium', code: 'ANDROID_ALLOW_BACKUP_ENABLED', message: 'Manifest sets android:allowBackup="true".', location: 'AndroidManifest.xml' });
        riskScore += 8;
      }
      if (/android:usesCleartextTraffic\s*=\s*["']true["']/i.test(text)) {
        findings.push({ severity: 'medium', code: 'ANDROID_CLEARTEXT_TRAFFIC_ENABLED', message: 'Manifest sets android:usesCleartextTraffic="true".', location: 'AndroidManifest.xml' });
        riskScore += 10;
      }
      const exportedRe = /<(service|receiver|provider)\b[^>]*android:exported\s*=\s*["']true["'][^>]*>/gi;
      let em;
      let unprotected = 0;
      while ((em = exportedRe.exec(text)) !== null) {
        if (!/android:permission\s*=/i.test(em[0])) unprotected += 1;
      }
      if (unprotected > 0) {
        findings.push({ severity: 'high', code: 'ANDROID_EXPORTED_COMPONENT_UNPROTECTED', message: `${unprotected} exported service/receiver/provider component(s) lack android:permission.`, location: 'AndroidManifest.xml' });
        riskScore += Math.min(25, unprotected * 15);
      }
    }
  }

  for (const nsc of nscEntries.slice(0, 4)) {
    const nscBuf = readEntryBuffer(apkBuf, nsc, 64 * 1024);
    if (!nscBuf) continue;
    const nscText = extractManifestStrings(nscBuf);
    if (/cleartextTrafficPermitted\s*=\s*["']true["']/i.test(nscText)) {
      findings.push({ severity: 'high', code: 'ANDROID_NSC_CLEARTEXT_PERMITTED', message: `${nsc.name} permits cleartext HTTP traffic.`, location: nsc.name });
      riskScore += 15;
    }
    if (/certificates\b[^>]*src\s*=\s*["']user["']/i.test(nscText)) {
      findings.push({ severity: 'high', code: 'ANDROID_NSC_USER_CA_TRUSTED', message: `${nsc.name} trusts user-installed CA certificates.`, location: nsc.name });
      riskScore += 15;
    }
  }

  for (const dex of dexEntries.slice(0, 2)) {
    const dexBuf = readEntryBuffer(apkBuf, dex, 256 * 1024);
    if (!dexBuf) continue;
    const s = dexBuf.toString('latin1');
    if (s.includes('addJavascriptInterface') && s.includes('setJavaScriptEnabled')) {
      findings.push({ severity: 'high', code: 'ANDROID_WEBVIEW_JS_BRIDGE', message: `${dex.name} uses addJavascriptInterface with setJavaScriptEnabled.`, location: dex.name });
      riskScore += 15;
    }
    if (s.includes('setAllowUniversalAccessFromFileURLs') || s.includes('setAllowFileAccessFromFileURLs')) {
      findings.push({ severity: 'critical', code: 'ANDROID_WEBVIEW_UNIVERSAL_FILE_ACCESS', message: `${dex.name} enables universal/file URL WebView access.`, location: dex.name });
      riskScore += 25;
    }
  }

  riskScore = Math.min(100, riskScore);
  const verdict = riskScore >= 60 ? 'CRITICAL_RISK' : riskScore >= 35 ? 'HIGH_RISK' : riskScore >= 15 ? 'MODERATE_RISK' : 'LOW_RISK';
  return {
    mode: 'local_offline',
    filename,
    sha256,
    risk_score: riskScore,
    verdict,
    findings,
    sarif: buildSarif(findings, filename),
  };
}

async function runHosted(apkBuf, filename, apiUrl, apiKey, signReceipt) {
  if (apkBuf.length > MAX_HOSTED_APK_BYTES) {
    throw new Error(`APK size (${apkBuf.length} bytes) exceeds hosted B-13 limit (${MAX_HOSTED_APK_BYTES} bytes).`);
  }
  const url = `${apiUrl.replace(/\/+$/, '')}/v1/execute`;
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-API-Key': apiKey,
    },
    body: JSON.stringify({
      service: 'B-13',
      sign_receipt: signReceipt,
      params: {
        filename,
        apk_b64: apkBuf.toString('base64'),
        include_sarif: true,
      },
    }),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data) {
    throw new Error(`Hosted B-13 API returned HTTP ${res.status}: ${JSON.stringify(data || {})}`);
  }
  const result = data.result || data;
  return {
    mode: 'hosted_b13',
    filename: result.filename || filename,
    sha256: result.sha256 || crypto.createHash('sha256').update(apkBuf).digest('hex'),
    risk_score: result.risk_score ?? 0,
    verdict: result.verdict || 'LOW_RISK',
    findings: Array.isArray(result.findings) ? result.findings : [],
    sarif: result.sarif || buildSarif(result.findings || [], filename),
    proof_receipt: data.proof_receipt || null,
  };
}

function writeGhOutput(pairs) {
  const outPath = process.env.GITHUB_OUTPUT;
  if (!outPath) return;
  const lines = Object.entries(pairs).map(([k, v]) => `${k}=${String(v).replace(/[\r\n]/g, ' ')}`);
  fs.appendFileSync(outPath, lines.join('\n') + '\n', 'utf8');
}

function writeStepSummary(report) {
  const sumPath = process.env.GITHUB_STEP_SUMMARY;
  if (!sumPath) return;
  const rows = report.findings.length
    ? report.findings.map((f) => `| \`${f.severity.toUpperCase()}\` | \`${f.code}\` | ${f.message.replace(/\|/g, '\\|')} |`).join('\n')
    : '| `PASS` | `CLEAN` | No security issues detected |';
  const md = [
    `## Dexmond APK Security Gate (\`${report.mode}\`)`,
    `- **APK:** \`${report.filename}\` (\`sha256:${report.sha256.slice(0, 16)}...\`)`,
    `- **Verdict:** **${report.verdict}** (Risk Score: **${report.risk_score}/100**, Findings: **${report.findings.length}**)`,
    report.proof_receipt ? `- **Compliance Proof:** \`${report.proof_receipt.signature_alg}\` (\`${report.proof_receipt.proof_key_id}\`)` : '',
    '',
    '| Severity | Rule | Finding |',
    '|---|---|---|',
    rows,
    '',
  ].filter(Boolean).join('\n');
  fs.appendFileSync(sumPath, md + '\n', 'utf8');
}

async function main() {
  const workspaceRoot = process.env.GITHUB_WORKSPACE || process.cwd();
  const apkRel = process.env.APK_GATE_PATH || process.argv[2] || '';
  const apiKey = (process.env.APK_GATE_API_KEY || '').trim();
  const apiUrl = (process.env.APK_GATE_API_URL || 'https://api.dexmond.com').trim();
  const failOn = (process.env.APK_GATE_FAIL_ON || 'high').trim().toLowerCase();
  const sarifRel = (process.env.APK_GATE_SARIF_OUTPUT || 'dexmond-apk-gate.sarif').trim();
  const signReceipt = (process.env.APK_GATE_SIGN_RECEIPT || 'true').trim().toLowerCase() !== 'false';

  const absApk = resolveWorkspacePath(apkRel, workspaceRoot);
  const st = fs.lstatSync(absApk);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing non-regular file or symlink: ${apkRel}`);
  }
  const apkBuf = fs.readFileSync(absApk);
  const filename = path.basename(absApk);

  const report = apiKey
    ? await runHosted(apkBuf, filename, apiUrl, apiKey, signReceipt)
    : inspectApkLocal(apkBuf, filename);

  const absSarif = resolveWorkspacePath(sarifRel, workspaceRoot);
  fs.writeFileSync(absSarif, JSON.stringify(report.sarif, null, 2), 'utf8');

  writeGhOutput({
    risk_score: report.risk_score,
    verdict: report.verdict,
    findings_count: report.findings.length,
    sha256: report.sha256,
    sarif_file: sarifRel,
  });
  writeStepSummary(report);

  console.log(`[dexmond-apk-gate] mode=${report.mode} file=${filename} verdict=${report.verdict} risk_score=${report.risk_score} findings=${report.findings.length} sarif=${sarifRel}`);
  for (const f of report.findings) {
    console.log(`  [${String(f.severity).toUpperCase()}] ${f.code}: ${f.message}`);
  }

  const threshold = SEV_RANK[failOn] ?? SEV_RANK.high;
  const blocking = report.findings.filter((f) => (SEV_RANK[String(f.severity).toLowerCase()] || 0) >= threshold);
  if (blocking.length > 0) {
    console.error(`[dexmond-apk-gate] FAILED: ${blocking.length} finding(s) met or exceeded fail_on="${failOn}".`);
    process.exit(1);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((err) => {
    console.error(`[dexmond-apk-gate] ERROR: ${err.message}`);
    process.exit(2);
  });
}

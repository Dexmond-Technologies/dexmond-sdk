import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectApkLocal } from './run.mjs';

function makeStoredZip(files) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;

  for (const { name, data } of files) {
    const nameBuf = Buffer.from(name, 'utf8');
    const body = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
    const local = Buffer.alloc(30 + nameBuf.length + body.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 8);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(body.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    nameBuf.copy(local, 30);
    body.copy(local, 30 + nameBuf.length);
    localParts.push(local);

    const cd = Buffer.alloc(46 + nameBuf.length);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(0, 10);
    cd.writeUInt32LE(body.length, 20);
    cd.writeUInt32LE(body.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);
    nameBuf.copy(cd, 46);
    cdParts.push(cd);
    offset += local.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

test('dexmond-apk-gate catches debuggable, NSC user CA, WebView universal file access & emits SARIF 2.1.0', () => {
  const riskyApk = makeStoredZip([
    {
      name: 'AndroidManifest.xml',
      data: '<manifest><uses-permission android:name="android.permission.READ_SMS"/><application android:debuggable="true"><service android:name=".SyncSvc" android:exported="true"/></application></manifest>',
    },
    {
      name: 'res/xml/network_security_config.xml',
      data: '<network-security-config><base-config cleartextTrafficPermitted="true"><trust-anchors><certificates src="user"/></trust-anchors></base-config></network-security-config>',
    },
    {
      name: 'classes.dex',
      data: 'dex\n035\0setJavaScriptEnabled addJavascriptInterface setAllowUniversalAccessFromFileURLs',
    },
  ]);

  const rep = inspectApkLocal(riskyApk, 'risky-release.apk');
  assert.equal(rep.verdict, 'CRITICAL_RISK');
  assert.ok(rep.risk_score >= 80);
  const codes = new Set(rep.findings.map((f) => f.code));
  assert.ok(codes.has('ANDROID_DEBUGGABLE_DETECTED'));
  assert.ok(codes.has('ANDROID_EXPORTED_COMPONENT_UNPROTECTED'));
  assert.ok(codes.has('ANDROID_NSC_CLEARTEXT_PERMITTED'));
  assert.ok(codes.has('ANDROID_NSC_USER_CA_TRUSTED'));
  assert.ok(codes.has('ANDROID_WEBVIEW_JS_BRIDGE'));
  assert.ok(codes.has('ANDROID_WEBVIEW_UNIVERSAL_FILE_ACCESS'));
  assert.equal(rep.sarif.version, '2.1.0');
  assert.ok(rep.sarif.runs[0].results.length >= 6);
});

test('dexmond-apk-gate passes hardened signed release APK with LOW_RISK', () => {
  const cleanApk = makeStoredZip([
    {
      name: 'AndroidManifest.xml',
      data: '<manifest><uses-permission android:name="android.permission.INTERNET"/><application android:debuggable="false" android:allowBackup="false" android:usesCleartextTraffic="false"></application></manifest>',
    },
    { name: 'classes.dex', data: 'dex\n035\0MainActivity' },
    { name: 'META-INF/CERT.RSA', data: 'SIG' },
  ]);

  const rep = inspectApkLocal(cleanApk, 'hardened-release.apk');
  assert.equal(rep.verdict, 'LOW_RISK');
  assert.equal(rep.risk_score, 0);
  assert.equal(rep.findings.length, 0);
});

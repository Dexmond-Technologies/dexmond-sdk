'use strict';

const crypto = require('node:crypto');
const path = require('node:path');

const SUPPORTED_EXT = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
  '.py', '.php', '.sql', '.json', '.yml', '.yaml',
  '.env', '.sh', '.toml', '.ini',
]);

const CODE_EXT = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.php',
]);

const DEFAULT_API_BASE = 'https://dexmond.com';

function offsetToPosition(text, offset) {
  const safeOffset = Math.max(0, Math.min(Number(offset) || 0, text.length));
  let line = 0;
  let lastNl = -1;
  for (let i = 0; i < safeOffset; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lastNl = i;
    }
  }
  return { line, character: safeOffset - lastNl - 1 };
}

function getLineBounds(text, zeroBasedLine) {
  const lines = text.split('\n');
  const clamped = Math.max(0, Math.min(zeroBasedLine, Math.max(0, lines.length - 1)));
  const content = lines[clamped] || '';
  return {
    startLine: clamped,
    startCol: 0,
    endLine: clamped,
    endCol: Math.max(1, content.length),
  };
}

function findSqlLine(text, code, message) {
  const lines = text.split('\n');
  const lowerCode = String(code || '').toLowerCase();
  const patterns = [];
  if (lowerCode.includes('permissive') || lowerCode.includes('using_true')) {
    patterns.push(/using\s*\(\s*true\s*\)/i, /with\s+check\s*\(\s*true\s*\)/i, /create\s+policy/i);
  } else if (lowerCode.includes('rls')) {
    const tableMatch = String(message || '').match(/:\s*([a-zA-Z0-9_."]+)/);
    if (tableMatch) {
      patterns.push(new RegExp(`create\\s+table\\s+(?:if\\s+not\\s+exists\\s+)?[^\\n]*${tableMatch[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`, 'i'));
    }
    patterns.push(/create\s+table/i, /alter\s+table/i);
  } else if (lowerCode.includes('grant') || lowerCode.includes('public')) {
    patterns.push(/grant\s+/i);
  } else if (lowerCode.includes('drop') || lowerCode.includes('truncate') || lowerCode.includes('delete')) {
    patterns.push(/\b(drop|truncate|delete)\b/i);
  }
  for (const re of patterns) {
    const idx = lines.findIndex((l) => re.test(l));
    if (idx !== -1) return idx;
  }
  return 0;
}

function findToolLine(text, toolName) {
  if (!toolName) return 0;
  const lines = text.split('\n');
  const escaped = String(toolName).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`"name"\\s*:\\s*"${escaped}"`);
  const idx = lines.findIndex((l) => re.test(l));
  return idx !== -1 ? idx : 0;
}

function extractMcpTools(text) {
  try {
    const parsed = JSON.parse(text);
    const toolsArr = Array.isArray(parsed?.tools)
      ? parsed.tools
      : (Array.isArray(parsed?.result?.tools) ? parsed.result.tools : null);
    if (toolsArr && toolsArr.length > 0 && typeof toolsArr[0]?.name === 'string') {
      return toolsArr;
    }
  } catch (_) {
    // Not a valid MCP JSON manifest
  }
  return null;
}

function detectScanTargets(filePath, text, opts = {}) {
  const baseName = path.basename(filePath || '').toLowerCase();
  const ext = path.extname(filePath || '').toLowerCase();
  const isEnvFile = baseName === '.env' || baseName.startsWith('.env.');
  const supported = isEnvFile || SUPPORTED_EXT.has(ext);
  if (!supported) {
    return { supported: false, dlp: false, sql: false, cwe: false, mcpTools: null, ext };
  }
  const enableCweReview = opts.enableCweReview !== false;
  const enableMcpAudit = opts.enableMcpAudit !== false;
  const mcpTools = enableMcpAudit && ext === '.json' ? extractMcpTools(text) : null;
  return {
    supported: true,
    dlp: true,
    sql: ext === '.sql',
    cwe: enableCweReview && CODE_EXT.has(ext),
    mcpTools,
    ext,
  };
}

async function dexCall(service, operation, input, config = {}, fetchImpl = globalThis.fetch) {
  if (typeof fetchImpl !== 'function') {
    throw new Error('Global fetch API is unavailable in this runtime.');
  }
  const apiBase = String(config.apiBase || DEFAULT_API_BASE).replace(/\/+$/, '');
  const apiKey = String(config.apiKey || '').trim();
  const demoMode = Boolean(config.demoMode) || !apiKey;

  const url = demoMode ? `${apiBase}/api/demo.php` : `${apiBase}/api/v1/commerce.php`;
  const headers = { 'Content-Type': 'application/json' };
  let payload;
  if (demoMode) {
    payload = { demo: `${service}.${operation}`, input };
  } else {
    headers['X-API-Key'] = apiKey;
    headers['Idempotency-Key'] = 'vsc-' + crypto.randomBytes(10).toString('hex');
    payload = { service, operation, input };
  }

  const res = await fetchImpl(url, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
    signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(15000) : undefined,
  });

  let json;
  try {
    json = await res.json();
  } catch (_) {
    throw new Error(`Invalid JSON response from Dexmond API (HTTP ${res.status})`);
  }

  if (!res.ok || !json.ok) {
    throw new Error(json.error || `Dexmond API HTTP ${res.status}`);
  }
  return { ...json, _mode: demoMode ? 'demo_mode' : 'live_api' };
}

async function scanDocumentText({ filePath, text, config = {}, fetchImpl = globalThis.fetch }) {
  const targets = detectScanTargets(filePath, text, config);
  if (!targets.supported || !text || !text.trim()) {
    return { findings: [], enginesRun: [], mode: (!config.apiKey || config.demoMode) ? 'demo_mode' : 'live_api' };
  }

  const findings = [];
  const enginesRun = [];
  let mode = (!config.apiKey || config.demoMode) ? 'demo_mode' : 'live_api';

  // 1. Shield DLP v2 (Secrets)
  if (targets.dlp) {
    enginesRun.push('shield.dlp_scan');
    const dlpRes = await dexCall(
      'shield',
      'dlp_scan',
      { text: text.slice(0, 8000), include_pii: false },
      config,
      fetchImpl
    );
    mode = dlpRes._mode;
    for (const item of dlpRes.data?.findings || []) {
      const startPos = typeof item.start === 'number' ? offsetToPosition(text, item.start) : { line: 0, character: 0 };
      const endPos = typeof item.end === 'number' && item.end > item.start
        ? offsetToPosition(text, item.end)
        : { line: startPos.line, character: startPos.character + 1 };
      findings.push({
        engine: 'shield.dlp_scan',
        ruleId: `DEXMOND_DLP_${String(item.type || 'SECRET').toUpperCase()}`,
        severity: String(item.severity || 'high').toLowerCase(),
        cwe: 'CWE-798',
        message: `Secret detected (${item.type || 'credential'}${item.masked_preview ? `: ${item.masked_preview}` : ''}). Rotate credential immediately and move to environment secrets.`,
        remediation: 'Rotate credential immediately and inject via environment secrets.',
        startLine: startPos.line,
        startCol: startPos.character,
        endLine: endPos.line,
        endCol: endPos.character,
      });
    }
  }

  // 2. Agent SQL-Alpha v2 (PostgreSQL / Supabase RLS + SQLi)
  if (targets.sql) {
    enginesRun.push('sqlalpha.audit');
    const sqlRes = await dexCall(
      'sqlalpha',
      'audit',
      { sql: text.slice(0, 16000) },
      config,
      fetchImpl
    );
    mode = sqlRes._mode;
    for (const sf of sqlRes.data?.findings || []) {
      const lineIdx = findSqlLine(text, sf.code, sf.message);
      const bounds = getLineBounds(text, lineIdx);
      const fix = sf.fix || sf.remediation || 'Harden SQL statement and enable/force PostgreSQL RLS.';
      findings.push({
        engine: 'sqlalpha.audit',
        ruleId: `DEXMOND_SQL_${String(sf.code || 'VIOLATION').toUpperCase()}`,
        severity: String(sf.severity || 'high').toLowerCase(),
        cwe: String(sf.code || '').toLowerCase().includes('rls') ? 'CWE-284' : 'CWE-89',
        message: `${sf.message || sf.code} — ${fix}`,
        remediation: fix,
        ...bounds,
      });
    }
  }

  // 3. 17-CWE Static Code Security Review
  if (targets.cwe) {
    enginesRun.push('ai.security_review');
    const lang = targets.ext.replace('.', '') || 'js';
    const cweRes = await dexCall(
      'ai',
      'security_review',
      { code: text.slice(0, 3500), language: lang, deep_ai_analysis: false },
      config,
      fetchImpl
    );
    mode = cweRes._mode;
    const list = cweRes.data?.findings || cweRes.data?.static_findings || [];
    for (const cf of list) {
      const lineIdx = Math.max(0, Number(cf.line || 1) - 1);
      const bounds = getLineBounds(text, lineIdx);
      const remediation = cf.remediation || cf.fix || 'Remediate CWE finding before merge.';
      findings.push({
        engine: 'ai.security_review',
        ruleId: `DEXMOND_CWE_${String(cf.rule_id || cf.cwe || 'FINDING').replace(/[^A-Za-z0-9_-]/g, '_').toUpperCase()}`,
        severity: String(cf.severity || 'high').toLowerCase(),
        cwe: cf.cwe || null,
        message: `${cf.cwe ? `[${cf.cwe}] ` : ''}${cf.title || cf.message || cf.rule_id} — ${remediation}`,
        remediation,
        ...bounds,
      });
    }
  }

  // 4. MCP 2025-06-18 Tool-Poisoning & Annotation Audit
  if (targets.mcpTools) {
    enginesRun.push('shield.mcp_audit');
    const mcpRes = await dexCall(
      'shield',
      'mcp_audit',
      { tools: targets.mcpTools },
      config,
      fetchImpl
    );
    mode = mcpRes._mode;
    for (const mf of mcpRes.data?.findings || []) {
      const lineIdx = findToolLine(text, mf.tool);
      const bounds = getLineBounds(text, lineIdx);
      const remediation = mf.remediation || 'Harden MCP tool schema and add explicit MCP 2025-06-18 annotations.';
      findings.push({
        engine: 'shield.mcp_audit',
        ruleId: String(mf.rule_id || 'MCP-AUDIT-FINDING'),
        severity: String(mf.severity || 'high').toLowerCase(),
        cwe: mf.cwe || 'CWE-74',
        message: `[${mf.tool || 'mcp'}] ${mf.message || mf.rule_id} — ${remediation}`,
        remediation,
        ...bounds,
      });
    }
  }

  return { findings, enginesRun, mode };
}

function mapSeverity(severity, DiagnosticSeverity) {
  const s = String(severity || 'high').toLowerCase();
  if (s === 'critical' || s === 'high') return DiagnosticSeverity.Error;
  if (s === 'medium') return DiagnosticSeverity.Warning;
  return DiagnosticSeverity.Information;
}

function mapFindingsToDiagnostics(findings, vscodeApi) {
  return findings.map((f) => {
    const range = new vscodeApi.Range(
      new vscodeApi.Position(f.startLine, f.startCol),
      new vscodeApi.Position(f.endLine, f.endCol)
    );
    const diag = new vscodeApi.Diagnostic(
      range,
      f.message,
      mapSeverity(f.severity, vscodeApi.DiagnosticSeverity)
    );
    diag.source = 'Dexmond';
    diag.code = f.ruleId;
    return diag;
  });
}

function readExtensionConfig(vscodeApi, env = process.env) {
  const cfg = vscodeApi.workspace.getConfiguration('dexmond');
  const settingKey = String(cfg.get('apiKey', '') || '').trim();
  const envKey = String(env.DEXMOND_API_KEY || '').trim();
  return {
    apiKey: settingKey || envKey,
    apiBase: String(cfg.get('apiBase', DEFAULT_API_BASE) || DEFAULT_API_BASE),
    demoMode: Boolean(cfg.get('demoMode', false)),
    scanOnSave: Boolean(cfg.get('scanOnSave', false)),
    enableCweReview: cfg.get('enableCweReview', true) !== false,
    enableMcpAudit: cfg.get('enableMcpAudit', true) !== false,
    maxWorkspaceFiles: Math.max(1, Math.min(100, Number(cfg.get('maxWorkspaceFiles', 25)) || 25)),
  };
}

function buildRlsQuickFixPatch(sqlText, diagnostic) {
  const code = String(diagnostic?.code || '').toUpperCase();
  const message = String(diagnostic?.message || '');
  const lines = String(sqlText || '').split('\n');
  const lineIdx = Math.max(0, Math.min(Number(diagnostic?.range?.start?.line || 0), Math.max(0, lines.length - 1)));
  const targetLine = lines[lineIdx] || '';

  if (code.includes('PERMISSIVE') || code.includes('USING_TRUE') || /using\s*\(\s*true\s*\)/i.test(targetLine)) {
    const replaced = targetLine
      .replace(/USING\s*\(\s*true\s*\)/gi, 'USING (auth.uid() = user_id)')
      .replace(/WITH\s+CHECK\s*\(\s*true\s*\)/gi, 'WITH CHECK (auth.uid() = user_id)');
    if (replaced !== targetLine) {
      return {
        title: 'Dexmond RLSGuard: Replace permissive USING(true) with auth.uid() = user_id',
        kind: 'replace_line',
        line: lineIdx,
        newText: replaced,
      };
    }
  }

  if (code.includes('RLS') || /row\s+level\s+security/i.test(message)) {
    const tblMatch = targetLine.match(/CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)/i)
      || message.match(/:\s*([a-zA-Z0-9_."]+)/);
    const rawTbl = (tblMatch ? tblMatch[1] : 'public.your_table').replace(/"/g, '');
    const qualified = rawTbl.includes('.') ? rawTbl : `public.${rawTbl}`;
    const shortName = qualified.split('.').pop();
    const snippet = [
      '',
      `-- Dexmond RLSGuard Auto-Fix for ${qualified}`,
      `ALTER TABLE ${qualified} ENABLE ROW LEVEL SECURITY;`,
      `ALTER TABLE ${qualified} FORCE ROW LEVEL SECURITY;`,
      `CREATE POLICY "${shortName}_owner_isolation"`,
      `  ON ${qualified}`,
      `  FOR ALL`,
      `  TO authenticated`,
      `  USING (auth.uid() = user_id)`,
      `  WITH CHECK (auth.uid() = user_id);`,
      '',
    ].join('\n');
    return {
      title: `Dexmond RLSGuard: Enable & Force RLS + owner policy on ${qualified}`,
      kind: 'append_eof',
      newText: snippet,
    };
  }

  return null;
}

function createExtension(vscodeApi, options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const env = options.env || process.env;
  let diagnostics = null;
  let statusBarItem = null;

  async function scanDocument(doc, { silent = false } = {}) {
    if (!doc || !doc.uri) return { findings: [], mode: 'demo_mode' };
    const filePath = doc.uri.fsPath || doc.fileName || '';
    const config = readExtensionConfig(vscodeApi, env);
    if (statusBarItem) {
      statusBarItem.text = '$(sync~spin) Dexmond: Scanning...';
      statusBarItem.show();
    }
    try {
      const result = await scanDocumentText({
        filePath,
        text: doc.getText(),
        config,
        fetchImpl,
      });
      const diags = mapFindingsToDiagnostics(result.findings, vscodeApi);
      diagnostics.set(doc.uri, diags);

      if (statusBarItem) {
        statusBarItem.text = result.findings.length === 0
          ? `$(shield) Dexmond: Clean (${result.mode})`
          : `$(warning) Dexmond: ${result.findings.length} finding(s)`;
        statusBarItem.show();
      }
      if (!silent) {
        if (result.findings.length === 0) {
          vscodeApi.window.showInformationMessage(
            `Dexmond Security Gate: 0 findings in ${path.basename(filePath)} (${result.mode}).`
          );
        } else {
          vscodeApi.window.showWarningMessage(
            `Dexmond Security Gate: ${result.findings.length} finding(s) in ${path.basename(filePath)} (${result.mode}). Check the Problems panel.`
          );
        }
      }
      return result;
    } catch (err) {
      if (statusBarItem) {
        statusBarItem.text = '$(error) Dexmond: Scan Error';
        statusBarItem.show();
      }
      if (!silent) {
        vscodeApi.window.showErrorMessage(`Dexmond scan failed: ${err.message}`);
      }
      throw err;
    }
  }

  async function scanWorkspace() {
    const config = readExtensionConfig(vscodeApi, env);
    const glob = '**/*.{js,mjs,cjs,ts,tsx,jsx,py,php,sql,json,yml,yaml,env,sh}';
    const exclude = '**/{node_modules,.git,dist,build,vendor,.venv}/**';
    const uris = await vscodeApi.workspace.findFiles(glob, exclude, config.maxWorkspaceFiles);

    diagnostics.clear();
    let totalFindings = 0;
    let scannedCount = 0;
    let lastMode = (!config.apiKey || config.demoMode) ? 'demo_mode' : 'live_api';

    for (const uri of uris) {
      const doc = await vscodeApi.workspace.openTextDocument(uri);
      const res = await scanDocument(doc, { silent: true });
      scannedCount++;
      totalFindings += res.findings.length;
      lastMode = res.mode;
    }

    if (statusBarItem) {
      statusBarItem.text = totalFindings === 0
        ? `$(shield) Dexmond: ${scannedCount} files clean`
        : `$(warning) Dexmond: ${totalFindings} finding(s) in ${scannedCount} files`;
      statusBarItem.show();
    }

    const msg = `Dexmond Workspace Scan complete: ${totalFindings} finding(s) across ${scannedCount} file(s) (${lastMode}).`;
    if (totalFindings > 0) {
      vscodeApi.window.showWarningMessage(msg);
    } else {
      vscodeApi.window.showInformationMessage(msg);
    }
    return { scannedCount, totalFindings, mode: lastMode };
  }

  function activate(context) {
    diagnostics = vscodeApi.languages.createDiagnosticCollection('dexmond');
    if (typeof vscodeApi.window.createStatusBarItem === 'function') {
      statusBarItem = vscodeApi.window.createStatusBarItem(vscodeApi.StatusBarAlignment?.Right ?? 2, 100);
      statusBarItem.command = 'dexmond.scanFile';
      statusBarItem.text = '$(shield) Dexmond';
      statusBarItem.tooltip = 'Click to scan active file with Dexmond Security Gate';
      statusBarItem.show();
      context.subscriptions.push(statusBarItem);
    }

    const scanFileCmd = vscodeApi.commands.registerCommand('dexmond.scanFile', async () => {
      const editor = vscodeApi.window.activeTextEditor;
      if (!editor || !editor.document) {
        vscodeApi.window.showInformationMessage('Dexmond: Open a file to scan.');
        return null;
      }
      return scanDocument(editor.document, { silent: false });
    });

    const scanWorkspaceCmd = vscodeApi.commands.registerCommand('dexmond.scanWorkspace', async () => {
      return scanWorkspace();
    });

    const onSaveListener = vscodeApi.workspace.onDidSaveTextDocument(async (doc) => {
      const config = readExtensionConfig(vscodeApi, env);
      if (!config.scanOnSave) return;
      try {
        await scanDocument(doc, { silent: true });
      } catch (_) {
        // Already surfaced on status bar
      }
    });

    if (typeof vscodeApi.languages.registerCodeActionsProvider === 'function') {
      const rlsProvider = {
        provideCodeActions(document, _range, actionContext) {
          const actions = [];
          const docText = typeof document?.getText === 'function' ? document.getText() : '';
          const diags = Array.isArray(actionContext?.diagnostics) ? actionContext.diagnostics : [];
          for (const diag of diags) {
            if (diag.source !== 'Dexmond') continue;
            const fix = buildRlsQuickFixPatch(docText, diag);
            if (!fix) continue;
            const action = new vscodeApi.CodeAction(
              fix.title,
              vscodeApi.CodeActionKind?.QuickFix || 'quickfix'
            );
            action.diagnostics = [diag];
            action.isPreferred = true;
            const edit = new vscodeApi.WorkspaceEdit();
            if (fix.kind === 'replace_line') {
              const lineLen = (docText.split('\n')[fix.line] || '').length;
              edit.replace(
                document.uri,
                new vscodeApi.Range(
                  new vscodeApi.Position(fix.line, 0),
                  new vscodeApi.Position(fix.line, lineLen)
                ),
                fix.newText
              );
            } else {
              const linesArr = docText.split('\n');
              const lastLine = Math.max(0, linesArr.length - 1);
              const lastCol = (linesArr[lastLine] || '').length;
              edit.insert(document.uri, new vscodeApi.Position(lastLine, lastCol), fix.newText);
            }
            action.edit = edit;
            actions.push(action);
          }
          return actions;
        },
      };
      const codeActionsDisposable = vscodeApi.languages.registerCodeActionsProvider(
        { language: 'sql' },
        rlsProvider
      );
      context.subscriptions.push(codeActionsDisposable);
    }

    context.subscriptions.push(diagnostics, scanFileCmd, scanWorkspaceCmd, onSaveListener);
    return { diagnostics, scanDocument, scanWorkspace };
  }

  function deactivate() {
    if (diagnostics) diagnostics.dispose();
    if (statusBarItem) statusBarItem.dispose();
  }

  return { activate, deactivate };
}

let defaultExtension = null;

function activate(context) {
  // eslint-disable-next-line import/no-unresolved
  const vscode = require('vscode');
  defaultExtension = createExtension(vscode);
  return defaultExtension.activate(context);
}

function deactivate() {
  if (defaultExtension) defaultExtension.deactivate();
}

module.exports = {
  activate,
  deactivate,
  createExtension,
  dexCall,
  scanDocumentText,
  mapFindingsToDiagnostics,
  mapSeverity,
  detectScanTargets,
  offsetToPosition,
  findSqlLine,
  findToolLine,
  extractMcpTools,
  buildRlsQuickFixPatch,
};

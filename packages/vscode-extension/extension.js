'use strict';

const path = require('node:path');
const {
  CONTRACT_VERSION,
  DEFAULT_API_BASE,
  CAPABILITIES,
  validateApiBaseUrl,
  compareFindingsDeterministic,
  buildSarifReport,
} = require('./lib/contracts');
const {
  isKubernetesYaml,
  extractTerraformBlocks,
  compileIacGraph,
  solveLocalCloudCut,
  analyzeCloudCutDocument,
} = require('./lib/cloudcut');
const {
  buildRlsQuickFixPatch,
  buildCloudCutQuickFixPatch,
  buildQuickFixPatch,
} = require('./lib/quickfix');
const {
  offsetToPosition,
  getLineBounds,
  findSqlLine,
  findToolLine,
  findJsonKeyLine,
  extractMcpTools,
  extractMcpConfig,
  auditMcpToolsLocal,
  auditMcpConfigLocal,
  analyzeMcpDocument,
  detectScanTargets,
  dexCall,
  scanDocumentText,
  runSelfDiagnostics,
} = require('./lib/analyzers');
const {
  HOSTED_MCP_URL,
  PINNED_MCP_SERVER_SPEC,
  LOCKFILE_SCHEMA,
  MCP_CLIENT_TARGETS,
  WORKSPACE_MCP_CONFIG_PATHS,
  buildWorkspaceMcpLock,
  buildSecureMcpConfig,
  mergeMcpConfigSafely,
  verifyWorkspaceMcpLock,
} = require('./lib/mcpSetup');

function mapSeverity(severity, DiagnosticSeverity) {
  const s = String(severity || 'high').toLowerCase();
  if (s === 'critical' || s === 'high') return DiagnosticSeverity.Error;
  if (s === 'medium') return DiagnosticSeverity.Warning;
  return DiagnosticSeverity.Information;
}

function mapFindingsToDiagnostics(findings, vscodeApi) {
  return [...findings].sort(compareFindingsDeterministic).map((f) => {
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
    enableCloudCut: cfg.get('enableCloudCut', true) !== false,
    maxWorkspaceFiles: Math.max(1, Math.min(100, Number(cfg.get('maxWorkspaceFiles', 25)) || 25)),
  };
}

function createExtension(vscodeApi, options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const env = options.env || process.env;
  let diagnostics = null;
  let statusBarItem = null;
  let outputChannel = null;
  const lastFindingsByFile = new Map();
  let lastScanMeta = { traceId: null, mode: 'demo_mode', enginesRun: [] };

  function logTrace(event, data = {}) {
    if (!outputChannel || typeof outputChannel.appendLine !== 'function') return;
    outputChannel.appendLine(JSON.stringify({
      ts: new Date().toISOString(),
      event,
      ...data,
    }));
  }

  async function scanDocument(doc, { silent = false } = {}) {
    if (!doc || !doc.uri) {
      return { traceId: null, findings: [], enginesRun: [], engineResults: [], mode: 'demo_mode', partialFailure: false };
    }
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
      lastFindingsByFile.set(filePath, result.findings);
      lastScanMeta = {
        traceId: result.traceId,
        mode: result.mode,
        enginesRun: result.enginesRun,
      };
      logTrace('scan.document', {
        traceId: result.traceId,
        file: path.basename(filePath),
        mode: result.mode,
        findingCount: result.findings.length,
        partialFailure: result.partialFailure,
        engines: result.engineResults,
      });

      if (statusBarItem) {
        statusBarItem.text = result.findings.length === 0
          ? `$(shield) Dexmond: Clean (${result.mode})`
          : `$(warning) Dexmond: ${result.findings.length} finding(s)${result.partialFailure ? ' (partial)' : ''}`;
        statusBarItem.show();
      }
      if (!silent) {
        const suffix = result.partialFailure ? ' — some remote analyzers errored (see Dexmond Output)' : '';
        if (result.findings.length === 0) {
          vscodeApi.window.showInformationMessage(
            `Dexmond Security Gate: 0 findings in ${path.basename(filePath)} (${result.mode})${suffix}.`
          );
        } else {
          vscodeApi.window.showWarningMessage(
            `Dexmond Security Gate: ${result.findings.length} finding(s) in ${path.basename(filePath)} (${result.mode})${suffix}. Check the Problems panel.`
          );
        }
      }
      return result;
    } catch (err) {
      logTrace('scan.error', { file: path.basename(filePath), error: err.message });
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
    const glob = '**/*.{js,mjs,cjs,ts,tsx,jsx,py,php,sql,json,yml,yaml,env,sh,tf}';
    const exclude = '**/{node_modules,.git,dist,build,vendor,.venv,.terraform}/**';
    const uris = await vscodeApi.workspace.findFiles(glob, exclude, config.maxWorkspaceFiles);

    diagnostics.clear();
    lastFindingsByFile.clear();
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

  function exportSarif() {
    const entries = [];
    for (const [filePath, findings] of lastFindingsByFile.entries()) {
      entries.push({ filePath, findings });
    }
    return buildSarifReport(entries, lastScanMeta);
  }

  async function openJsonDocument(payload) {
    const content = JSON.stringify(payload, null, 2);
    if (
      typeof vscodeApi.workspace.openTextDocument === 'function'
      && typeof vscodeApi.window.showTextDocument === 'function'
    ) {
      try {
        const doc = await vscodeApi.workspace.openTextDocument({ language: 'json', content });
        await vscodeApi.window.showTextDocument(doc, { preview: true });
      } catch (_) {
        // Fallback for minimal environments
      }
    }
    return payload;
  }

  async function selfDiagnose({ silent = false } = {}) {
    const config = readExtensionConfig(vscodeApi, env);
    const report = await runSelfDiagnostics(config, fetchImpl);
    logTrace('self.diagnose', report);
    if (!silent) {
      const summary = report.checks.map((c) => `${c.status === 'pass' ? 'PASS' : 'FAIL'} ${c.id}`).join(' | ');
      if (report.healthy) {
        vscodeApi.window.showInformationMessage(`Dexmond Self-Diagnose: HEALTHY (${summary})`);
      } else {
        vscodeApi.window.showWarningMessage(`Dexmond Self-Diagnose: ISSUES FOUND (${summary})`);
      }
    }
    return report;
  }

  function resolveWorkspaceRoot(explicitRoot) {
    if (explicitRoot && typeof explicitRoot === 'string') return explicitRoot;
    const folders = vscodeApi.workspace?.workspaceFolders;
    if (Array.isArray(folders) && folders.length > 0 && folders[0]?.uri?.fsPath) {
      return folders[0].uri.fsPath;
    }
    return null;
  }

  async function initMcpConfig(opts = {}) {
    const workspaceRoot = resolveWorkspaceRoot(opts.workspaceRoot);
    if (!workspaceRoot) {
      vscodeApi.window.showWarningMessage('Dexmond: Open a workspace folder before initializing MCP config.');
      return null;
    }

    let client = opts.client;
    if (!client) {
      if (typeof vscodeApi.window.showQuickPick !== 'function') {
        client = 'vscode';
      } else {
        const pickedClient = await vscodeApi.window.showQuickPick(
          [
            { label: '.vscode/mcp.json', description: 'VS Code (servers)', client: 'vscode' },
            { label: '.cursor/mcp.json', description: 'Cursor (mcpServers)', client: 'cursor' },
            { label: '.mcp.json', description: 'Claude Code (mcpServers)', client: 'claude' },
            { label: '.windsurf/mcp.json', description: 'Windsurf (mcpServers)', client: 'windsurf' },
          ],
          { placeHolder: 'Select MCP client config file to initialize (100/100 Grade A, zero secrets)' }
        );
        if (!pickedClient) return null;
        client = pickedClient.client;
      }
    }

    let mode = opts.mode;
    if (!mode) {
      if (typeof vscodeApi.window.showQuickPick !== 'function') {
        mode = 'hosted';
      } else {
        const pickedMode = await vscodeApi.window.showQuickPick(
          [
            {
              label: `Hosted (${HOSTED_MCP_URL})`,
              description: 'Streamable HTTP via HTTPS + Bearer ${DEXMOND_API_KEY}',
              mode: 'hosted',
            },
            {
              label: `Local stdio (${PINNED_MCP_SERVER_SPEC})`,
              description: 'Pinned semver npx subprocess + DEXMOND_API_KEY env placeholder',
              mode: 'stdio',
            },
          ],
          { placeHolder: 'Select Dexmond MCP transport mode' }
        );
        if (!pickedMode) return null;
        mode = pickedMode.mode;
      }
    }

    try {
      const result = mergeMcpConfigSafely(workspaceRoot, client, mode);
      logTrace('mcp.init_config', {
        client: result.client,
        mode: result.mode,
        relPath: result.relPath,
        existed: result.existed,
        preservedServers: result.preservedServers,
      });

      if (
        typeof vscodeApi.workspace.openTextDocument === 'function'
        && typeof vscodeApi.window.showTextDocument === 'function'
      ) {
        try {
          const uri = typeof vscodeApi.Uri?.file === 'function'
            ? vscodeApi.Uri.file(result.filePath)
            : { fsPath: result.filePath, toString: () => result.filePath };
          const doc = await vscodeApi.workspace.openTextDocument(uri);
          if (doc) await vscodeApi.window.showTextDocument(doc, { preview: false });
        } catch (_) {
          // Non-fatal in minimal test environments
        }
      }

      const preservedNote = result.preservedServers.length > 0
        ? `, preserved ${result.preservedServers.length} existing server(s)`
        : '';
      vscodeApi.window.showInformationMessage(
        `Dexmond: Initialized Grade-A MCP config at ${result.relPath} (${result.mode}, \${DEXMOND_API_KEY}${preservedNote}).`
      );
      return result;
    } catch (err) {
      logTrace('mcp.init_config.error', { client, mode, error: err.message });
      vscodeApi.window.showErrorMessage(`Dexmond MCP Init failed: ${err.message}`);
      throw err;
    }
  }

  async function verifyMcpLock(opts = {}) {
    const workspaceRoot = resolveWorkspaceRoot(opts.workspaceRoot);
    if (!workspaceRoot) {
      vscodeApi.window.showWarningMessage('Dexmond: Open a workspace folder to verify mcp-lock.json integrity.');
      return null;
    }

    const result = verifyWorkspaceMcpLock(workspaceRoot, opts);
    logTrace('mcp.verify_lock', {
      status: result.status,
      ok: result.ok,
      serverCount: result.serverCount,
      lockedServerCount: result.lockedServerCount,
      configFilesScanned: result.configFilesScanned,
      driftCount: result.drifts.length,
    });

    if (outputChannel && typeof outputChannel.appendLine === 'function') {
      outputChannel.appendLine(`[MCP Lock Check] ${result.summary}`);
      for (const d of result.drifts) {
        outputChannel.appendLine(
          `  - [${String(d.severity || 'high').toUpperCase()}] ${d.ruleId}${d.server ? ` (${d.server})` : ''}: ${d.message}`
        );
      }
      if (!result.ok && typeof outputChannel.show === 'function') {
        outputChannel.show(true);
      }
    }

    if (result.status === 'pass') {
      vscodeApi.window.showInformationMessage(`Dexmond MCP Lock: ${result.summary}`);
    } else if (result.status === 'missing_lockfile') {
      vscodeApi.window.showWarningMessage(`Dexmond MCP Lock: ${result.summary}`);
    } else if (result.status === 'invalid_lockfile') {
      vscodeApi.window.showErrorMessage(`Dexmond MCP Lock: ${result.summary}`);
    } else {
      vscodeApi.window.showWarningMessage(
        `Dexmond MCP Lock: ${result.summary} See "Dexmond Security Gate" output channel.`
      );
    }

    return result;
  }

  function activate(context) {
    diagnostics = vscodeApi.languages.createDiagnosticCollection('dexmond');
    if (typeof vscodeApi.window.createOutputChannel === 'function') {
      outputChannel = vscodeApi.window.createOutputChannel('Dexmond Security Gate');
      context.subscriptions.push(outputChannel);
    }
    if (typeof vscodeApi.window.createStatusBarItem === 'function') {
      statusBarItem = vscodeApi.window.createStatusBarItem(vscodeApi.StatusBarAlignment?.Right ?? 2, 100);
      statusBarItem.command = 'dexmond.scanFile';
      statusBarItem.text = '$(shield) Dexmond';
      statusBarItem.tooltip = 'Click to scan active file with Dexmond Security Gate (DLP, RLS, 17-CWE, MCP, CloudCut)';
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

    const exportSarifCmd = vscodeApi.commands.registerCommand('dexmond.exportSarif', async () => {
      const sarif = exportSarif();
      await openJsonDocument(sarif);
      return sarif;
    });

    const selfDiagnoseCmd = vscodeApi.commands.registerCommand('dexmond.selfDiagnose', async () => {
      return selfDiagnose({ silent: false });
    });

    const showCapabilitiesCmd = vscodeApi.commands.registerCommand('dexmond.showCapabilities', async () => {
      await openJsonDocument(CAPABILITIES);
      return CAPABILITIES;
    });

    const initMcpConfigCmd = vscodeApi.commands.registerCommand('dexmond.initMcpConfig', async (opts) => {
      return initMcpConfig(opts || {});
    });

    const verifyMcpLockCmd = vscodeApi.commands.registerCommand('dexmond.verifyMcpLock', async (opts) => {
      return verifyMcpLock(opts || {});
    });

    const onSaveListener = vscodeApi.workspace.onDidSaveTextDocument(async (doc) => {
      const config = readExtensionConfig(vscodeApi, env);
      if (!config.scanOnSave) return;
      try {
        await scanDocument(doc, { silent: true });
      } catch (_) {
        // Already surfaced on status bar and output channel
      }
    });

    if (typeof vscodeApi.languages.registerCodeActionsProvider === 'function') {
      const quickFixProvider = {
        provideCodeActions(document, _range, actionContext) {
          const actions = [];
          const docText = typeof document?.getText === 'function' ? document.getText() : '';
          const diags = Array.isArray(actionContext?.diagnostics) ? actionContext.diagnostics : [];
          for (const diag of diags) {
            if (diag.source !== 'Dexmond') continue;
            const fix = buildQuickFixPatch(docText, diag, document?.languageId || '');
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
        [{ language: 'sql' }, { language: 'terraform' }, { language: 'hcl' }, { language: 'yaml' }],
        quickFixProvider
      );
      context.subscriptions.push(codeActionsDisposable);
    }

    context.subscriptions.push(
      diagnostics,
      scanFileCmd,
      scanWorkspaceCmd,
      exportSarifCmd,
      selfDiagnoseCmd,
      showCapabilitiesCmd,
      initMcpConfigCmd,
      verifyMcpLockCmd,
      onSaveListener
    );

    // Public versioned Extension API (interoperable with AI agents & companion IDE extensions)
    return {
      apiVersion: CONTRACT_VERSION,
      getCapabilities: () => CAPABILITIES,
      diagnostics,
      scanDocument,
      scanWorkspace,
      exportSarif,
      selfDiagnose,
      initMcpConfig,
      verifyMcpLock,
    };
  }

  function deactivate() {
    if (diagnostics) diagnostics.dispose();
    if (statusBarItem) statusBarItem.dispose();
    if (outputChannel) outputChannel.dispose();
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
  CONTRACT_VERSION,
  CAPABILITIES,
  activate,
  deactivate,
  createExtension,
  validateApiBaseUrl,
  compareFindingsDeterministic,
  buildSarifReport,
  isKubernetesYaml,
  extractTerraformBlocks,
  compileIacGraph,
  solveLocalCloudCut,
  analyzeCloudCutDocument,
  dexCall,
  scanDocumentText,
  runSelfDiagnostics,
  mapFindingsToDiagnostics,
  mapSeverity,
  detectScanTargets,
  offsetToPosition,
  getLineBounds,
  findSqlLine,
  findToolLine,
  findJsonKeyLine,
  extractMcpTools,
  extractMcpConfig,
  auditMcpToolsLocal,
  auditMcpConfigLocal,
  analyzeMcpDocument,
  HOSTED_MCP_URL,
  PINNED_MCP_SERVER_SPEC,
  LOCKFILE_SCHEMA,
  MCP_CLIENT_TARGETS,
  WORKSPACE_MCP_CONFIG_PATHS,
  buildWorkspaceMcpLock,
  buildSecureMcpConfig,
  mergeMcpConfigSafely,
  verifyWorkspaceMcpLock,
  buildRlsQuickFixPatch,
  buildCloudCutQuickFixPatch,
  buildQuickFixPatch,
};

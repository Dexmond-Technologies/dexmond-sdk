# Dexmond Security Gate — VS Code & Cursor Extension

Zero-dependency VS Code & Cursor extension that surfaces inline security diagnostics (`DiagnosticSeverity` squiggles in the editor and Problems panel) powered by Dexmond's live EU-hosted security engines:

1. **Shield DLP v2 (`shield.dlp_scan`)** — detects leaked API keys, cloud credentials, private keys, and tokens with exact character-range highlighting.
2. **Agent SQL-Alpha v2 (`sqlalpha.audit`)** — catches missing Supabase/PostgreSQL `ENABLE ROW LEVEL SECURITY`, missing `FORCE ROW LEVEL SECURITY`, permissive `USING (true)` policies, and SQL injection patterns.
3. **17-CWE Static Code Review (`ai.security_review`)** — flags `eval`/`exec`, SQLi, XSS, SSRF, hardcoded secrets, insecure crypto, and command injection with line-exact diagnostics.
4. **MCP `2025-06-18` Tool-Poisoning Audit (`shield.mcp_audit`)** — scans MCP tool JSON manifests for hidden prompt injections, credential-exfiltration references, secret arguments in `inputSchema`, and missing MCP tool annotations.

## Zero-Signup Demo Mode & Full API Mode

- **Zero-signup `demo_mode` (default when no key is set):** Automatically calls `https://dexmond.com/api/demo.php` so you can try inline diagnostics immediately with zero signup.
- **Full API mode:** Set `DEXMOND_API_KEY` in your environment or configure `dexmond.apiKey` in VS Code/Cursor Settings (`dx_live_...` from [dexmond.com/dashboard](https://dexmond.com/dashboard.html#developer) — includes **5,000 free welcome credits / €5.00 value**).

## Commands

| Command ID | Title | Description |
|---|---|---|
| `dexmond.scanFile` | **Dexmond: Scan Active File** | Scans the currently open editor file and displays inline squiggles. |
| `dexmond.scanWorkspace` | **Dexmond: Scan Workspace** | Scans supported workspace files (skipping `node_modules`, `.git`, `dist`, `build`). |

## Settings

| Setting | Default | Description |
|---|---|---|
| `dexmond.apiKey` | `""` | `dx_live_...` API key (falls back to `DEXMOND_API_KEY` env var, then public `demo_mode`). |
| `dexmond.apiBase` | `"https://dexmond.com"` | Dexmond API base URL. |
| `dexmond.demoMode` | `false` | Force public `demo_mode` even if an API key is configured. |
| `dexmond.scanOnSave` | `false` | Automatically scan supported files on save. |
| `dexmond.enableCweReview` | `true` | Enable 17-CWE static code security review on `.js/.ts/.py/.php` files. |
| `dexmond.enableMcpAudit` | `true` | Enable MCP `2025-06-18` audit on MCP JSON tool manifests. |
| `dexmond.maxWorkspaceFiles` | `25` | Cap number of files scanned per `dexmond.scanWorkspace` invocation. |

## Local Development & Verification

```bash
# Run zero-dependency unit tests (Node 18+)
node test.mjs

# Package as VSIX (optional, requires @vscode/vsce)
npx @vscode/vsce package
code --install-extension dexmond-security-1.0.0.vsix
# Or for Cursor:
cursor --install-extension dexmond-security-1.0.0.vsix
```

## License

MIT © Dexmond Technologies Ltd (Ireland, CRO 821095)

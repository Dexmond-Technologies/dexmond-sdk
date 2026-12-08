# Official Dexmond MCP Server (`@dexmond/mcp-server` v2.7.1 — 34 Annotated Native Tools)

**The models provide the intelligence. Dexmond provides the operational environments.**

Connect **Claude Desktop**, **Claude Code**, **Cursor**, **Windsurf**, **Gemini CLI**, or **Antigravity** directly to **34 zero-dependency MCP tools** spanning EU-hosted Dexmond security/compliance/DevSecOps APIs (including `dexmond_mcp_audit`), Unified API v1.4 (AUTODRONE safety, Sentinel DPI, Repo SBOM/LOD, StealthDrive vault, Attack-Path Remediation Solver), and SSRF-hardened loopback bridges for local **Sentinel 2.0** firewall & **Android ProLab** device diagnostics.

## Quick Setup (30 Seconds)

1. Create a free account at https://dexmond.com/register.php (**5,000 free welcome credits / €5.00 value** automatically; promo code `DEXMOND2026` adds `+500`).
2. Mint a `dx_live_...` API key at https://dexmond.com/dashboard.html#developer (optional granular scopes such as `shield.*,mie.*,sentinel.*`).
3. Add to your MCP client config:

```json
{
  "mcpServers": {
    "dexmond": {
      "command": "npx",
      "args": ["-y", "@dexmond/mcp-server"],
      "env": {
        "DEXMOND_API_KEY": "dx_live_YOUR_KEY",
        "PROLAB_BRIDGE_URL": "http://127.0.0.1:18765",
        "PROLAB_BRIDGE_TOKEN": "OPTIONAL_LOCAL_PROLAB_TOKEN",
        "SENTINEL_BRIDGE_URL": "http://127.0.0.1:18766",
        "SENTINEL_BRIDGE_TOKEN": "OPTIONAL_LOCAL_SENTINEL_TOKEN"
      }
    }
  }
}
```

### Verify Over Stdio (Linux/macOS Bash & Windows PowerShell)

**Linux / macOS:**
```bash
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"cli","version":"1.0"}}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n' | npx -y @dexmond/mcp-server
```

**Windows PowerShell:**
```powershell
$msgs = @(
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"ps","version":"1.0"}}}'
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
) -join "`n"
$msgs | npx -y @dexmond/mcp-server
```

## Security & Safety Guarantees

- **Zero runtime dependencies** (pure Node.js `>=18` stdio JSON-RPC 2.0).
- **Loopback-only edge bridge enforcement:** `dexmond_prolab_local_bridge` and `dexmond_sentinel_edge_bridge` reject non-loopback hosts (`SSRF_BLOCKED`) and never forward `X-Dexmond-Confirm-Action: true` unless `confirm_action: true` is explicitly supplied after human approval.
- **4 built-in slash prompts** (`audit-pr-diff`, `audit-sql-migration`, `gdpr-ai-act-review`, `compile-zero-trust-firewall`) and **3 live MCP resources** (`dexmond://catalog/tools`, `dexmond://security/benchmark`, `dexmond://modules/registry`).

## Browse & Inspect Online (Glama & MCP Inspector)

You can inspect all 34 annotated Dexmond MCP tool schemas (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), prompts, and resources before installing (MCP `2025-06-18`, `2025-03-26`, `2024-11-05`):

- Browse MCP server listings and quality scores on the [Glama MCP Server Directory](https://glama.ai/mcp/servers) (`@dexmond/mcp-server`).
- Test tools interactively in the browser using [MCP Inspector on Glama](https://glama.ai/mcp/inspector) or locally via `npx @modelcontextprotocol/inspector npx -y @dexmond/mcp-server`.
- Live public module discovery manifest (no key required): https://dexmond.com/api/v1/modules.php

## License

MIT © Dexmond Technologies Ltd (Ireland, CRO 821095)

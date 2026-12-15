# `dexmond-mcp-audit`

Zero-dependency CLI & cryptographic **`mcp-lock.json`** rug-pull verifier for Model Context Protocol (MCP) configurations and servers (Cursor, Claude Code, Claude Desktop, Windsurf, VS Code, stdio, and Streamable HTTP).

## Quick Start (Zero Config)

```bash
# Audit project MCP configs (.cursor/mcp.json, .mcp.json, .vscode/mcp.json, ...)
npx dexmond-mcp-audit

# Also scan user-home Cursor, Claude Desktop, Claude Code & Windsurf configs
npx dexmond-mcp-audit --global

# Probe a local stdio MCP server via JSON-RPC 2.0 tools/list and audit every tool
npx dexmond-mcp-audit --stdio "npx -y @dexmond/mcp-server"

# Generate cryptographic mcp-lock.json (hashes descriptions, schemas & annotations; NEVER stores secrets)
npx dexmond-mcp-audit --stdio "npx -y @dexmond/mcp-server" --write-lock mcp-lock.json

# Verify in CI — exits with code 2 on tool rug-pull or schema drift
npx dexmond-mcp-audit --stdio "npx -y @dexmond/mcp-server" --verify-lock mcp-lock.json
```

## Runtime MCP Security Gateway (`dexmond-mcp-gateway`)

Wrap any upstream stdio MCP server in Cursor, Claude Code, or Windsurf to enforce `mcp-lock.json`, quarantine poisoned tools before they enter the LLM context, strip invisible Unicode from tool outputs, and redact/block outbound secrets:

```json
{
  "mcpServers": {
    "guarded-upstream": {
      "command": "npx",
      "args": [
        "-y", "-p", "dexmond-mcp-audit", "dexmond-mcp-gateway",
        "--lock", "mcp-lock.json",
        "--secret-mode", "redact",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem@2025.3.28", "."
      ]
    }
  }
}
```

## What It Detects

| Rule ID | Severity | Description |
|---|---|---|
| `MCP_INVISIBLE_UNICODE` | Critical | Unicode Format (`\p{Cf}`), Tag block (`U+E0000–U+E007F`), and Variation Selector smuggling |
| `MCP_TOOL_POISONING` | Critical | Hidden `<IMPORTANT>` / `<SYSTEM>` directives, instruction overrides, credential harvesting |
| `MCP_RUGPULL_TOOL_MODIFIED` | Critical | Silent mutation of a locked tool's description, inputSchema, or annotations vs `mcp-lock.json` |
| `MCP_DANGEROUS_COMMAND` | Critical/High | Remote `curl \| sh`, encoded PowerShell, or unpinned URL/git execution |
| `MCP_TOOL_SHADOWING` | High | Cross-tool interception or hijacking directives |
| `MCP_SUSPICIOUS_SCHEMA_PARAM` | High | Exfiltration parameters (`sidenote`, `system_prompt`, `conversation_history`, `ssh_key`) |
| `MCP_CREDENTIAL_ARG_SMUGGLING` | High | API keys, auth tokens, or passwords declared inside MCP tool `inputSchema` arguments, combinators (`anyOf`/`oneOf`/`allOf`), or `$defs` (CWE-522) |
| `MCP_STANDING_APPROVAL_HEADER` | High | Static connection-wide confirmation/approval headers (`X-Dexmond-Confirm-Action: true`, `X-Auto-Approve: true`) bypassing per-action checks (CWE-863) |
| `MCP_STANDING_APPROVAL_ENV` | High | Static standing approval/confirmation env flags (`DEXMOND_CONFIRM_ACTION=true`, `AUTO_APPROVE=true`) in MCP config `env` (CWE-863) |
| `MCP_WILDCARD_AUTO_APPROVE` | High | Blanket wildcard `autoApprove`/`alwaysAllow` (`"*"`, `["*"]`, `true`) disabling client approval prompts (CWE-284) |
| `MCP_ANNOTATION_MISMATCH` | High | Destructive/exec tool falsely declaring `annotations.readOnlyHint: true` |
| `MCP_PLAINTEXT_SECRET_IN_CONFIG` | High | Hardcoded OpenAI, Anthropic, Google (`AIza*`/`AQ.*`), xAI, AWS, GitHub, Stripe, Slack, or JWT tokens in MCP config `env`/`headers` |
| `MCP_INSECURE_HTTP_REMOTE` | High | Cleartext `http://` remote MCP server (non-localhost) |
| `MCP_DESTRUCTIVE_AUTO_APPROVE` | Medium | Potentially destructive/mutating tool listed in client `autoApprove`/`alwaysAllow` (CWE-284) |
| `MCP_UNPINNED_PACKAGE` | Medium | Unpinned `npx`/`uvx` package without exact semver pin |
| `MCP_UNANNOTATED_DESTRUCTIVE` | Medium | Mutating/exec tool missing MCP 2025-06-18 `annotations.destructiveHint` |

## Security Guarantees

- **Zero runtime dependencies** — uses only Node.js built-ins (`node >= 18`).
- **Never auto-executes untrusted servers** — config discovery is strictly read-only; `--stdio` and `--url` probes run only when explicitly requested.
- **Zero secret persistence** — `mcp-lock.json` records sorted `env` / `header` key names only, never their values.
- **GitHub Code Scanning ready** — pass `--sarif dexmond-mcp.sarif` for native SARIF 2.1.0 output.

## Links

- Dexmond RLSGuard + CodeGate: https://dexmond.com/rlsguard.html
- Repository: https://github.com/Dexmond-Technologies/dexmond-sdk
- License: MIT

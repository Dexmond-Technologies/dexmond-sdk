# Official Dexmond MCP Server v2.0 (22 Native Tools)

Connect **Claude Desktop**, **Cursor**, **Windsurf**, or **Antigravity** directly to all Dexmond Commercial API tools with zero runtime dependencies.

## Quick Setup (60 Seconds)
1. Create a free account at `https://dexmond.com/register.php` (**250 free starter credits** credited automatically; use promo code `DEXMOND2026` for +500 more).
2. Mint a `dx_live_...` API key (optional scopes like `shield.*,mie.*`) at `https://dexmond.com/dashboard.html#developer`.
3. Add to your MCP client config (or run `dexmond install-mcp`):
```json
{
  "mcpServers": {
    "dexmond": {
      "command": "node",
      "args": ["/path/to/mcp/dexmond-mcp/index.mjs"],
      "env": {
        "DEXMOND_API_KEY": "dx_live_YOUR_KEY",
        "DEXMOND_API_URL": "https://dexmond.com/api/v1/commerce.php"
      }
    }
  }
}
```

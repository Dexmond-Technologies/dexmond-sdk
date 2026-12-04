# Official MCP Registry, Smithery, Glama & OIDC Setup Kit (`@dexmond/mcp-server@2.0.1`)

All manifests (`packages/mcp-server/server.json` and `packages/mcp-server/smithery.yaml`) and the live npm package (`@dexmond/mcp-server@2.0.1`) are live and verified by `scripts/test_mcp_stdio.mjs` (22 tools over stdio JSON-RPC 2.0).

---

## 1. Submit to Public MCP Directories (5 Minutes Total)

| Directory | Submission URL | Exact Values to Enter |
|---|---|---|
| **Smithery** | https://smithery.ai/new | GitHub Repo: `https://github.com/Dexmond-Technologies/dexmond-sdk` · Base Directory: `packages/mcp-server` (auto-reads `smithery.yaml`) |
| **Glama** | https://glama.ai/mcp/servers/new | GitHub Repo: `https://github.com/Dexmond-Technologies/dexmond-sdk` · npm: `@dexmond/mcp-server` |
| **PulseMCP** | https://www.pulsemcp.com/submit | Name: `Dexmond Security & Compliance MCP` · Repo: `https://github.com/Dexmond-Technologies/dexmond-sdk` · npm: `@dexmond/mcp-server` |
| **Official MCP Registry** | https://registry.modelcontextprotocol.io | Run `mcp-publisher init` / `mcp-publisher publish` from `packages/mcp-server/` using `server.json` (namespace `com.dexmond/dexmond-mcp`) |

---

## 2. Enable Zero-Token OIDC Trusted Publishing for One-Tag Releases (`git tag v3.3.0`)

Once you configure these two 30-second OIDC links, **pushing any `v*.*.*` tag on `Dexmond-Technologies/dexmond-sdk`** automatically publishes npm (with the green **Verified Provenance** badge), PyPI, and a GitHub Release with **zero expiring tokens**:

1. **PyPI Trusted Publisher** (https://pypi.org/manage/project/dexmond-sdk/settings/publishing/):
   - Owner: `Dexmond-Technologies`
   - Repository: `dexmond-sdk`
   - Workflow name: `release.yml`
   - Environment name: `pypi`
2. **npm Trusted Publisher** (https://www.npmjs.com/package/@dexmond/sdk/access and `https://www.npmjs.com/package/@dexmond/mcp-server/access` → *Publishing access*):
   - Provider: `GitHub Actions`
   - Organization: `Dexmond-Technologies`
   - Repository: `dexmond-sdk`
   - Workflow filename: `release.yml`

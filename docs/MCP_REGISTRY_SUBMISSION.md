# Official MCP Registry, Awesome-Lists, Marketplace & OIDC Distribution Kit (`@dexmond/mcp-server@2.1.0`)

All manifests (`packages/mcp-server/server.json` validated live against `https://static.modelcontextprotocol.io/schemas/2025-10-17/server.schema.json` with 0 missing required fields, plus `packages/mcp-server/smithery.yaml`) and live packages (`@dexmond/sdk@3.3.0`, `@dexmond/mcp-server@2.1.0`, `dexmond-sdk==3.3.0`) are published and clean-install verified from public npm & PyPI.

---

## 1. Submit to Public MCP Directories & GitHub Marketplace (5 Minutes Total)

| Directory | Submission URL | Exact Values to Enter |
|---|---|---|
| **GitHub Marketplace** | https://github.com/Dexmond-Technologies/dexmond-gate-action/releases/edit/v1.0.0 | Check **"Publish this Action to the GitHub Marketplace"** · Categories: `Security`, `Code quality` · Click **Update release** |
| **Smithery** | https://smithery.ai/new | GitHub Repo: `https://github.com/Dexmond-Technologies/dexmond-sdk` · Base Directory: `packages/mcp-server` (auto-reads `smithery.yaml`) |
| **Glama** | https://glama.ai/mcp/servers/new | GitHub Repo: `https://github.com/Dexmond-Technologies/dexmond-sdk` · npm: `@dexmond/mcp-server` |
| **PulseMCP** | https://www.pulsemcp.com/submit | Name: `Dexmond Security & Compliance MCP` · Repo: `https://github.com/Dexmond-Technologies/dexmond-sdk` · npm: `@dexmond/mcp-server` |
| **Official MCP Registry** | https://registry.modelcontextprotocol.io | From `packages/mcp-server/`, run `mcp-publisher login dns --domain dexmond.com` (or GitHub auth) and `mcp-publisher publish` using verified `server.json` (`com.dexmond/dexmond-mcp` v`2.1.0`) |

---

## 2. Ready-to-Open Awesome-List PR Entries (Exact Copy)

### A. `punkpeye/awesome-mcp-servers` & `wong2/awesome-mcp-servers` (Security section)
```markdown
- [Dexmond-Technologies/dexmond-sdk](https://github.com/Dexmond-Technologies/dexmond-sdk/tree/main/packages/mcp-server) 📇 ☁️ - Official zero-dependency EU-hosted security & compliance MCP server (`@dexmond/mcp-server`): 22 tools, 4 slash prompts & 2 resources for 62-detector DLP/PII scanning, OWASP LLM01 Prompt Guard, 29.7k+ malware hash IOCs, PostgreSQL/Supabase SQL & RLS auditing, 17-CWE static code review, EU GDPR/AI Act screening, and Sentinel nftables/Kubernetes NetworkPolicy compilation.
```

### B. `corca-ai/awesome-llm-security` / OWASP LLM Security Lists
```markdown
- [Dexmond Shield & SDK](https://github.com/Dexmond-Technologies/dexmond-sdk) — Zero-dependency JS/TS (`@dexmond/sdk`) & Python (`dexmond-sdk`) SDKs, Express/Next.js/Vercel AI SDK/FastAPI ASGI middleware, MCP server, and SARIF GitHub Action for OWASP LLM01 prompt-injection defense (25/25 benchmark @ 0.0% benign FPR) and 62-detector secret/PII redaction.
```

### C. Cursor 1-Click Install Deep-Link (Embeddable in READMEs / Blog / Show HN)
```markdown
[![Install in Cursor](https://img.shields.io/badge/Cursor-1--Click_Install_MCP-00f0ff?style=for-the-badge)](cursor://anysphere.cursor-deeplink/mcp/install?name=dexmond&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsIkBkZXhtb25kL21jcC1zZXJ2ZXIiXSwiZW52Ijp7IkRFWE1PTkRfQVBJX0tFWSI6ImR4X2xpdmVfWU9VUl9LRVkifX0=)
```

---

## 3. Enable Zero-Token OIDC Trusted Publishing for One-Tag Releases (`git tag v3.4.0`)

Once configured, pushing any `v*.*.*` tag on `Dexmond-Technologies/dexmond-sdk` automatically publishes npm (with the green **Verified Provenance** badge), PyPI, and a GitHub Release with zero expiring tokens:

1. **PyPI Trusted Publisher** (https://pypi.org/manage/project/dexmond-sdk/settings/publishing/):
   - Owner: `Dexmond-Technologies` · Repository: `dexmond-sdk` · Workflow: `release.yml` · Environment: `pypi`
2. **npm Trusted Publisher** (https://www.npmjs.com/package/@dexmond/sdk/access and `https://www.npmjs.com/package/@dexmond/mcp-server/access` → *Publishing access*):
   - Provider: `GitHub Actions` · Organization: `Dexmond-Technologies` · Repository: `dexmond-sdk` · Workflow: `release.yml`

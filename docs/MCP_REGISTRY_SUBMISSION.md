# Dexmond MCP Ecosystem Distribution Dashboard

**Product:** Dexmond MCP Server (`@dexmond/mcp-server` v2.7.1 · Official MCP Registry `com.dexmond/dexmond-mcp`)  
**Repository:** https://github.com/Dexmond-Technologies/dexmond-sdk/tree/main/packages/mcp-server  
**Last Verified:** `2026-12-10`  

## Live Service vs. Package Status (Verified `2026-12-10`)

| Surface | Artifact / Endpoint | Verified Status |
|---|---|---|
| **Local stdio npm package** | `npx -y @dexmond/mcp-server` (`v2.7.1`) | **Published & Verified** — 34 annotated tools, 4 prompts, 3 resources; live `dexmond_discover_modules` (`https://dexmond.com/api/v1/modules.php`, `HTTP 200`) and EU Commercial Gateway (`https://dexmond.com/api/v1/commerce.php`) |
| **Multi-arch OCI image (GHCR)** | `ghcr.io/dexmond-technologies/dexmond-mcp-server:latest` / `:2.7.1` | **Published & Verified** — Anonymous OCI manifest `HTTP 200` (`linux/amd64`, `linux/arm64`), digest `sha256:af4f13fb064f7162464f8a64a9a7e0ecec16619f83a7f3dd725e0a7cc875a383`, containerized stdio smoke test PASS in CI |
| **Official MCP Registry** | `com.dexmond/dexmond-mcp` (`2.7.1` & `2.7.2`) | **Published & Active** — Verified via `https://dexmond.com/.well-known/mcp-registry-auth` (`HTTP 200`) |
| **Remote Streamable HTTP** | `https://api.dexmond.com/v1/mcp` | **Currently Unavailable (`HTTP 404`)** — Unified API v1.4 gateway offline pending `dexsrv` rebuild; NOT submitted to remote-only directories until restored (`HTTP 200`) |
| **Companion CI Gate** | `Dexmond-Technologies/dexmond-gate-action@v1` (`v1.2.1`) | **Published** — Live on GitHub Marketplace (`HTTP 200`) |

---

## Central Distribution Tracker

| Platform | URL | Submission | Status | Cost | Date | Listing | Next action |
|---|---|---|---|---|---|---|---|
| **npm Registry** | https://www.npmjs.com | Submitted | **Published** | Free | Pre-existing (`v2.7.1`) | https://www.npmjs.com/package/@dexmond/mcp-server | Maintain via OIDC Trusted Publisher on release tags |
| **Official MCP Registry** | https://registry.modelcontextprotocol.io | Submitted | **Published** | Free | `2026-12-07` (`v2.7.2`) | https://registry.modelcontextprotocol.io/v0/servers?search=dexmond | Optional: publish `v2.7.3` adding GHCR OCI package entry after `api.dexmond.com/v1/mcp` returns `200` |
| **GitHub Container Registry (GHCR)** | https://ghcr.io | Submitted | **Published** | Free | `2026-12-10` | https://github.com/Dexmond-Technologies/dexmond-sdk/pkgs/container/dexmond-mcp-server | Auto-publishes multi-arch `linux/amd64,linux/arm64` via `.github/workflows/mcp-ghcr.yml` |
| **GitHub Marketplace (Companion Action)** | https://github.com/marketplace | Submitted | **Published** | Free | Pre-existing (`v1.2.1`) | https://github.com/marketplace/actions/dexmond-security-gate | Keep synced with `@dexmond/mcp-server` releases |
| **best-of-mcp-servers (`tolkonepiu`)** | https://github.com/tolkonepiu/best-of-mcp-servers | Submitted (PR #1070) | **Published (Merged)** | Free | `2026-12-10` | https://github.com/tolkonepiu/best-of-mcp-servers/pull/1070 | Verified merged (`yamllint` + repo check PASS); auto-rebuilds ranked README |
| **Docker MCP Catalog (`docker/mcp-registry`)** | https://github.com/docker/mcp-registry | Submitted (PR #8563) | **Pending** | Free | `2026-12-10` | https://github.com/docker/mcp-registry/pull/8563 | Monitor Docker team review; provide test key via Docker's form if requested |
| **ToolSDK MCP Registry (`toolsdk-ai`)** | https://github.com/toolsdk-ai/toolsdk-mcp-registry | Submitted (PR #1976) | **Pending** | Free | `2026-12-10` | https://github.com/toolsdk-ai/toolsdk-mcp-registry/pull/1976 | All CI checks GREEN (`biome` + `Package Schema Check`); await maintainer batch merge |
| **TensorBlock Awesome MCP Servers** | https://github.com/TensorBlock/awesome-mcp-servers | Submitted (PR #8905) | **Pending** | Free | `2026-12-10` | https://github.com/TensorBlock/awesome-mcp-servers/pull/8905 | Await maintainer review in `docs/security.md` |
| **Sagargupta16 Awesome MCP Servers** | https://github.com/Sagargupta16/awesome-mcp-servers | Submitted (PR #918) | **Pending** | Free | `2026-12-10` | https://github.com/Sagargupta16/awesome-mcp-servers/pull/918 | `Validate format` + `Check submitted entries` + `GitGuardian` GREEN; repo starred; await auto-merge |
| **mcpHQ Awesome MCP Servers** | https://github.com/mcpHQ/awesome-mcp-servers | Submitted (PR #1441) | **Pending** | Free | `2026-12-10` | https://github.com/mcpHQ/awesome-mcp-servers/pull/1441 | Await maintainer merge into `Security and Identity` |
| **Awesome MCP Enterprise (`bh-rat`)** | https://github.com/bh-rat/awesome-mcp-enterprise | Submitted (PR #220) | **Pending** | Free | `2026-12-10` | https://github.com/bh-rat/awesome-mcp-enterprise/pull/220 | Await maintainer merge into `Security & Governance` |
| **Awesome DevOps MCP Servers (`WagnerAgent`)** | https://github.com/WagnerAgent/awesome-mcp-servers-devops | Submitted (PR #183) | **Pending** | Free | `2026-12-10` | https://github.com/WagnerAgent/awesome-mcp-servers-devops/pull/183 | Await maintainer merge into `Community Security Servers` |
| **Awesome LLM Security (`corca-ai`)** | https://github.com/corca-ai/awesome-llm-security | Submitted (PR #500) | **Pending** | Free | `2026-12-10` | https://github.com/corca-ai/awesome-llm-security/pull/500 | Await maintainer review under `Tools` |
| **Stacklok ToolHive Catalog** | https://github.com/stacklok/toolhive-catalog | Submitted (Issue #2161) | **Pending** | Free | `2026-12-10` | https://github.com/stacklok/toolhive-catalog/issues/2161 | Wait for `approved-for-pr` label, then open catalog PR referencing `Closes #2161` |
| **Plug and Ship** | https://plugandship.dev/submit | Submitted (API, Free tier) | **Pending (Scheduled)** | Free ($19 fast-track skipped) | `2026-12-10` | https://plugandship.dev/p/dexmond-mcp-server (slug `dexmond-mcp-server`) | Scheduled `2027-01-30` in free queue; confirmation sent to `support@dexmond.com` |
| **punkpeye Awesome MCP Servers (99k★)** | https://github.com/punkpeye/awesome-mcp-servers | Submitted (PR #22278) | **Pending (Blocked on Glama badge)** | Free | `2026-12-08` | https://github.com/punkpeye/awesome-mcp-servers/pull/22278 | 1) Claim/add `Dexmond-Technologies/dexmond-sdk` on Glama (Dockerfile now ready); 2) Append Glama score badge to PR #22278 |
| **Awesome AI Security (`ottosulin`)** | https://github.com/ottosulin/awesome-ai-security | Submitted (PR #817) | **Pending** | Free | Pre-existing | https://github.com/ottosulin/awesome-ai-security/pull/817 | Await maintainer review |
| **Glama MCP Directory** | https://glama.ai/mcp/servers | Not submitted (OAuth web UI) | **Unavailable (Requires human OAuth)** | Free | — | — | Sign in with GitHub at https://glama.ai/mcp/servers → Add Server → `https://github.com/Dexmond-Technologies/dexmond-sdk` (`packages/mcp-server/Dockerfile` + `glama.json` ready); unblocks `punkpeye#22278` |
| **MCP.so** | https://mcp.so/submit | Not submitted (Sign-in web UI) | **Unavailable (Requires human login)** | Free (paid fast-track optional) | — | — | Sign in at https://mcp.so/submit and submit `https://github.com/Dexmond-Technologies/dexmond-sdk/tree/main/packages/mcp-server` (choose Free queue) |
| **PulseMCP** | https://www.pulsemcp.com/submit | Not submitted (Cloudflare browser gate) | **Unavailable (Browser-only)** | Free | — | — | Open https://www.pulsemcp.com/submit in browser (also ingests from Official MCP Registry `com.dexmond/dexmond-mcp`) |
| **mcpservers.org (`wong2`)** | https://mcpservers.org/submit | Not submitted (Browser form) | **Unavailable (Browser-only)** | Free | — | — | `wong2/awesome-mcp-servers` closed PRs; submit via https://mcpservers.org/submit in browser |
| **Smithery (Arcade.dev)** | https://www.smithery.ai/new | Not submitted (Browser UI) | **Unavailable (Legacy proxy retired)** | Free | — | — | Smithery acquired by Arcade.dev (proxy/CLI retired); submit directory entry at https://www.smithery.ai/new (`packages/mcp-server/smithery.yaml` ready) |
| **MCP Market** | https://mcpmarket.com/submit | Not submitted (Browser rate-limit 429) | **Unavailable (Browser-only)** | Free | — | — | Submit repo URL via https://mcpmarket.com/submit in browser |
| **Cursor Directory** | https://cursor.directory/mcp | Not submitted (Browser rate-limit 429) | **Unavailable (Browser-only)** | Free | — | — | Submit MCP config via https://cursor.directory/mcp in browser |
| **Awesome Claude Code (`hesreallyhim`, 59k★)** | https://github.com/hesreallyhim/awesome-claude-code | Not submitted | **Unavailable (CLI forbidden + signup gate)** | Free | — | — | `CONTRIBUTING.md` forbids `gh` CLI submissions and restricts tools requiring signup/payment until community adoption signals grow |
| **Awesome MCP Security (`Puliczek`)** | https://github.com/Puliczek/awesome-mcp-security | Submitted previously (PR #530) | **Rejected** | Free | `2026-12-07` | https://github.com/Puliczek/awesome-mcp-security/pull/530 | Do NOT re-submit until `dexmond-sdk` reaches `>=50` stars and `>=3` months age |
| **Official Reference Servers (`modelcontextprotocol/servers`)** | https://github.com/modelcontextprotocol/servers | Not submitted | **Unavailable (Reference servers only)** | Free | — | — | Third-party PRs not accepted; canonical channel is Official MCP Registry (`com.dexmond/dexmond-mcp`, already Published) |
| **punkpeye Awesome Remote MCP Servers** | https://github.com/punkpeye/awesome-remote-mcp-servers | Not submitted | **Unavailable (Remote 404)** | Free | — | — | Submit only after `https://api.dexmond.com/v1/mcp` returns `HTTP 200` post-`dexsrv` rebuild |
| **appcypher/awesome-mcp-servers & michaellatman/mcp-get** | https://github.com/appcypher/awesome-mcp-servers | Not submitted | **Unavailable (Archived)** | Free | — | — | Both repositories archived in 2026; skipped |

---

## Copy-Paste Payload for Browser-Only Free Directories (Glama, MCP.so, PulseMCP, mcpservers.org, Smithery, MCP Market, Cursor Directory)

- **Name:** `Dexmond MCP Server`
- **Repository URL:** `https://github.com/Dexmond-Technologies/dexmond-sdk` (subdirectory: `packages/mcp-server`)
- **npm Package:** `@dexmond/mcp-server` (`v2.7.1`)
- **Container Image:** `ghcr.io/dexmond-technologies/dexmond-mcp-server:latest`
- **Official MCP Registry ID:** `com.dexmond/dexmond-mcp`
- **Install Command:** `npx -y @dexmond/mcp-server`
- **Claude Code Command:** `claude mcp add dexmond -e DEXMOND_API_KEY=dx_live_YOUR_KEY -- npx -y @dexmond/mcp-server`
- **Short Description (<=140 chars):** `Zero-dependency EU-hosted security & DevSecOps MCP server: 34 annotated tools for DLP, Prompt Guard, MCP audit, SQL/RLS, malware & GDPR.`
- **Category:** `Security` / `DevSecOps`
- **License:** `MIT`
- **Contact:** `support@dexmond.com`

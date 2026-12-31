# Dexmond MCP Server (`@dexmond/mcp-server`)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-dexmond-technologies-dexmond-sdk-e0777e5c/badge.svg)](https://www.tensorblock.co/mcp/servers/github-dexmond-technologies-dexmond-sdk-e0777e5c)

[![npm version](https://img.shields.io/npm/v/@dexmond/mcp-server?label=%40dexmond%2Fmcp-server&color=00b8cc)](https://www.npmjs.com/package/@dexmond/mcp-server)
[![Official MCP Registry](https://img.shields.io/badge/MCP%20Registry-com.dexmond%2Fdexmond--mcp-00f0ff)](https://registry.modelcontextprotocol.io/v0/servers?search=dexmond)
[![GHCR OCI Image](https://img.shields.io/badge/GHCR-dexmond--mcp--server-2496ed?logo=docker)](https://github.com/Dexmond-Technologies/dexmond-sdk/pkgs/container/dexmond-mcp-server)
[![SDK CI](https://github.com/Dexmond-Technologies/dexmond-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/Dexmond-Technologies/dexmond-sdk/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[![Install in Cursor](https://img.shields.io/badge/Cursor-1--Click_Install_MCP-00f0ff?style=for-the-badge)](cursor://anysphere.cursor-deeplink/mcp/install?name=dexmond&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsIkBkZXhtb25kL21jcC1zZXJ2ZXIiXSwiZW52Ijp7IkRFWE1PTkRfQVBJX0tFWSI6ImR4X2xpdmVfWU9VUl9LRVkifX0=)

**The models provide the intelligence. Dexmond provides the operational environments.**

Official zero-dependency Model Context Protocol server (`v2.9.0`, protocol `2025-06-18` / `2025-03-26` / `2024-11-05`) by **Dexmond Technologies Ltd (Ireland, CRO 821095)**. Exposes **85 annotated tools** (all **47 live `api.dexmond.com/mcp` Unified API tools** including `I-10`/`I-31`/`I-32`, SpaceXSI `I-11..I-20`, OpenAI `I-21..I-26`, Anthropic Claude `I-27..I-28`, Google Gemini `I-29..I-30`, CloudCut v2, 4 Google Cloud M4 read-only tools, 6 DNSSEC Guardian tools, Sentinel, MIE, AUTODRONE & ATLAS, plus legacy commerce & loopback edge bridge tools), **4 built-in slash prompts**, and **3 MCP resources** covering EU-hosted DLP/PII redaction, OWASP LLM01 Prompt Guard, MCP tool-poisoning audit (`dexmond_mcp_audit`), 17-CWE static & AI code security review, PostgreSQL/Supabase SQL & RLS auditing, static malware & APK inspection, EU GDPR & AI Act screening, Sentinel zero-trust firewall compilation, CypherNight cryptography & archive forensics, AUTODRONE mission safety, and SSRF-hardened loopback bridges for local Sentinel 2.0 and Android ProLab agents.

---

## Distribution Modes & Transport Status

| Mode | Package / Endpoint | Transport | Status |
|---|---|---|---|
| **Local npm package (Recommended)** | `npx -y @dexmond/mcp-server` (`v2.9.0`) | `stdio` (JSON-RPC 2.0) | **Live** — Zero runtime dependencies, Node.js `>=18`, connects directly to EU Commercial Gateway (`https://dexmond.com/api/v1/commerce.php`) and Unified API (`https://api.dexmond.com`) |
| **Container / OCI image (GHCR)** | `ghcr.io/dexmond-technologies/dexmond-mcp-server:latest` | `stdio` (Docker / OCI) | **Live** — Multi-arch `linux/amd64` + `linux/arm64`, non-root `node:22-alpine` |
| **Official MCP Registry** | `com.dexmond/dexmond-mcp` | Registry metadata | **Published** — Verified via `dexmond.com` domain auth |
| **Remote Streamable HTTP** | `https://api.dexmond.com/v1/mcp` | Streamable HTTP | **Unified API v1.4 gateway** — Optional remote transport & Unified API tools (`dexmond_unified_tools_discover`, AUTODRONE/DPI/SBOM/LOD/StealthDrive/Attack-Path); availability follows Unified API gateway maintenance windows. Use local `stdio` (`npx` or Docker) for all core EU Commercial API and local bridge tools. |

---

## Quick Start (30 Seconds)

1. Create a free account at [dexmond.com/register.php](https://dexmond.com/register.php) (**5,000 free welcome credits / €5.00 value** included; promo code `DEXMOND2026` adds `+500`).
2. Mint a `dx_live_...` API key at [dexmond.com/dashboard.html#developer](https://dexmond.com/dashboard.html#developer) (optional granular scopes such as `shield.*,mie.*,sentinel.*`).
3. Configure your MCP client below. (`dexmond_discover_modules` works without an API key.)

### npm / npx Installation

```bash
# Run on demand (no global install needed)
npx -y @dexmond/mcp-server

# Or install globally
npm install -g @dexmond/mcp-server
dexmond-mcp
```

### Claude Code

```bash
claude mcp add dexmond -e DEXMOND_API_KEY=dx_live_YOUR_KEY -- npx -y @dexmond/mcp-server
```

Or add to `.mcp.json` in your project root:

```json
{
  "mcpServers": {
    "dexmond": {
      "command": "npx",
      "args": ["-y", "@dexmond/mcp-server"],
      "env": {
        "DEXMOND_API_KEY": "dx_live_YOUR_KEY"
      }
    }
  }
}
```

### Cursor

Add to `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global), or use the **1-Click Install in Cursor** button at the top of this README:

```json
{
  "mcpServers": {
    "dexmond": {
      "command": "npx",
      "args": ["-y", "@dexmond/mcp-server"],
      "env": {
        "DEXMOND_API_KEY": "dx_live_YOUR_KEY"
      }
    }
  }
}
```

### VS Code (GitHub Copilot / MCP)

Add to `.vscode/mcp.json`:

```json
{
  "inputs": [
    {
      "type": "promptString",
      "id": "dexmond_api_key",
      "description": "Dexmond API Key (dx_live_...)",
      "password": true
    }
  ],
  "servers": {
    "dexmond": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@dexmond/mcp-server"],
      "env": {
        "DEXMOND_API_KEY": "${input:dexmond_api_key}"
      }
    }
  }
}
```

### Claude Desktop

Add to `claude_desktop_config.json` (`~/Library/Application Support/Claude/claude_desktop_config.json` on macOS, `%APPDATA%\Claude\claude_desktop_config.json` on Windows):

```json
{
  "mcpServers": {
    "dexmond": {
      "command": "npx",
      "args": ["-y", "@dexmond/mcp-server"],
      "env": {
        "DEXMOND_API_KEY": "dx_live_YOUR_KEY"
      }
    }
  }
}
```

### Windsurf & Gemini CLI

Add the same `mcpServers.dexmond` block to `~/.codeium/windsurf/mcp_config.json` (Windsurf) or `~/.gemini/settings.json` (Gemini CLI).

### Docker / OCI Container (GHCR)

```json
{
  "mcpServers": {
    "dexmond": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-e", "DEXMOND_API_KEY",
        "ghcr.io/dexmond-technologies/dexmond-mcp-server:latest"
      ],
      "env": {
        "DEXMOND_API_KEY": "dx_live_YOUR_KEY"
      }
    }
  }
}
```

### Remote Streamable HTTP Client Config (Unified API v1.4)

When connecting to the Unified API Streamable HTTP endpoint (`https://api.dexmond.com/v1/mcp`):

```json
{
  "mcpServers": {
    "dexmond-remote": {
      "type": "streamable-http",
      "url": "https://api.dexmond.com/v1/mcp",
      "headers": {
        "Authorization": "Bearer dx_live_YOUR_KEY"
      }
    }
  }
}
```

---

## Environment Variables

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `DEXMOND_API_KEY` | Yes (for metered cloud tools) | — | `dx_live_...` API key from [dexmond.com/dashboard.html#developer](https://dexmond.com/dashboard.html#developer). Not required for `tools/list` or `dexmond_discover_modules`. |
| `DEXMOND_API_URL` | No | `https://dexmond.com/api/v1/commerce.php` | EU Commercial API gateway override. |
| `DEXMOND_UNIFIED_API_URL` | No | `https://api.dexmond.com` | Unified API v1.4 gateway override. |
| `PROLAB_BRIDGE_URL` | No | `http://127.0.0.1:18765` | Loopback-only Android ProLab local bridge URL (`127.0.0.1`, `localhost`, or `[::1]` only). |
| `PROLAB_BRIDGE_TOKEN` | Only for local ProLab bridge | — | Bearer token for your local Android ProLab bridge. |
| `SENTINEL_BRIDGE_URL` | No | `http://127.0.0.1:18766` | Loopback-only Sentinel 2.0 local bridge URL (`127.0.0.1`, `localhost`, or `[::1]` only). |
| `SENTINEL_BRIDGE_TOKEN` | Only for local Sentinel bridge | — | Bearer token for your local Sentinel 2.0 edge bridge. |

---

## Complete Tool Reference (34 Annotated Tools)

Every tool publishes full MCP `2025-06-18` annotations (`title`, `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`). None are marked `destructiveHint: true`; local loopback bridges require explicit `confirm_action: true` for state-mutating operations.

### Dexmond Shield — AI Security, DLP & MCP Supply Chain (5 tools)
| Tool | Read-Only | Open-World | Credits | Capabilities |
|---|---|---|---|---|
| `dexmond_dlp_scan` | Yes | No | 15 | 62-detector scan for leaked API keys, private keys, JWTs, Luhn credit cards, EU IBANs, and GDPR PII with redaction |
| `dexmond_prompt_guard` | Yes | No | 20 | Detects prompt injection, jailbreaks, system-prompt exfiltration, and invisible Unicode smuggling |
| `dexmond_mcp_audit` | Yes | No | 20 | Audits third-party MCP `tools/list` JSON for tool poisoning, BiDi smuggling, credential-in-argument leaks, annotation mismatches, and shell/SQL/SSRF sinks |
| `dexmond_domain_audit` | Yes | Yes | 40 | SSRF-safe live DNS (SPF/DMARC/MX/CAA), HTTPS TLS certificate, and HTTP security header audit |
| `dexmond_artifact_inspect` | Yes | No | 30 | Non-executing artifact analysis: SHA-256/512, Shannon entropy, MIME/magic-byte spoofing, embedded secrets, Ed25519 verification |

### CypherNight Max-Sec — Cryptography & Forensics (5 tools)
| Tool | Read-Only | Open-World | Credits | Capabilities |
|---|---|---|---|---|
| `dexmond_cyphernight_encrypt` | Yes | No | 20 | Zero-persistence AES-256-GCM authenticated encryption envelope (PBKDF2-SHA256, optional AAD) |
| `dexmond_cyphernight_decrypt` | Yes | No | 20 | Zero-persistence AES-256-GCM decryption with strict auth-tag verification |
| `dexmond_cyphernight_sign` | Yes | No | 15 | Detached Ed25519 cryptographic signing over payload |
| `dexmond_cyphernight_archive_inspect` | Yes | No | 35 | Pure-memory ZIP/GZIP/TAR inspection for zip-bombs, zip-slip traversal, and nested executables |
| `dexmond_cyphernight_stego_detect` | Yes | No | 35 | Steganography anomaly, trailing EOF payload, and metadata secret detection for PNG/JPEG/BMP |

### Dexmond MIE & Android ProLab — Malware & Mobile Security (3 tools)
| Tool | Read-Only | Open-World | Credits | Capabilities |
|---|---|---|---|---|
| `dexmond_mie_scan_static` | Yes | No | 45 | Static malware inspection (hashing, entropy, EICAR, PE/ELF/script YARA heuristics, false-alarm suppression) |
| `dexmond_mie_hash_reputation` | Yes | No | 15 | MD5/SHA-1/SHA-256 reputation check against Dexmond MIE indicators |
| `dexmond_prolab_apk_inspect` | Yes | No | 60 | Pure-memory static APK/AAB audit: DEX count, ABIs, signing, dangerous permissions, trackers, embedded secrets |

### DevSecOps, Compliance, Firewall, Aerospace & Intel (10 tools)
| Tool | Read-Only | Open-World | Credits | Capabilities |
|---|---|---|---|---|
| `dexmond_sqlalpha_audit` | Yes | No | 35 | SQL & PostgreSQL/Supabase DDL audit: SQLi sinks, missing `ENABLE`/`FORCE ROW LEVEL SECURITY`, permissive `USING(true)`, credential leaks |
| `dexmond_security_review` | Yes | No | 100 | Zero-trust 17-CWE static + AI code/config audit (SSRF, Path Traversal, SQLi, XSS, deserialization, `shell=True`, JWT bypass, LLM01, hardcoded secrets) |
| `dexmond_shielded_ai` | Yes | Yes | 60 | Zero-leak sovereign AI completion (Prompt Guard + DLP secret/PII redaction before upstream LLM inference) |
| `dexmond_law_gdpr_screen` | Yes | No | 60 | Informational EU GDPR, Irish Consumer Rights Act 2022, and EU AI Act Art. 50 gap screening |
| `dexmond_sentinel_policy_compile` | Yes | No | 35 | Compiles zero-trust network intent into UFW, nftables, and Cloudflare WAF rules with exposure warnings |
| `dexmond_elysium_decay_forecast` | Yes | No | 30 | WGS84 MKS LEO orbital decay lifetime & annual station-keeping Delta-V forecast |
| `dexmond_intellidex_analyze` | Yes | Yes | 40 | Read-only quantitative market series analytics (volatility, Sharpe, drawdown, RSI, regime); zero execution |
| `dexmond_orbital_intel` | Yes | Yes | 15/unit | Live satellite TLE orbital elements and NOAA space weather telemetry |
| `dexmond_global_risk` | Yes | Yes | 20/unit | Live CISA KEV cyber threats, GDACS hazards, NVD, ocean, and macro indicators |
| `dexmond_discover_modules` | Yes | No | Free (no key) | Machine-readable discovery of Dexmond operational modules, pricing, and safety classifications |

### Unified API v1.4 — AUTODRONE Safety, Sentinel DPI, SBOM/LOD, Vault & Attack-Path (9 tools)
| Tool | Read-Only | Open-World | Credits | Capabilities |
|---|---|---|---|---|
| `dexmond_pilot_release_verify` | Yes | No | 2 | AUTODRONE Gate 7 simulation-only refusal verification, SHA-256 artifact check & hash-chained telemetry audit |
| `dexmond_drone_mission_validate` | Yes | No | 15 | 3D drone waypoint audit against 2D geofence, spherical obstacles, altitude/speed envelopes, battery RTH & failsafes |
| `dexmond_drone_route_plan` | Yes | No | 20 | Bounded 3D A* obstacle-avoidance waypoint planner (simulation-only) |
| `dexmond_unified_tools_discover` | Yes | No | Free (no key) | Discovers Unified API v1.4 tool schemas in OpenAI, Claude, Gemini, or MCP format |
| `dexmond_sentinel_dpi_inspect` | Yes | No | Metered | Deep Packet Inspection & threat analyzer (TLS SNI/weak ciphers, HTTP SQLi/XSS IPS, SSH-1, tracker scoring) |
| `dexmond_repo_audit_sbom` | Yes | No | Metered | Zero-secret-echo repository security audit, SBOM generation, and dependency CVE detection |
| `dexmond_code_lod_compile` | Yes | No | Metered | Cross-file dependency graph and Level-of-Detail (LOD-0 + summarized neighbors) context compiler within a token budget |
| `dexmond_stealthdrive_vault` | Yes | No | Metered | Stateless plausible-deniability encrypted vault creation (primary + decoy) and verified unlock (zero server persistence) |
| `dexmond_attack_path_remediate` | Yes | No | Enterprise | Exact Branch-and-Bound attack-path minimum-cut remediation solver with hybrid ML-DSA-65 proof receipt |

### Local Loopback Edge Bridges (2 tools — `127.0.0.1` / `localhost` / `[::1]` only)
| Tool | Read-Only | Open-World | Confirmation Gate | Capabilities |
|---|---|---|---|---|
| `dexmond_prolab_local_bridge` | Mixed (`readOnlyHint: false`) | No | `confirm_action: true` for `tcpip`/`reboot` | Local Android ProLab bridge (`health`, `capabilities`, ADB device diagnostics, logcat, packages, gated reboot/tcpip) |
| `dexmond_sentinel_edge_bridge` | Mixed (`readOnlyHint: false`) | No | `confirm_action: true` for `enforce/*` | Local Sentinel 2.0 edge bridge (`health`, `capabilities`, `core/*`, `evaluate_flow`, gated `enforce/*`) |

---

## Built-in Slash Prompts (4) & MCP Resources (3)

- **Prompts:**
  - `audit-pr-diff` — Chains `dexmond_dlp_scan`, `dexmond_security_review`, and `dexmond_sqlalpha_audit` on a Git diff.
  - `audit-sql-migration` — Audits PostgreSQL/Supabase DDL for SQLi, `COPY PROGRAM` RCE, permissive `USING(true)` policies, and missing RLS.
  - `gdpr-ai-act-review` — Screens a policy or product spec against EU GDPR and EU AI Act Art. 5 / Annex III.
  - `compile-zero-trust-firewall` — Compiles hardened `nftables` + Kubernetes `NetworkPolicy` YAML from JSON rules.
- **Resources:**
  - `dexmond://catalog/tools` — Live JSON catalog of all 34 tools.
  - `dexmond://security/benchmark` — Verified CI benchmark metrics.
  - `dexmond://modules/registry` — Live operational module registry (`/api/v1/modules.php`).

---

## Example Use Cases

1. **Pre-commit / PR security review in Claude Code or Cursor:** Invoke `/audit-pr-diff` to catch leaked API keys (`dexmond_dlp_scan`), 17-CWE code bugs (`dexmond_security_review`), and broken Supabase RLS policies (`dexmond_sqlalpha_audit`) before opening a PR.
2. **Third-party MCP supply-chain auditing:** Pipe any external server's `tools/list` JSON into `dexmond_mcp_audit` to flag hidden prompt-injection instructions, BiDi Unicode smuggling, or unannotated shell/SQL sinks before connecting an agent.
3. **Zero-leak agent guardrails:** Screen untrusted RAG chunks or web scrapes with `dexmond_prompt_guard` and scrub PII/secrets with `dexmond_dlp_scan` before passing context to downstream tools.
4. **Local device & firewall diagnostics:** Connect a self-hosted Sentinel 2.0 or Android ProLab bridge over loopback (`127.0.0.1`) with strict SSRF protection and explicit human confirmation for mutating actions.

---

## Verify Locally Over Stdio

**Linux / macOS:**
```bash
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"cli","version":"1.0"}}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n' | npx -y @dexmond/mcp-server
```

**Interactive MCP Inspector:**
```bash
npx @modelcontextprotocol/inspector npx -y @dexmond/mcp-server
```

---

## Security, Privacy & Support

- **Zero runtime dependencies:** Pure Node.js `>=18` ES module (`index.mjs`); no transitive npm supply-chain risk.
- **EU-hosted commercial processing:** Stateless in-memory security analysis operated by Dexmond Technologies Ltd (Ireland, CRO 821095). See the [Trust & Security Center](https://dexmond.com/security-trust.html).
- **SSRF-hardened local bridges:** `dexmond_prolab_local_bridge` and `dexmond_sentinel_edge_bridge` reject any non-loopback hostname (`SSRF_BLOCKED`) and strip embedded URL credentials; `X-Dexmond-Confirm-Action: true` is never sent unless `confirm_action: true` is explicitly passed.
- **Documentation & Links:** [Integrations Hub](https://dexmond.com/integrations.html) · [API Docs](https://dexmond.com/api-docs.html) · [Pricing](https://dexmond.com/pricing.html) · [Trust Center](https://dexmond.com/security-trust.html) · [Live Module Manifest](https://dexmond.com/api/v1/modules.php)
- **Support & Security Reporting:** [GitHub Issues](https://github.com/Dexmond-Technologies/dexmond-sdk/issues) · `support@dexmond.com`

## License

MIT © Dexmond Technologies Ltd (Ireland, CRO 821095)

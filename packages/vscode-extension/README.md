# Dexmond Security Gate for VS Code, Cursor & Windsurf

**Stop AI coding agents and CI drift from shipping open Supabase tables, leaked secrets, 17-CWE vulnerabilities, poisoned MCP tool manifests, or reachable Terraform/Kubernetes attack paths.**

Zero runtime dependencies · Offline deterministic CloudCut IaC engine · Concurrent fault-isolated analyzers · SARIF 2.1.0 & AI-agent capability manifest · Works out of the box in free `demo_mode` (no signup required) · EU-hosted stateless processing by **Dexmond Technologies Ltd (Ireland, CRO 821095)**.

![Dexmond Security Gate Preview](assets/preview.png)

---

## Six Security Engines, One Zero-Dependency Gate

1. **CloudCut IaC Attack-Path Gate (Local & Offline):**
   - Compiles AWS, Azure, and GCP Terraform (`.tf`) and Kubernetes (`.yaml`/`.yml`) manifests into an attack graph locally with zero network calls.
   - Computes exact minimum-cost hitting-set remediations (Branch-and-Bound) verified by independent BFS post-fix reachability proof.
   - Press `Ctrl+.` / `Cmd+.` for **1-click CloudCut Quick Fixes** (`publicly_accessible = false`, `block_public_acls = true`, `allow_nested_items_to_be_public = false`, `privileged: false`, `automountServiceAccountToken: false`).
   - Refuses YAML anchors/aliases (`&`/`*`) for DoS safety.
2. **1-Click Supabase & PostgreSQL RLS Quick Fixes (`RLSGuard`):**
   - Flags `CREATE TABLE` migrations missing `ENABLE`/`FORCE ROW LEVEL SECURITY` and permissive `USING (true)` policies inline.
   - Press `Ctrl+.` / `Cmd+.` to insert the exact `ALTER TABLE ... ENABLE/FORCE ROW LEVEL SECURITY` + authenticated owner policy patch.
3. **62-Detector Secret & DLP Scanner:** Catches leaked AWS keys, Stripe keys, OpenAI/Anthropic tokens, private keys, JWTs, and EU IBANs/PII before `git push`.
4. **17-CWE Static Code Security Review:** Highlights SSRF, SQLi, Path Traversal, `eval`/`exec`, `shell=True`, Pickle/YAML deserialization, and JWT bypasses in JS/TS/Python/PHP.
5. **MCP `2025-06-18` Tool-Poisoning & Local Config Auditor (`dexmond-mcp-audit` v1.2.0 Parity):**
   - Runs **100% locally & offline** on `.vscode/mcp.json`, `.cursor/mcp.json`, `.mcp.json`, `.windsurf/mcp.json`, and MCP `tools/list` JSON manifests (plus remote `shield.mcp_audit` tool-poisoning checks).
   - Catches `MCP_CREDENTIAL_ARG_SMUGGLING` (`CWE-522`, walking `properties`, `items`, `anyOf`/`oneOf`/`allOf`, `$defs`/`definitions`, `additionalProperties` with a safe benign allowlist), `MCP_STANDING_APPROVAL_HEADER` / `MCP_STANDING_APPROVAL_ENV` (`CWE-863`), `MCP_WILDCARD_AUTO_APPROVE` / `MCP_DESTRUCTIVE_AUTO_APPROVE` (`CWE-284`), plaintext secrets (including Google Cloud `AQ.*` and xAI `xai-*` keys), BiDi Unicode smuggling, shell wrappers, unpinned `npx`/`uvx` packages, and missing `2025-06-18` tool annotations.
6. **1-Click Grade-A MCP Setup & `mcp-lock.json` Rug-Pull Verifier:**
   - **`Dexmond: Initialize Secure MCP Config (100/100 Grade A)`** generates a zero-secret `${DEXMOND_API_KEY}` config for VS Code, Cursor, Claude Code, or Windsurf (Hosted `https://api.dexmond.com/mcp` or pinned local stdio `@dexmond/mcp-server@2.9.0`), merges cleanly without overwriting existing servers, and refuses symlinks (`lstatSync` + `O_NOFOLLOW`).
   - **`Dexmond: Verify mcp-lock.json Integrity (Rug-Pull Check)`** deterministically verifies SHA-256 fingerprints across workspace MCP configs against `mcp-lock.json` (`dexmond-mcp-lock/v1`) without executing any untrusted commands.

---

## AI-Native & Programmatic Interoperability

Designed for both human developers and autonomous IDE agents:

- **Typed Extension API (`vscode.extensions.getExtension('dexmond-technologies.dexmond-security').exports`):** Exposes versioned `apiVersion`, `getCapabilities()`, `scanDocument()`, `scanWorkspace()`, `exportSarif()`, `selfDiagnose()`, `initMcpConfig()`, and `verifyMcpLock()`.
- **SARIF 2.1.0 Export:** Run **`Dexmond: Export SARIF 2.1.0 Report`** for deterministic, schema-validated findings compatible with GitHub Code Scanning and CI pipelines.
- **Self-Diagnostics & Structured Traceability:** Run **`Dexmond: Self-Diagnose`** to verify runtime, URL security policy, local CloudCut BFS engine, and API reachability. Every scan logs a structured JSON trace (`traceId`, per-engine latency & status) to the `Dexmond Security Gate` Output channel.
- **Pairs with `@dexmond/mcp-server` & `dexmond-mcp-audit`:** Same rule taxonomy across IDE, CLI, MCP, and GitHub Actions.

---

## Quick Start (30 Seconds)

1. Install **Dexmond Security Gate** from the VS Code Marketplace or OpenVSX (for Cursor & Windsurf).
2. Open any `.sql`, `.tf`, `.yaml`, `.js`, `.ts`, `.py`, `.php`, `.env`, or MCP `.json` file and run **`Dexmond: Scan Active File`** (or click the **Dexmond** shield icon in the status bar).
3. Optional: enable **`dexmond.scanOnSave`** in Settings for automatic inline checks on every save.
4. For higher limits & team workspaces, mint an API key at [dexmond.com/dashboard](https://dexmond.com/dashboard.html#developer) (5,000 free welcome credits included; flat team plans available) and set `dexmond.apiKey` or `DEXMOND_API_KEY`.

---

## Commands & Settings

| Command | Action |
|---|---|
| `Dexmond: Scan Active File` | Runs concurrent fault-isolated analyzers on the active editor |
| `Dexmond: Scan Workspace` | Scans up to `dexmond.maxWorkspaceFiles` supported files (including `.tf` & K8s YAML) |
| `Dexmond: Export SARIF 2.1.0 Report` | Opens a deterministic SARIF 2.1.0 report for the latest scan findings |
| `Dexmond: Self-Diagnose` | Verifies runtime, HTTPS boundary, local CloudCut solver, and API connectivity |
| `Dexmond: Show AI/Agent Capabilities (JSON)` | Opens the machine-readable capability & security-boundary manifest |
| `Dexmond: Initialize Secure MCP Config (100/100 Grade A)` | Interactive QuickPick wizard to safely create/merge a zero-secret `${DEXMOND_API_KEY}` MCP config (symlink-safe) |
| `Dexmond: Verify mcp-lock.json Integrity (Rug-Pull Check)` | Deterministically verifies workspace MCP configs against `mcp-lock.json` SHA-256 fingerprints (no command execution) |

| Setting | Default | Description |
|---|---|---|
| `dexmond.apiKey` | `""` | Optional `dx_live_...` key (uses `demo_mode` when blank) |
| `dexmond.apiBase` | `https://dexmond.com` | API base URL (HTTPS required; HTTP allowed only on loopback) |
| `dexmond.scanOnSave` | `false` | Scan supported files automatically on save |
| `dexmond.enableCweReview` | `true` | Enable 17-CWE code review on source files |
| `dexmond.enableMcpAudit` | `true` | Enable MCP tool-poisoning audit on MCP JSON manifests |
| `dexmond.enableCloudCut` | `true` | Enable local offline CloudCut Terraform & K8s attack-path solver |

---

## Privacy & Security

- **Local-first IaC:** CloudCut Terraform/Kubernetes analysis runs 100% locally in Node.js with zero network calls.
- **Stateless EU remote analysis:** Only the active snippet for DLP/SQL/CWE/MCP is sent over HTTPS to EU-hosted `dexmond.com` stateless analyzers (in-memory processing, zero source persistence).
- **Strict transport boundary:** Refuses cleartext `http://` endpoints for non-loopback hosts and rejects embedded URL credentials.
- **Zero third-party npm runtime dependencies** (CI-enforced).
- Trust Center: https://dexmond.com/security-trust.html · Support: `support@dexmond.com`

## License

MIT © Dexmond Technologies Ltd (Ireland, CRO 821095)

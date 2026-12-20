# Changelog

## 1.3.1 — 2026-12-20
- **Fixed Local Stdio MCP Pin (`dexmond.initMcpConfig`):** Updated `PINNED_MCP_SERVER_SPEC` in `lib/mcpSetup.js` from the unpublished `@dexmond/mcp-server@2.8.0` pin to the live npm release `@dexmond/mcp-server@2.9.0` (npm jumped `2.7.1` -> `2.9.0`), restoring out-of-the-box local stdio setup in VS Code, Cursor, Claude Code, and Windsurf.

## 1.3.0 — 2026-12-15
- **Inline `dexmond-mcp-audit` v1.2.0 Diagnostics Parity (`mcp.local_audit`):** Added zero-dependency local deterministic MCP config & tool schema diagnostics directly inside VS Code / Cursor / Windsurf:
  - `MCP_CREDENTIAL_ARG_SMUGGLING` (`CWE-522`, High) walking `properties`, `patternProperties`, `items`, `prefixItems`, `anyOf`/`oneOf`/`allOf`, `$defs`/`definitions`, and `additionalProperties` with benign identifier allowlist (`max_tokens`, `token_count`, `idempotency_key`, `cache_key`, `public_key`, `key_id`, `secret_ref`, `passphrase`).
  - `MCP_STANDING_APPROVAL_HEADER` & `MCP_STANDING_APPROVAL_ENV` (`CWE-863`, High) for static approval-bypass headers/env vars (`X-Dexmond-Confirm-Action: true`, `X-Auto-Approve: true`, `DEXMOND_CONFIRM_ACTION=true`, `AUTO_APPROVE=true`).
  - `MCP_WILDCARD_AUTO_APPROVE` (`CWE-284`, High) & `MCP_DESTRUCTIVE_AUTO_APPROVE` (`CWE-284`, Medium) for wildcard `"*"`/`true` and destructive tool names in `autoApprove`/`alwaysAllow`/`approvedTools`.
  - Added Google Cloud `AQ.*` and xAI `xai-*` patterns to plaintext secret detection (`MCP_PLAINTEXT_SECRET_IN_CONFIG`, `CWE-798`).
- **`Dexmond: Initialize Secure MCP Config (100/100 Grade A)` (`dexmond.initMcpConfig`):** QuickPick wizard for `.vscode/mcp.json`, `.cursor/mcp.json`, `.mcp.json`, and `.windsurf/mcp.json` (Hosted `https://api.dexmond.com/mcp` or pinned stdio `@dexmond/mcp-server@2.8.0`) with `${DEXMOND_API_KEY}` placeholders, safe merge preserving existing servers, and strict `lstatSync` + `O_NOFOLLOW` symlink refusal.
- **`Dexmond: Verify mcp-lock.json Integrity (Rug-Pull Check)` (`dexmond.verifyMcpLock`):** Deterministic zero-execution SHA-256 fingerprint verifier for workspace MCP configs against `mcp-lock.json` (`dexmond-mcp-lock/v1`) reporting PASS or exact drift details in OutputChannel + notification.

## 1.2.0 — 2026-12-13
- **Modular Next-Gen Architecture:** Refactored extension into composable, zero-dependency modules (`lib/contracts.js`, `lib/cloudcut.js`, `lib/quickfix.js`, `lib/analyzers.js`) with strict TypeScript declarations (`index.d.ts`).
- **Local Deterministic CloudCut IaC Gate:** Added offline AWS/Azure/GCP Terraform (`.tf`) and Kubernetes (`.yaml`/`.yml`) attack-path minimum-cut solver with independent BFS post-fix verification, YAML anchor/alias DoS guard, and **1-click CloudCut Quick Fixes** (`Ctrl+.` / `Cmd+.`).
- **Concurrent Fault-Isolated Execution:** Analyzers now execute concurrently with per-engine fault isolation (`Promise.allSettled`), deterministic finding ordering, per-scan `traceId`, and structured JSON observability in the `Dexmond Security Gate` OutputChannel.
- **AI-Native Contracts & Interoperability:** Added versioned programmatic Extension API (`apiVersion`, `getCapabilities()`, `exportSarif()`, `selfDiagnose()`), **`Dexmond: Export SARIF 2.1.0 Report`**, **`Dexmond: Self-Diagnose`**, and **`Dexmond: Show AI/Agent Capabilities (JSON)`**.
- **Capability-Based Security:** Enforced HTTPS on `dexmond.apiBase` (HTTP permitted only on loopback `127.0.0.1` / `localhost` / `::1`) and refused URLs with embedded credentials.

## 1.1.0 — 2026-12-11
- Added **1-click RLSGuard Quick-Fix Code Actions** (`Ctrl+.` / `Cmd+.`) for Supabase & PostgreSQL SQL diagnostics: inserts exact `ALTER TABLE ... ENABLE/FORCE ROW LEVEL SECURITY` + `CREATE POLICY` blocks and tightens permissive `USING (true)` policies.
- Added Marketplace 128×128 PNG icon, `.vscodeignore`, dark gallery banner, and OpenVSX/VS Code Marketplace packaging workflow.

## 1.0.0 — 2026-12-08
- Initial zero-dependency release: inline diagnostics for Shield DLP v2 (62 secret detectors), SQL-Alpha v2 (PostgreSQL/Supabase RLS), 17-CWE static code review, and MCP `2025-06-18` tool-poisoning & annotation audits.

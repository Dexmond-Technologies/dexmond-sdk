# Changelog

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

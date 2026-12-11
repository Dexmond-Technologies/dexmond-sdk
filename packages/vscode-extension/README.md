# Dexmond Security Gate for VS Code, Cursor & Windsurf

**Stop AI coding agents from shipping open Supabase tables, leaked API keys, 17-CWE vulnerabilities, or poisoned MCP tool manifests.**

Zero runtime dependencies · Works out of the box in free `demo_mode` (no signup required) · EU-hosted processing by **Dexmond Technologies Ltd (Ireland, CRO 821095)**.

---

## Key Features

1. **1-Click Supabase & PostgreSQL RLS Quick Fixes (`RLSGuard`):**
   - Flags `CREATE TABLE` migrations missing `ENABLE`/`FORCE ROW LEVEL SECURITY` and permissive `USING (true)` policies inline.
   - Press `Ctrl+.` / `Cmd+.` on any Dexmond SQL diagnostic to insert the exact `ALTER TABLE ... ENABLE/FORCE ROW LEVEL SECURITY` + authenticated owner policy patch in one click.
2. **62-Detector Secret & DLP Scanner:** Catches leaked AWS keys, Stripe keys, OpenAI/Anthropic tokens, private keys, JWTs, and EU IBANs/PII before `git push`.
3. **17-CWE Static Code Security Review:** Highlights SSRF, SQLi, Path Traversal, `eval`/`exec`, `shell=True`, Pickle/YAML deserialization, and JWT bypasses in JS/TS/Python/PHP.
4. **MCP `2025-06-18` Tool-Poisoning Auditor:** Automatically detects MCP `tools/list` JSON manifests and flags hidden prompt-injection instructions, BiDi Unicode smuggling, and missing tool annotations.

---

## Quick Start (30 Seconds)

1. Install **Dexmond Security Gate** from the VS Code Marketplace or OpenVSX (for Cursor & Windsurf).
2. Open any `.sql`, `.js`, `.ts`, `.py`, `.php`, `.env`, or MCP `.json` file and run **`Dexmond: Scan Active File`** (or click the **Dexmond** shield icon in the status bar).
3. Optional: enable **`dexmond.scanOnSave`** in Settings for automatic inline checks on every save.
4. For higher limits & team workspaces, mint an API key at [dexmond.com/dashboard](https://dexmond.com/dashboard.html#developer) (5,000 free welcome credits included; flat team plans available) and set `dexmond.apiKey` or `DEXMOND_API_KEY`.

---

## Commands & Settings

| Command | Action |
|---|---|
| `Dexmond: Scan Active File` | Runs DLP, SQL/RLS, 17-CWE, and MCP audit on the active editor |
| `Dexmond: Scan Workspace` | Scans up to `dexmond.maxWorkspaceFiles` supported files in the workspace |

| Setting | Default | Description |
|---|---|---|
| `dexmond.apiKey` | `""` | Optional `dx_live_...` key (uses `demo_mode` when blank) |
| `dexmond.scanOnSave` | `false` | Scan supported files automatically on save |
| `dexmond.enableCweReview` | `true` | Enable 17-CWE code review on source files |
| `dexmond.enableMcpAudit` | `true` | Enable MCP tool-poisoning audit on MCP JSON manifests |

---

## Privacy & Security

- Only the active file snippet being scanned is sent over HTTPS to EU-hosted `dexmond.com` stateless analyzers (in-memory processing, zero source persistence).
- Zero third-party npm runtime dependencies.
- Trust Center: https://dexmond.com/security-trust.html · Support: `support@dexmond.com`

## License

MIT © Dexmond Technologies Ltd (Ireland, CRO 821095)

#!/usr/bin/env node
/**
 * Official Dexmond Technologies MCP Server v2.8.0 (Zero-Dependency stdio JSON-RPC 2.0)
 * Exposes the Full Dexmond Commercial & Unified API v1.4 Suite (all 44 live api.dexmond.com/mcp tools
 * + 4 Google Cloud M4 read-only tools + Legacy Aliases & Local Loopback Edge Bridges: 75 annotated tools, 4 prompts, 3 resources; MCP 2025-06-18 / 2025-03-26 / 2024-11-05)
 * to Claude, Cursor, Antigravity & AI Agents.
 *
 * Environment variables:
 *   DEXMOND_API_KEY          (required for metered cloud tools: dx_live_... from https://dexmond.com/dashboard.html#developer)
 *   DEXMOND_API_URL          (optional: defaults to https://dexmond.com/api/v1/commerce.php)
 *   DEXMOND_UNIFIED_API_URL  (optional: defaults to https://api.dexmond.com)
 *   PROLAB_BRIDGE_URL        (optional loopback-only: defaults to http://127.0.0.1:18765)
 *   PROLAB_BRIDGE_TOKEN      (required for authenticated Android ProLab Local Agent Bridge calls)
 *   SENTINEL_BRIDGE_URL      (optional loopback-only: defaults to http://127.0.0.1:18766)
 *   SENTINEL_BRIDGE_TOKEN    (required for authenticated Sentinel 2.0 Edge Agent Bridge calls)
 *   OPENAI_API_KEY           (optional BYOK key forwarded via X-OpenAI-Key header; never pass in tool args)
 *   ANTHROPIC_API_KEY        (optional BYOK key forwarded via X-Anthropic-Key header; never pass in tool args)
 *   GEMINI_API_KEY           (optional BYOK key forwarded via X-Gemini-Key header; never pass in tool args)
 *   XAI_API_KEY              (optional BYOK key forwarded via X-XAI-Key header; never pass in tool args)
 */

import readline from 'node:readline';
import crypto from 'node:crypto';

const API_URL = process.env.DEXMOND_API_URL || 'https://dexmond.com/api/v1/commerce.php';
const UNIFIED_API_URL = (process.env.DEXMOND_UNIFIED_API_URL || process.env.DEXMOND_UNIFIED_API_BASE || 'https://api.dexmond.com').replace(/\/+$/, '');
const API_KEY = process.env.DEXMOND_API_KEY || '';

const TOOLS = [
  // --- DEXMOND SHIELD ---
  {
    name: 'dexmond_dlp_scan',
    service: 'shield',
    operation: 'dlp_scan',
    description: 'Scan text for leaked API keys, private keys, JWTs, credit cards (Luhn), EU IBANs, and GDPR PII; returns risk score and redacted text (15 credits).',
    inputSchema: { type: 'object', required: ['text'], properties: { text: { type: 'string' }, include_pii: { type: 'boolean', default: true } } },
  },
  {
    name: 'dexmond_prompt_guard',
    service: 'shield',
    operation: 'prompt_guard',
    description: 'Inspect prompts or tool outputs for prompt injection, jailbreaks, system-prompt exfiltration, and invisible Unicode attacks (20 credits).',
    inputSchema: { type: 'object', required: ['text'], properties: { text: { type: 'string' } } },
  },
  {
    name: 'dexmond_mcp_audit',
    service: 'shield',
    operation: 'mcp_audit',
    description: 'Audit another MCP server tools/list JSON manifest for tool-poisoning directives, BiDi Unicode smuggling, leaked secret arguments, missing or contradictory MCP 2025-06-18 annotations, and unconstrained shell/SQL/SSRF sinks (20 credits).',
    inputSchema: {
      type: 'object',
      properties: {
        tools: { type: 'array', items: { type: 'object' }, description: 'MCP tools[] array to audit.' },
        json: { type: 'string', description: 'Optional raw JSON string containing tools[] or JSON-RPC result.tools[].' },
      },
    },
  },
  {
    name: 'dexmond_domain_audit',
    service: 'shield',
    operation: 'domain_audit',
    description: 'Run an SSRF-safe live DNS (SPF/DMARC/MX/CAA), HTTPS TLS certificate, and HTTP security header audit on a public domain (40 credits).',
    inputSchema: { type: 'object', required: ['domain'], properties: { domain: { type: 'string' } } },
  },
  {
    name: 'dexmond_artifact_inspect',
    service: 'shield',
    operation: 'artifact_inspect',
    description: 'Forensic non-executing artifact analysis: SHA-256/512, Shannon entropy, magic-byte/MIME spoofing, embedded secrets, and Ed25519 verification (30 credits).',
    inputSchema: { type: 'object', properties: { content: { type: 'string' }, base64: { type: 'string' }, declared_mime: { type: 'string' } } },
  },

  // --- CYPHERNIGHT MAX-SEC ---
  {
    name: 'dexmond_cyphernight_encrypt',
    service: 'cyphernight',
    operation: 'encrypt',
    description: 'Zero-persistence AES-256-GCM authenticated encryption envelope with random IV, PBKDF2-SHA256 KDF, and optional AAD (20 credits).',
    inputSchema: { type: 'object', required: ['plaintext', 'passphrase'], properties: { plaintext: { type: 'string' }, passphrase: { type: 'string' }, aad: { type: 'string' } } },
  },
  {
    name: 'dexmond_cyphernight_decrypt',
    service: 'cyphernight',
    operation: 'decrypt',
    description: 'Zero-persistence AES-256-GCM envelope decryption with strict authentication tag verification (20 credits).',
    inputSchema: { type: 'object', required: ['envelope', 'passphrase'], properties: { envelope: { type: 'object' }, passphrase: { type: 'string' }, aad: { type: 'string' } } },
  },
  {
    name: 'dexmond_cyphernight_sign',
    service: 'cyphernight',
    operation: 'sign',
    description: 'Generate detached Ed25519 cryptographic signature over a payload (15 credits).',
    inputSchema: { type: 'object', required: ['message'], properties: { message: { type: 'string' }, secret_key_base64: { type: 'string' } } },
  },
  {
    name: 'dexmond_cyphernight_archive_inspect',
    service: 'cyphernight',
    operation: 'archive_inspect',
    description: 'Pure-memory ZIP/GZIP/TAR forensic inspection detecting zip-bombs, zip-slip traversal, and nested executables (35 credits).',
    inputSchema: { type: 'object', required: ['content_base64'], properties: { content_base64: { type: 'string' } } },
  },
  {
    name: 'dexmond_cyphernight_stego_detect',
    service: 'cyphernight',
    operation: 'stego_detect',
    description: 'Detect steganography anomalies, trailing EOF payloads, and metadata secrets in PNG/JPEG/BMP images (35 credits).',
    inputSchema: { type: 'object', required: ['content_base64'], properties: { content_base64: { type: 'string' } } },
  },

  // --- DEXMOND MIE & ANDROID PROLAB ---
  {
    name: 'dexmond_mie_scan_static',
    service: 'mie',
    operation: 'scan_static',
    description: 'DEXMOND MIE V1.0 static malware inspection (hashing, entropy, EICAR, PE/ELF/script YARA heuristics, false-alarm suppression) (45 credits).',
    inputSchema: { type: 'object', properties: { text: { type: 'string' }, content_base64: { type: 'string' }, filename: { type: 'string' } } },
  },
  {
    name: 'dexmond_mie_hash_reputation',
    service: 'mie',
    operation: 'hash_reputation',
    description: 'Check MD5, SHA-1, or SHA-256 hash against Dexmond MIE reputation indicators (15 credits).',
    inputSchema: { type: 'object', required: ['hash'], properties: { hash: { type: 'string' } } },
  },
  {
    name: 'dexmond_prolab_apk_inspect',
    service: 'prolab',
    operation: 'apk_inspect',
    description: 'Android ProLab pure-memory static APK/AAB security audit: DEX count, ABIs, signing, dangerous permissions, trackers, and secrets (60 credits).',
    inputSchema: { type: 'object', required: ['content_base64'], properties: { content_base64: { type: 'string' } } },
  },

  // --- ENTERPRISE, AEROSPACE, COMPLIANCE & FIREWALL ---
  {
    name: 'dexmond_sqlalpha_audit',
    service: 'sqlalpha',
    operation: 'audit',
    description: 'Audit SQL queries and PostgreSQL DDL for SQL injection sinks, missing RLS/FORCE RLS, unguarded writes, and leaked credentials (35 credits).',
    inputSchema: { type: 'object', required: ['sql'], properties: { sql: { type: 'string' } } },
  },
  {
    name: 'dexmond_elysium_decay_forecast',
    service: 'elysium',
    operation: 'decay_forecast',
    description: 'Project Elysium WGS84 MKS LEO orbital decay lifetime & annual station-keeping Delta-V forecast (30 credits).',
    inputSchema: { type: 'object', properties: { altitude_km: { type: 'number' }, inclination_deg: { type: 'number' }, mass_kg: { type: 'number' }, area_m2: { type: 'number' }, cd: { type: 'number' }, f107: { type: 'number' }, ap: { type: 'number' }, tle_line2: { type: 'string' } } },
  },
  {
    name: 'dexmond_law_gdpr_screen',
    service: 'law',
    operation: 'gdpr_screen',
    description: 'Automated EU GDPR, Irish Consumer Rights Act 2022, and EU AI Act Art. 50 compliance gap screening (informational only; 60 credits).',
    inputSchema: { type: 'object', required: ['text'], properties: { text: { type: 'string' } } },
  },
  {
    name: 'dexmond_sentinel_policy_compile',
    service: 'sentinel',
    operation: 'policy_compile',
    description: 'Compile zero-trust network intent into validated UFW, nftables, and Cloudflare WAF rules with exposure warnings (35 credits).',
    inputSchema: { type: 'object', required: ['rules'], properties: { default_inbound: { type: 'string' }, rules: { type: 'array', items: { type: 'object' } }, waf_block_countries: { type: 'array', items: { type: 'string' } } } },
  },

  // --- QUANT & PROBABILITY (STRICTLY ANALYSIS ONLY) ---
  {
    name: 'dexmond_intellidex_analyze',
    service: 'intellidex',
    operation: 'analyze',
    description: 'ANALYSIS ONLY: Read-only quantitative market series analytics (volatility, Sharpe, drawdown, RSI, regime). Zero execution; not financial advice (40 credits).',
    inputSchema: { type: 'object', required: ['prices'], properties: { symbol: { type: 'string' }, prices: { type: 'array', items: { type: 'number' } }, periods_per_year: { type: 'integer' }, risk_free_rate: { type: 'number' } } },
  },

  // --- ORBITAL INTEL, GLOBAL RISK & ZERO-LEAK AI ---
  {
    name: 'dexmond_orbital_intel',
    service: 'intel',
    operation: 'orbital',
    description: 'Query live satellite TLE orbital elements and NOAA space weather telemetry (15 credits/unit).',
    inputSchema: { type: 'object', properties: { constellation: { type: 'string', enum: ['all', 'tracked', 'iridium-next', 'named'] }, search: { type: 'string' }, limit: { type: 'integer' } } },
  },
  {
    name: 'dexmond_global_risk',
    service: 'intel',
    operation: 'global_risk',
    description: 'Query live CISA KEV cyber threats, geo-filtered GDACS hazards, NVD, ocean, and macro indicators (20 credits/unit).',
    inputSchema: { type: 'object', properties: { categories: { type: 'array', items: { type: 'string' } }, search: { type: 'string' }, lat: { type: 'number' }, lon: { type: 'number' }, radius_km: { type: 'number' }, limit: { type: 'integer' } } },
  },
  {
    name: 'dexmond_shielded_ai',
    service: 'ai',
    operation: 'shielded_complete',
    description: 'Zero-Leak Sovereign AI completion: Prompt Guard + DLP secret/PII redaction before upstream LLM inference (60 credits).',
    inputSchema: { type: 'object', required: ['prompt'], properties: { prompt: { type: 'string' }, system: { type: 'string' }, rehydrate_pii: { type: 'boolean' } } },
  },
  {
    name: 'dexmond_security_review',
    service: 'ai',
    operation: 'security_review',
    description: 'Zero-trust 17-CWE static + AI code & config security audit detecting SSRF, Path Traversal, SQLi, XSS, Pickle/YAML deser, shell=True, JWT bypass, LLM01, and hardcoded secrets (100 credits).',
    inputSchema: { type: 'object', required: ['code'], properties: { code: { type: 'string' }, language: { type: 'string' }, deep_ai_analysis: { type: 'boolean' } } },
  },
  {
    name: 'dexmond_discover_modules',
    service: 'modules',
    operation: 'discover',
    publicDiscovery: true,
    description: 'Discover all verified Dexmond operational environments (Sentinel, Android ProLab, Shield, MIE, SQL-Alpha, CypherNight, Law, etc.), versions, pricing, and read_only vs. mutating safety classifications (free, no key required).',
    inputSchema: {
      type: 'object',
      properties: {
        module: { type: 'string', description: 'Optional module_id filter (e.g. sentinel, prolab, shield)' },
        category: { type: 'string', description: 'Optional category filter (e.g. cybersecurity, device_operations)' },
        access_class: { type: 'string', description: 'Optional access class filter (read_only, state_mutating, authorized_target_required, async_isolated_sandbox)' },
      },
    },
  },

  // --- UNIFIED API v1.4 (AUTODRONE SAFETY & MODEL-AGNOSTIC TOOL DISCOVERY) ---
  {
    name: 'dexmond_pilot_release_verify',
    service: 'autodrone',
    operation: 'pilot_release_verify',
    unifiedServiceId: 'B-12',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Verify AUTODRONE pilot release manifests against the Gate 7 simulation-only refusal invariant (refuses real_aircraft unless certified_flight), SHA-256 artifact digests, and tamper-evident hash-chained telemetry logs (Unified API B-12, 2 credits, read-only).',
    inputSchema: {
      type: 'object',
      required: ['manifest'],
      properties: {
        manifest: { type: 'object', description: 'Pilot release manifest ({ pilot_name, version, stage, artifact_sha256 })' },
        target_environment: { type: 'string', enum: ['simulation', 'bench', 'real_aircraft'], description: 'Target environment (default: simulation)' },
        artifact_b64: { type: 'string', description: 'Optional base64-encoded artifact bytes to verify against manifest.artifact_sha256' },
        telemetry_chain: { type: 'array', items: { type: 'object' }, description: 'Optional hash-chained telemetry log records' },
      },
    },
  },
  {
    name: 'dexmond_drone_mission_validate',
    service: 'autodrone',
    operation: 'drone_mission_validate',
    unifiedServiceId: 'I-05',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Audit 3D drone waypoint missions against 2D geofence polygons, spherical obstacle clearances, altitude/speed envelopes, battery RTH energy reserves, and required failsafes (Unified API I-05, 15 credits, simulation-only read-only).',
    inputSchema: {
      type: 'object',
      required: ['waypoints'],
      properties: {
        waypoints: { type: 'array', items: { type: 'object' }, description: 'Array of 3D mission waypoints ({ x, y, z })' },
        geofence: { type: 'array', items: { type: 'object' }, description: 'Optional 2D geofence polygon vertices ({ x, y })' },
        obstacles: { type: 'array', items: { type: 'object' }, description: 'Optional spherical obstacles ({ x, y, z, radius_m })' },
        envelope: { type: 'object', description: 'Optional flight envelope limits (min_altitude_m, max_altitude_m, max_speed_mps)' },
        battery: { type: 'object', description: 'Optional battery & Return-To-Home (RTH) energy parameters' },
        failsafes: { type: 'object', description: 'Optional failsafe configuration (rth, geofence_breach, link_loss, low_battery)' },
      },
    },
  },
  {
    name: 'dexmond_drone_route_plan',
    service: 'autodrone',
    operation: 'drone_route_plan',
    unifiedServiceId: 'I-06',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Plan bounded 3D A* obstacle-avoidance drone waypoints with collinear path simplification (Unified API I-06, 20 credits, simulation-only read-only). Output waypoints pipe directly into dexmond_drone_mission_validate.',
    inputSchema: {
      type: 'object',
      required: ['start', 'goal'],
      properties: {
        start: { type: 'object', description: 'Start 3D coordinate ({ x, y, z })' },
        goal: { type: 'object', description: 'Goal 3D coordinate ({ x, y, z })' },
        obstacles: { type: 'array', items: { type: 'object' }, description: 'Optional spherical obstacles ({ x, y, z, radius_m })' },
        bounds: { type: 'object', description: 'Optional 3D bounding box ({ min_x, max_x, min_y, max_y, min_z, max_z })' },
        resolution_m: { type: 'number', description: 'Grid resolution in meters (0.5 to 50, default 2.0)' },
        clearance_m: { type: 'number', description: 'Obstacle safety clearance margin in meters (default 1.5)' },
      },
    },
  },
  {
    name: 'dexmond_unified_tools_discover',
    service: 'unified',
    operation: 'tools_discover',
    unifiedToolsDiscovery: true,
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Discover model-agnostic Dexmond Unified API v1.4 tool schemas across all 43 commercial services in OpenAI, Claude, Gemini, or MCP format (GET /v1/tools, free, no API key required).',
    inputSchema: {
      type: 'object',
      properties: {
        format: { type: 'string', enum: ['openai', 'claude', 'gemini', 'mcp'], default: 'mcp', description: 'Target tool schema format: openai, claude, gemini, or mcp' },
        module: { type: 'string', description: 'Optional module_id filter (e.g. sentinel, android-prolab, autodrone-rta)' },
        tier: { type: 'string', enum: ['basic', 'intermediate', 'enterprise'], description: 'Optional service tier filter' },
      },
    },
  },
  {
    name: 'dexmond_sentinel_dpi_inspect',
    service: 'sentinel',
    operation: 'dpi_inspect',
    unifiedServiceId: 'B-05',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Deep Packet Inspection & payload threat analyzer: TLS SNI/weak-cipher check, HTTP SQLi/XSS IPS signatures, SSH-1 detection, and tracker blocklist scoring (Unified API B-05, read-only).',
    inputSchema: {
      type: 'object',
      properties: {
        protocol: { type: 'string', enum: ['tls', 'http', 'ssh', 'dns'], description: 'Protocol layer to inspect' },
        payload: { type: 'string', description: 'Hex/text payload or request snippet' },
        sni: { type: 'string', description: 'Optional TLS SNI hostname' },
        cipher_suite: { type: 'string', description: 'Optional TLS cipher suite identifier' },
      },
    },
  },
  {
    name: 'dexmond_repo_audit_sbom',
    service: 'devsecops',
    operation: 'repo_audit',
    unifiedServiceId: 'I-02',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Zero-secret-echo repository security audit, SBOM generation, and dependency CVE detection across submitted manifest/source files (Unified API I-02, read-only).',
    inputSchema: {
      type: 'object',
      required: ['files'],
      properties: {
        files: { type: 'array', items: { type: 'object' }, description: 'Array of { path, content } objects to audit without echoing raw secret values' },
      },
    },
  },
  {
    name: 'dexmond_code_lod_compile',
    service: 'devsecops',
    operation: 'lod_compile',
    unifiedServiceId: 'I-04',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Compile a cross-file dependency graph and Level-of-Detail (LOD-0 focal file + summarized neighbors) context bundle within a strict LLM token budget (Unified API I-04, read-only).',
    inputSchema: {
      type: 'object',
      required: ['files', 'focal_file'],
      properties: {
        files: { type: 'array', items: { type: 'object' }, description: 'Repository files ({ path, content })' },
        focal_file: { type: 'string', description: 'Primary file path rendered at full LOD-0 detail' },
        token_budget: { type: 'integer', description: 'Maximum output token budget' },
      },
    },
  },
  {
    name: 'dexmond_stealthdrive_vault',
    service: 'stealthdrive',
    operation: 'vault',
    unifiedServiceId: 'B-04',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    description: 'Stateless plausible-deniability StealthDrive encrypted vault creation (primary + decoy volume) and verified passphrase unlock (Unified API B-04, zero server persistence).',
    inputSchema: {
      type: 'object',
      required: ['action'],
      properties: {
        action: { type: 'string', enum: ['create', 'unlock'], description: 'Vault operation: create or unlock' },
        primary_passphrase: { type: 'string', description: 'Primary volume passphrase' },
        decoy_passphrase: { type: 'string', description: 'Optional plausible-deniability decoy passphrase' },
        primary_payload: { type: 'string', description: 'Primary secret payload (for create)' },
        decoy_payload: { type: 'string', description: 'Decoy payload (for create)' },
        vault_blob: { type: 'string', description: 'Encrypted vault blob (for unlock)' },
        passphrase: { type: 'string', description: 'Passphrase to unlock vault_blob' },
      },
    },
  },
  {
    name: 'dexmond_attack_path_remediate',
    service: 'security',
    operation: 'attack_path_remediate',
    unifiedServiceId: 'E-04',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Exact Branch-and-Bound pre-flight attack-path minimum-cut remediation solver with hybrid Post-Quantum ML-DSA-65 proof receipt (Unified API E-04, Enterprise, read-only).',
    inputSchema: {
      type: 'object',
      required: ['nodes', 'edges', 'entry_nodes', 'crown_jewels'],
      properties: {
        nodes: { type: 'array', items: { type: 'object' }, description: 'Asset/identity graph nodes' },
        edges: { type: 'array', items: { type: 'object' }, description: 'Directed attack edges with remediation cost' },
        entry_nodes: { type: 'array', items: { type: 'string' }, description: 'External attacker entry node IDs' },
        crown_jewels: { type: 'array', items: { type: 'string' }, description: 'Target high-value node IDs to isolate' },
        budget: { type: 'number', description: 'Optional maximum remediation cost budget' },
      },
    },
  },

  // --- UNIFIED API v1.4 CANONICAL CATALOG SYNC (ALL 44 LIVE api.dexmond.com/mcp TOOLS) ---
  {
    "name": "dexmond_pq_crypto",
    "service": "unified",
    "operation": "pq_crypto",
    "unifiedServiceId": "B-02",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": false
    },
    "description": "[B-02 | 2 cr | min_plan=starter] Post-Quantum & Classic Cryptography Utility (CypherNight): Native Node 24 OpenSSL FIPS-203/204 cryptography: hybrid X25519+ML-KEM-768+AES-256-GCM encryption, Ed25519+ML-DSA-65 hybrid & standalone sign/verify, SHA-256/SHA-512/BLAKE2b512 digests, and bounded deterministic canonical JSON hashing.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "operation": {
          "type": "string",
          "enum": [
            "keygen_kem",
            "keygen_sign",
            "encrypt_hybrid",
            "decrypt_hybrid",
            "sign_hybrid",
            "verify_hybrid",
            "sign_mldsa65",
            "verify_mldsa65",
            "sign_ed25519",
            "verify_ed25519",
            "digest",
            "canonical_hash"
          ]
        }
      },
      "required": [
        "operation"
      ],
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_archive_policy",
    "service": "unified",
    "operation": "archive_policy",
    "unifiedServiceId": "B-03",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": false
    },
    "description": "[B-03 | 1 cr | min_plan=starter] Archive Safety & Zip-Bomb Policy Inspector (CypherNight): In-memory ZIP Central Directory and 7z listing inspector detecting zip-bombs (>100:1 / >512 MiB), path traversal, symlinks, and encrypted entries with zero disk extraction.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "archive_b64": {
          "type": "string"
        },
        "listing_text": {
          "type": "string"
        }
      },
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_stealth_vault",
    "service": "unified",
    "operation": "stealth_vault",
    "unifiedServiceId": "B-04",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": false
    },
    "description": "[B-04 | 2 cr | min_plan=starter] Headless Encrypted Portable Vault Generator (StealthDrive): Creates and unlocks portable scrypt(N=32768)+AES-256-GCM SDV1 encrypted vault blobs with optional plausible-deniability decoy containers.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "operation": {
          "type": "string",
          "enum": [
            "create",
            "unlock"
          ]
        },
        "passphrase": {
          "type": "string"
        }
      },
      "required": [
        "operation",
        "passphrase"
      ],
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_sentinel_dpi",
    "service": "unified",
    "operation": "sentinel_dpi",
    "unifiedServiceId": "B-05",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": false
    },
    "description": "[B-05 | 1 cr | min_plan=starter] Packet/Protocol DPI, IPS, WebFilter & Heuristic Flow Scorer (Sentinel): Stateless TLS/HTTP/HTTP2/QUIC/DNS/SSH/SMTP inspection, IPS signature matching, tracker/custom domain filtering, and deterministic 6-term heuristic flow anomaly scoring.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "packets_b64": {
          "type": "string"
        },
        "domains": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "flows": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "custom_blocklist": {
          "type": "string"
        }
      },
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_sql_gate",
    "service": "unified",
    "operation": "sql_gate",
    "unifiedServiceId": "B-06",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": false
    },
    "description": "[B-06 | 1 cr | min_plan=starter] SQL Safety Gate & Read-Only Query Validator: Deterministic SQL safety classifier enforcing strict read-only single-statement execution and blocking DML/DDL/stacked/file-access bypasses.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "sql": {
          "type": "string",
          "maxLength": 65536,
          "pattern": "^\\s*(?:SELECT|WITH|EXPLAIN|SHOW|DESCRIBE)\\b[\\s\\S]{0,65500}$",
          "description": "Read-only SQL statement text to inspect (validated statically; never executed against any database)."
        },
        "dialect": {
          "type": "string",
          "enum": [
            "postgres",
            "sqlite",
            "mysql",
            "mssql"
          ]
        },
        "policy": {
          "type": "string"
        }
      },
      "required": [
        "sql"
      ],
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_compliance_gate",
    "service": "unified",
    "operation": "compliance_gate",
    "unifiedServiceId": "B-10",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": false
    },
    "description": "[B-10 | 1 cr | min_plan=starter] Sovereign Content Compliance & EU ePrivacy Claim Gate: Validates outbound drafts against banned unverified engineering claims and blocks 49 EU/PECR consumer freemail domains with a SHA-256 audit manifest.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "text": {
          "type": "string"
        },
        "recipients": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "custom_banned_terms": {
          "type": "string"
        }
      },
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_local_llm",
    "service": "unified",
    "operation": "local_llm",
    "unifiedServiceId": "B-11",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": false
    },
    "description": "[B-11 | 3 cr | min_plan=starter] Zero-Leak Local Cluster AI Inference (OpenAI-Compatible): OpenAI-compatible chat completion routed to Dexmond local inference cluster with automatic DataGuardian 11-class DLP pre-redaction, bounded per-tier token ceilings, and optional ML-DSA-65 proof receipt. Also exposed at POST /v1/chat/completions and GET /v1/models.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "messages": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "prompt": {
          "type": "string"
        },
        "model": {
          "type": "string",
          "enum": [
            "dexmond-fast",
            "dexmond-mini",
            "dexmond-qwen-7b",
            "dexmond-sec-8b",
            "dexmond-glm-flash"
          ]
        },
        "max_tokens": {
          "type": "integer"
        },
        "temperature": {
          "type": "number"
        },
        "dexmond_dlp": {
          "type": "string"
        },
        "response_format": {
          "type": "string"
        },
        "stop": {
          "type": "string"
        }
      },
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_android_apk_inspect",
    "service": "unified",
    "operation": "android_apk_inspect",
    "unifiedServiceId": "B-13",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": false
    },
    "description": "[B-13 | 5 cr | min_plan=starter] Android ProLab Static APK Security Inspector: Pure-memory static Android APK security audit (zero disk extraction): validates ZIP integrity/zip-slip/zip-bomb bounds, inventories DEX files and native ABIs, checks v1/v2+ signing, inspects AndroidManifest.xml dangerous permissions and debuggable/cleartext flags, and runs DataGuardian DLP secret scanning on embedded assets.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "apk_b64": {
          "type": "string"
        },
        "filename": {
          "type": "string"
        }
      },
      "required": [
        "apk_b64"
      ],
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_mie_scan",
    "service": "unified",
    "operation": "mie_scan",
    "unifiedServiceId": "I-01",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": false
    },
    "description": "[I-01 | 15 cr | min_plan=starter] Local MIE Daemon Malware Inspection (MIE Engine): Zero-trust local MIE daemon malware inspection over bounded inline content (<=5 MiB, utf8/base64, 0700 ephemeral sandbox, zero host paths) returning verdict, hashes, YARA/reputation findings, and optional ML-DSA-65 proof receipt.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "content": {
          "type": "string"
        },
        "file_b64": {
          "type": "string"
        },
        "content_b64": {
          "type": "string"
        },
        "filename": {
          "type": "string"
        },
        "encoding": {
          "type": "string"
        }
      },
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_repo_audit",
    "service": "unified",
    "operation": "repo_audit",
    "unifiedServiceId": "I-02",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": false
    },
    "description": "[I-02 | 20 cr | min_plan=starter] Repo Secret & Lockfile Vulnerability Audit (Sentinel Audit): Scans bounded repo bundles (<=200 files, <=5 MiB) for leaked secrets (fingerprint-only, never echoes secrets), extracts SBOMs, and flags vulnerable/unpinned dependencies.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "files": {
          "type": "array",
          "items": {
            "type": "object"
          }
        }
      },
      "required": [
        "files"
      ],
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_xmod_synthesize",
    "service": "unified",
    "operation": "xmod_synthesize",
    "unifiedServiceId": "I-03",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": true
    },
    "description": "[I-03 | 15 cr | min_plan=starter] Multi-Model Verified Synthesis (XMOD Synthesize): Simultaneous 2-to-6 frontier model synthesis with agreement scoring and optional JSON Schema enforcement (BYOK).",
    "inputSchema": {
      "type": "object",
      "properties": {
        "prompt": {
          "type": "string"
        },
        "providers": {
          "type": "string"
        },
        "mode": {
          "type": "string"
        },
        "schema": {
          "type": "object"
        },
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        }
      },
      "required": [
        "prompt"
      ],
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_lod_compile",
    "service": "unified",
    "operation": "lod_compile",
    "unifiedServiceId": "I-04",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": false
    },
    "description": "[I-04 | 15 cr | min_plan=pro] Bounded Codebase Graph & LOD Context Compiler (DEX-IDE): Read-only in-memory symbol extraction, cross-file import graph (<=250 nodes), and token-budgeted Level-of-Detail (LOD 0/1/2) context compilation.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "files": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "focal_paths": {
          "type": "string"
        },
        "token_budget": {
          "type": "integer"
        }
      },
      "required": [
        "files"
      ],
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_media_render",
    "service": "unified",
    "operation": "media_render",
    "unifiedServiceId": "I-09",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": false
    },
    "description": "[I-09 | 25 cr | min_plan=pro] Dexmond Media Studio — Deterministic Storyboard, Caption & BYOK Video Render Pipeline: Clean-room commercial video generation pipeline (zero internal agent coupling): deterministic storyboard validation & DLP pre-scan, SRT/WebVTT captioning, HyperFrames HTML composition, shell-free FFmpeg argv plan, optional Plane 2 render dispatch, and BYOK generative video clip submission (X-Upstream-Api-Key).",
    "inputSchema": {
      "type": "object",
      "properties": {
        "operation": {
          "type": "string",
          "enum": [
            "compile_storyboard",
            "dispatch_render",
            "generate_clip"
          ]
        },
        "scenes": {
          "type": "string"
        },
        "aspect_ratio": {
          "type": "string"
        },
        "resolution": {
          "type": "string"
        },
        "fps": {
          "type": "string"
        },
        "captions": {
          "type": "string"
        },
        "dlp_mode": {
          "type": "string"
        },
        "provider": {
          "type": "string"
        },
        "model": {
          "type": "string"
        },
        "prompt": {
          "type": "string"
        },
        "image_url": {
          "type": "string"
        }
      },
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_spacexsi_text",
    "service": "unified",
    "operation": "spacexsi_text",
    "unifiedServiceId": "I-11",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-11 | 10 cr | min_plan=pro] SpaceXSI Text and Tools (BYOK Responses): One bring-your-own-key call to the SpaceX Super Intelligence Responses API (grok-4.7 by default). Web search runs on SpaceXSI servers. Function calls are returned and not executed. store is always false. Requires transfer_consent including grok. The SpaceXSI token bill is on the customer key.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "prompt": {
          "type": "string"
        },
        "input": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "system": {
          "type": "string"
        },
        "model": {
          "type": "string",
          "enum": [
            "grok-4.7",
            "grok-4.6",
            "grok-4.5",
            "grok-4.3",
            "grok-4.20-multi-agent-0309",
            "grok-4.20-0309-reasoning",
            "grok-4.20-0309-non-reasoning"
          ]
        },
        "web_search": {
          "description": "true, or {allowed_domains|excluded_domains, user_location, enable_image_understanding, enable_image_search}. Unknown keys are rejected."
        },
        "functions": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "tool_choice": {
          "type": "string"
        },
        "parallel_tool_calls": {
          "type": "boolean"
        }
      },
      "required": [
        "transfer_consent"
      ],
      "additionalProperties": true
    },
    "byokEnv": "XAI_API_KEY",
    "byokHeader": "X-XAI-Key"
  },
  {
    "name": "dexmond_spacexsi_x_search",
    "service": "unified",
    "operation": "spacexsi_x_search",
    "unifiedServiceId": "I-12",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-12 | 10 cr | min_plan=pro] SpaceXSI X Search (BYOK): One BYOK Responses call with the x_search tool. Handles, date range, and image or video understanding are allowlisted. Posts and profiles are fetched on SpaceXSI and billed on the customer key. store is always false.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "prompt": {
          "type": "string"
        },
        "input": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "system": {
          "type": "string"
        },
        "model": {
          "type": "string"
        },
        "x_search": {
          "description": "Documented object or scalar. Unknown keys are rejected by the service."
        },
        "reasoning": {
          "description": "Documented object or scalar. Unknown keys are rejected by the service."
        },
        "max_turns": {
          "type": "integer"
        }
      },
      "required": [
        "transfer_consent"
      ],
      "additionalProperties": true
    },
    "byokEnv": "XAI_API_KEY",
    "byokHeader": "X-XAI-Key"
  },
  {
    "name": "dexmond_spacexsi_image",
    "service": "unified",
    "operation": "spacexsi_image",
    "unifiedServiceId": "I-13",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-13 | 8 cr | min_plan=pro] SpaceXSI Image Generation and Edit (BYOK): Direct Imagine image API. Default model grok-imagine-image-2.0. Generate or edit one https image. deferred returns a request_id; operation status reads it and does not claim done until SpaceXSI does. The per-image bill is on the customer key.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "operation": {
          "type": "string",
          "enum": [
            "generate",
            "edit",
            "status"
          ]
        },
        "prompt": {
          "type": "string"
        },
        "model": {
          "type": "string",
          "enum": [
            "grok-imagine-image-2.0",
            "grok-imagine-image"
          ]
        },
        "n": {
          "type": "integer"
        },
        "aspect_ratio": {
          "type": "string"
        },
        "resolution": {
          "type": "string"
        },
        "quality": {
          "type": "string"
        },
        "response_format": {
          "type": "string"
        },
        "deferred": {
          "type": "boolean"
        },
        "image": {
          "description": "Documented object or scalar. Unknown keys are rejected by the service."
        },
        "upstream_request_id": {
          "type": "string"
        }
      },
      "required": [
        "transfer_consent"
      ],
      "additionalProperties": true
    },
    "byokEnv": "XAI_API_KEY",
    "byokHeader": "X-XAI-Key"
  },
  {
    "name": "dexmond_spacexsi_video",
    "service": "unified",
    "operation": "spacexsi_video",
    "unifiedServiceId": "I-14",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-14 | 12 cr | min_plan=pro] SpaceXSI Video Generation (BYOK): Direct Imagine video API. start, edit, and extend return an upstream request_id with completed false. operation status is the only call that can return a video URL, and only when SpaceXSI status is done. Default start model is grok-imagine-video-1.5. I-09 generate_clip is unchanged.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "operation": {
          "type": "string",
          "enum": [
            "start",
            "status",
            "edit",
            "extend"
          ]
        },
        "prompt": {
          "type": "string"
        },
        "model": {
          "type": "string",
          "enum": [
            "grok-imagine-video-1.5",
            "grok-imagine-video-1.5-lite",
            "grok-imagine-video"
          ]
        },
        "duration": {
          "type": "integer"
        },
        "aspect_ratio": {
          "type": "string"
        },
        "resolution": {
          "type": "string"
        },
        "image": {
          "description": "Documented object or scalar. Unknown keys are rejected by the service."
        },
        "reference_images": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "reference_audios": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "generate_audio": {
          "type": "boolean"
        },
        "last_frame": {
          "description": "Documented object or scalar. Unknown keys are rejected by the service."
        },
        "keyframes": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "video": {
          "type": "string"
        },
        "upstream_request_id": {
          "type": "string"
        }
      },
      "required": [
        "transfer_consent"
      ],
      "additionalProperties": true
    },
    "byokEnv": "XAI_API_KEY",
    "byokHeader": "X-XAI-Key"
  },
  {
    "name": "dexmond_spacexsi_stt",
    "service": "unified",
    "operation": "spacexsi_stt",
    "unifiedServiceId": "I-15",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-15 | 6 cr | min_plan=pro] SpaceXSI Speech to Text (BYOK): Batch POST /v1/stt. Send a public https audio URL or audio_base64 up to 4 MB. Streaming audio is I-18 and is not sent through this JSON call.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "url": {
          "type": "string"
        },
        "audio_base64": {
          "type": "string"
        },
        "language": {
          "type": "string"
        },
        "format": {
          "type": "string"
        },
        "model": {
          "type": "string",
          "enum": [
            "grok-voice-transcribe-2.0"
          ]
        }
      },
      "required": [
        "transfer_consent"
      ],
      "additionalProperties": true
    },
    "byokEnv": "XAI_API_KEY",
    "byokHeader": "X-XAI-Key"
  },
  {
    "name": "dexmond_spacexsi_tts",
    "service": "unified",
    "operation": "spacexsi_tts",
    "unifiedServiceId": "I-16",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-16 | 6 cr | min_plan=pro] SpaceXSI Text to Speech (BYOK): POST /v1/tts for up to 8000 characters, or operation list_voices. Audio comes back as base64. The character bill is on the customer key. Voice cloning is not proxied.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "operation": {
          "type": "string",
          "enum": [
            "speak",
            "list_voices"
          ]
        },
        "text": {
          "type": "string"
        },
        "voice_id": {
          "type": "string"
        },
        "language": {
          "type": "string"
        },
        "speed": {
          "type": "number"
        },
        "output_format": {
          "description": "Documented object or scalar. Unknown keys are rejected by the service."
        },
        "with_timestamps": {
          "type": "boolean"
        }
      },
      "required": [
        "transfer_consent"
      ],
      "additionalProperties": true
    },
    "byokEnv": "XAI_API_KEY",
    "byokHeader": "X-XAI-Key"
  },
  {
    "name": "dexmond_spacexsi_realtime",
    "service": "unified",
    "operation": "spacexsi_realtime",
    "unifiedServiceId": "I-17",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-17 | 4 cr | min_plan=pro] SpaceXSI Realtime Voice Session (BYOK): Mints a short-lived client secret for wss://api.x.ai/v1/realtime. The browser connects to SpaceXSI with that secret. Dexmond does not proxy the audio. completed stays false because the call has not started. Speech-to-speech and realtime voice are this same socket.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "expires_seconds": {
          "type": "integer"
        },
        "model": {
          "type": "string",
          "enum": [
            "grok-voice-latest",
            "grok-voice-3.0"
          ]
        },
        "voice": {
          "type": "string"
        },
        "instructions": {
          "type": "string"
        },
        "turn_detection": {
          "type": "string"
        }
      },
      "required": [
        "transfer_consent"
      ],
      "additionalProperties": true
    },
    "byokEnv": "XAI_API_KEY",
    "byokHeader": "X-XAI-Key"
  },
  {
    "name": "dexmond_spacexsi_stt_stream",
    "service": "unified",
    "operation": "spacexsi_stt_stream",
    "unifiedServiceId": "I-18",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-18 | 2 cr | min_plan=pro] SpaceXSI Streaming Speech to Text Session (BYOK): Validates the customer key and returns the official streaming STT websocket URL and query. The account key is not returned. The customer server opens the socket. Browser streaming is not offered because the official socket requires that key.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "model": {
          "type": "string",
          "enum": [
            "grok-voice-transcribe-2.0"
          ]
        },
        "encoding": {
          "type": "string"
        },
        "sample_rate": {
          "type": "integer"
        },
        "language": {
          "type": "string"
        }
      },
      "required": [
        "transfer_consent"
      ],
      "additionalProperties": true
    },
    "byokEnv": "XAI_API_KEY",
    "byokHeader": "X-XAI-Key"
  },
  {
    "name": "dexmond_spacexsi_code",
    "service": "unified",
    "operation": "spacexsi_code",
    "unifiedServiceId": "I-19",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-19 | 10 cr | min_plan=pro] SpaceXSI Code Execution (BYOK): One BYOK Responses call with the code_interpreter tool. Python runs in the SpaceXSI sandbox. Dexmond does not run it. A host timeout refunds Dexmond credits and is not a successful execution. There is no official deferred job id for this tool.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "prompt": {
          "type": "string"
        },
        "input": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "system": {
          "type": "string"
        },
        "model": {
          "type": "string"
        },
        "reasoning": {
          "description": "Documented object or scalar. Unknown keys are rejected by the service."
        },
        "max_turns": {
          "type": "integer"
        }
      },
      "required": [
        "transfer_consent"
      ],
      "additionalProperties": true
    },
    "byokEnv": "XAI_API_KEY",
    "byokHeader": "X-XAI-Key"
  },
  {
    "name": "dexmond_spacexsi_collections",
    "service": "unified",
    "operation": "spacexsi_collections",
    "unifiedServiceId": "I-20",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-20 | 10 cr | min_plan=pro] SpaceXSI Collections Search (BYOK): One BYOK Responses call with file_search against collection ids the customer already created. This service does not upload documents.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "file_search": {
          "description": "Documented object or scalar. Unknown keys are rejected by the service."
        },
        "prompt": {
          "type": "string"
        },
        "input": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "system": {
          "type": "string"
        },
        "model": {
          "type": "string"
        },
        "reasoning": {
          "description": "Documented object or scalar. Unknown keys are rejected by the service."
        },
        "max_turns": {
          "type": "integer"
        }
      },
      "required": [
        "transfer_consent",
        "file_search"
      ],
      "additionalProperties": true
    },
    "byokEnv": "XAI_API_KEY",
    "byokHeader": "X-XAI-Key"
  },
  {
    "name": "dexmond_openai_responses",
    "service": "unified",
    "operation": "openai_responses",
    "unifiedServiceId": "I-21",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-21 | 10 cr | min_plan=pro] OpenAI Responses API — Text, Reasoning, Multimodal & Built-In Tools: First-class OpenAI Responses API adapter supporting text, reasoning (gpt-6.3-astra/gpt-6.2-sol/gpt-6.1-terra/gpt-6-luna/gpt-5.6-terra/gpt-5.5/gpt-5.4/o4-mini), structured JSON Schema outputs, multimodal image/audio inputs, SSE streaming (/v1/openai/responses), background async jobs, and built-in tools (web_search, file_search, code_interpreter, remote mcp, image_generation, approval-gated computer_use_preview, function calling). Default store:false with DataGuardian DLP and OWASP LLM01 pre-gate.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "operation": {
          "type": "string",
          "enum": [
            "create",
            "get",
            "cancel",
            "delete"
          ]
        },
        "response_id": {
          "type": "string"
        },
        "prompt": {
          "type": "string"
        },
        "input": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "instructions": {
          "type": "string"
        },
        "system": {
          "type": "string"
        },
        "model": {
          "type": "string",
          "enum": [
            "gpt-6.3-astra",
            "gpt-6.2-sol",
            "gpt-6.1-terra",
            "gpt-6-luna",
            "gpt-5.6-terra",
            "gpt-5.5",
            "gpt-5.4",
            "gpt-5.4-mini",
            "gpt-5.4-nano",
            "o4-mini",
            "o3-mini"
          ]
        },
        "reasoning": {
          "description": "Documented object or scalar. Unknown keys are rejected by the service."
        },
        "text": {
          "type": "string"
        },
        "response_format": {
          "type": "string"
        },
        "tools": {
          "type": "string"
        },
        "web_search": {
          "description": "true, or {allowed_domains|excluded_domains, user_location, enable_image_understanding, enable_image_search}. Unknown keys are rejected."
        },
        "file_search": {
          "description": "Documented object or scalar. Unknown keys are rejected by the service."
        },
        "code_interpreter": {
          "type": "string"
        },
        "functions": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "tool_choice": {
          "type": "string"
        },
        "parallel_tool_calls": {
          "type": "boolean"
        },
        "max_output_tokens": {
          "type": "string"
        },
        "temperature": {
          "type": "number"
        },
        "conversation": {
          "type": "string"
        },
        "previous_response_id": {
          "type": "string"
        },
        "store": {
          "type": "string"
        },
        "retention_consent": {
          "type": "string"
        },
        "background": {
          "type": "string"
        },
        "dlp_mode": {
          "type": "string"
        },
        "restore_pii": {
          "type": "string"
        },
        "prompt_injection_guard": {
          "type": "string"
        },
        "data_region": {
          "type": "string"
        },
        "eu_project_verified": {
          "type": "string"
        },
        "credential_mode": {
          "type": "string"
        }
      },
      "required": [
        "transfer_consent"
      ],
      "additionalProperties": true
    },
    "byokEnv": "OPENAI_API_KEY",
    "byokHeader": "X-OpenAI-Key"
  },
  {
    "name": "dexmond_openai_images",
    "service": "unified",
    "operation": "openai_images",
    "unifiedServiceId": "I-22",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-22 | 15 cr | min_plan=pro] OpenAI Image Generation & Editing (gpt-image-2.6-flare): OpenAI Images API generations and edits (gpt-image-2.6-flare / gpt-image-2.5-sunburst / gpt-image-2 / gpt-image-1-mini) with DataGuardian DLP prompt pre-scanning, strict size/quality/format validation, BYOK or managed secret-store credentials, and multi-unit upstream cost tracking.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "prompt": {
          "type": "string"
        },
        "operation": {
          "type": "string",
          "enum": [
            "generate",
            "edit"
          ]
        },
        "model": {
          "type": "string",
          "enum": [
            "gpt-image-2.6-flare",
            "gpt-image-2.5-sunburst",
            "gpt-image-2",
            "gpt-image-1-mini"
          ]
        },
        "size": {
          "type": "string"
        },
        "quality": {
          "type": "string"
        },
        "output_format": {
          "description": "Documented object or scalar. Unknown keys are rejected by the service."
        },
        "background": {
          "type": "string"
        },
        "moderation": {
          "type": "string"
        },
        "n": {
          "type": "integer"
        },
        "image_b64": {
          "type": "string"
        },
        "image_mime": {
          "type": "string"
        },
        "mask_b64": {
          "type": "string"
        },
        "dlp_mode": {
          "type": "string"
        },
        "data_region": {
          "type": "string"
        },
        "credential_mode": {
          "type": "string"
        }
      },
      "required": [
        "transfer_consent",
        "prompt"
      ],
      "additionalProperties": true
    },
    "byokEnv": "OPENAI_API_KEY",
    "byokHeader": "X-OpenAI-Key"
  },
  {
    "name": "dexmond_openai_audio",
    "service": "unified",
    "operation": "openai_audio",
    "unifiedServiceId": "I-23",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-23 | 10 cr | min_plan=pro] OpenAI Audio (STT, TTS, Translation) & Realtime Ephemeral Sessions: OpenAI Speech-to-Text (gpt-transcribe / gpt-live-transcribe / whisper-1), audio translation, Text-to-Speech (gpt-4o-mini-tts / tts-1), and Realtime Voice ephemeral client-secret session minting (/v1/realtime/client_secrets, gpt-realtime-2.1 / gpt-realtime-2.1-mini) without ever exposing master API keys.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "operation": {
          "type": "string",
          "enum": [
            "transcribe",
            "translate",
            "speech",
            "realtime_session"
          ]
        },
        "model": {
          "type": "string"
        },
        "audio_b64": {
          "type": "string"
        },
        "filename": {
          "type": "string"
        },
        "mime_type": {
          "type": "string"
        },
        "language": {
          "type": "string"
        },
        "prompt": {
          "type": "string"
        },
        "input": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "voice": {
          "type": "string"
        },
        "response_format": {
          "type": "string"
        },
        "speed": {
          "type": "number"
        },
        "instructions": {
          "type": "string"
        },
        "session_type": {
          "type": "string"
        },
        "expires_after_seconds": {
          "type": "string"
        },
        "dlp_mode": {
          "type": "string"
        },
        "data_region": {
          "type": "string"
        },
        "credential_mode": {
          "type": "string"
        }
      },
      "required": [
        "transfer_consent"
      ],
      "additionalProperties": true
    },
    "byokEnv": "OPENAI_API_KEY",
    "byokHeader": "X-OpenAI-Key"
  },
  {
    "name": "dexmond_openai_embeddings",
    "service": "unified",
    "operation": "openai_embeddings",
    "unifiedServiceId": "I-24",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": true
    },
    "description": "[I-24 | 3 cr | min_plan=starter] OpenAI Vector Embeddings (text-embedding-3): OpenAI Embeddings API (text-embedding-3-small / text-embedding-3-large) with DataGuardian DLP pre-redaction, bounded batch input validation, and token-metered upstream cost tracking.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "input": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "model": {
          "type": "string",
          "enum": [
            "text-embedding-3-small",
            "text-embedding-3-large",
            "text-embedding-ada-002"
          ]
        },
        "dimensions": {
          "type": "string"
        },
        "encoding_format": {
          "type": "string"
        },
        "dlp_mode": {
          "type": "string"
        },
        "data_region": {
          "type": "string"
        },
        "credential_mode": {
          "type": "string"
        }
      },
      "required": [
        "transfer_consent",
        "input"
      ],
      "additionalProperties": true
    },
    "byokEnv": "OPENAI_API_KEY",
    "byokHeader": "X-OpenAI-Key"
  },
  {
    "name": "dexmond_openai_moderation",
    "service": "unified",
    "operation": "openai_moderation",
    "unifiedServiceId": "I-25",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": true
    },
    "description": "[I-25 | 2 cr | min_plan=starter] OpenAI Omni Content Moderation: OpenAI Moderations API (omni-moderation-latest) for multimodal text and image safety classification (upstream OpenAI moderation endpoint is free; Dexmond charges orchestration credits only).",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "input": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "model": {
          "type": "string",
          "enum": [
            "omni-moderation-latest",
            "text-moderation-latest"
          ]
        },
        "data_region": {
          "type": "string"
        },
        "credential_mode": {
          "type": "string"
        }
      },
      "required": [
        "transfer_consent",
        "input"
      ],
      "additionalProperties": true
    },
    "byokEnv": "OPENAI_API_KEY",
    "byokHeader": "X-OpenAI-Key"
  },
  {
    "name": "dexmond_openai_data",
    "service": "unified",
    "operation": "openai_data",
    "unifiedServiceId": "I-26",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": true,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-26 | 10 cr | min_plan=pro] OpenAI Data, RAG, Batch, Fine-Tuning, Evals & Container Services: Tenant-isolated OpenAI Files, Vector Stores, Batches (async 24h), Fine-Tuning Jobs, Evals, Hosted Code Interpreter Containers, and Conversations APIs. Enforces tenant ownership binding and human approval (X-Dexmond-Confirm-Action: true) on destructive deletes, batches, and fine-tuning.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "resource": {
          "type": "string"
        },
        "action": {
          "type": "string",
          "enum": [
            "list",
            "get",
            "create",
            "upload",
            "search",
            "add_file",
            "cancel",
            "delete"
          ]
        },
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "confirm_action": {
          "type": "string"
        },
        "retention_consent": {
          "type": "string"
        },
        "file_id": {
          "type": "string"
        },
        "vector_store_id": {
          "type": "string"
        },
        "batch_id": {
          "type": "string"
        },
        "job_id": {
          "type": "string"
        },
        "eval_id": {
          "type": "string"
        },
        "container_id": {
          "type": "string"
        },
        "conversation_id": {
          "type": "string"
        },
        "purpose": {
          "type": "string"
        },
        "filename": {
          "type": "string"
        },
        "content_b64": {
          "type": "string"
        },
        "content_text": {
          "type": "string"
        },
        "name": {
          "type": "string"
        },
        "query": {
          "type": "string"
        },
        "file_ids": {
          "type": "string"
        },
        "input_file_id": {
          "type": "string"
        },
        "endpoint": {
          "type": "string"
        },
        "model": {
          "type": "string"
        },
        "training_file": {
          "type": "string"
        },
        "data_source_config": {
          "type": "string"
        },
        "testing_criteria": {
          "type": "string"
        },
        "metadata": {
          "type": "string"
        },
        "data_region": {
          "type": "string"
        },
        "credential_mode": {
          "type": "string"
        }
      },
      "required": [
        "resource"
      ],
      "additionalProperties": true
    },
    "byokEnv": "OPENAI_API_KEY",
    "byokHeader": "X-OpenAI-Key"
  },
  {
    "name": "dexmond_anthropic_messages",
    "service": "unified",
    "operation": "anthropic_messages",
    "unifiedServiceId": "I-27",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-27 | 10 cr | min_plan=pro] Anthropic Claude Messages API (BYOK-Only): Strictly BYOK-only Anthropic Claude Messages API (X-Anthropic-Key, fixed https://api.anthropic.com, anthropic-version: 2023-06-01) supporting sync & SSE streaming (/v1/anthropic/messages), prompt caching telemetry, tool_use, adaptive/extended thinking, and vision with DataGuardian DLP, OWASP LLM01 pre-gate, SSRF URL guard, and caller-asserted GDPR Art. 49 transfer_consent.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "model": {
          "type": "string",
          "enum": [
            "claude-opus-5-5",
            "claude-sonnet-5-5",
            "claude-haiku-5-5",
            "claude-opus-4-6",
            "claude-sonnet-4-6",
            "claude-haiku-4-5-20251001"
          ]
        },
        "messages": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "prompt": {
          "type": "string"
        },
        "system": {
          "type": "string"
        },
        "max_tokens": {
          "type": "integer"
        },
        "temperature": {
          "type": "number"
        },
        "top_p": {
          "type": "string"
        },
        "top_k": {
          "type": "string"
        },
        "stop_sequences": {
          "type": "string"
        },
        "tools": {
          "type": "string"
        },
        "tool_choice": {
          "type": "string"
        },
        "thinking": {
          "type": "string"
        },
        "metadata": {
          "type": "string"
        },
        "stream": {
          "type": "string"
        },
        "dlp_mode": {
          "type": "string"
        },
        "restore_pii": {
          "type": "string"
        },
        "prompt_injection_guard": {
          "type": "string"
        }
      },
      "required": [
        "transfer_consent"
      ],
      "additionalProperties": true
    },
    "byokEnv": "ANTHROPIC_API_KEY",
    "byokHeader": "X-Anthropic-Key"
  },
  {
    "name": "dexmond_anthropic_count_tokens",
    "service": "unified",
    "operation": "anthropic_count_tokens",
    "unifiedServiceId": "I-28",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": true
    },
    "description": "[I-28 | 1 cr | min_plan=starter] Anthropic Claude Message Token Counter (BYOK-Only): Strictly BYOK-only Anthropic Claude Messages token counter (/v1/anthropic/messages/count_tokens) with DataGuardian DLP, OWASP LLM01 pre-gate, SSRF URL guard, and caller-asserted GDPR Art. 49 transfer_consent.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "model": {
          "type": "string",
          "enum": [
            "claude-opus-5-5",
            "claude-sonnet-5-5",
            "claude-haiku-5-5",
            "claude-opus-4-6",
            "claude-sonnet-4-6",
            "claude-haiku-4-5-20251001"
          ]
        },
        "messages": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "prompt": {
          "type": "string"
        },
        "system": {
          "type": "string"
        },
        "tools": {
          "type": "string"
        },
        "tool_choice": {
          "type": "string"
        },
        "thinking": {
          "type": "string"
        },
        "dlp_mode": {
          "type": "string"
        },
        "prompt_injection_guard": {
          "type": "string"
        }
      },
      "required": [
        "transfer_consent"
      ],
      "additionalProperties": true
    },
    "byokEnv": "ANTHROPIC_API_KEY",
    "byokHeader": "X-Anthropic-Key"
  },
  {
    "name": "dexmond_gemini_generate",
    "service": "unified",
    "operation": "gemini_generate",
    "unifiedServiceId": "I-29",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": false,
      "openWorldHint": true
    },
    "description": "[I-29 | 10 cr | min_plan=pro] Google Gemini GenerateContent API (BYOK-Only): Strictly BYOK-only Google Gemini GenerateContent API (X-Gemini-Key transmitted upstream exclusively via x-goog-api-key header, never URL query) supporting sync & SSE streaming (/v1/gemini/generate), responseSchema structured JSON, Google Search grounding, thinkingConfig, and vision/audio inlineData with DataGuardian DLP, OWASP LLM01 pre-gate, SSRF URL guard, and caller-asserted GDPR Art. 49 transfer_consent.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "model": {
          "type": "string",
          "enum": [
            "gemini-3.8-flash",
            "gemini-3.5-flash-lite",
            "gemini-3.1-pro-preview",
            "gemini-2.5-pro",
            "gemini-2.5-flash",
            "gemini-2.5-flash-lite"
          ]
        },
        "contents": {
          "type": "string"
        },
        "messages": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "prompt": {
          "type": "string"
        },
        "system": {
          "type": "string"
        },
        "systemInstruction": {
          "type": "string"
        },
        "generationConfig": {
          "type": "string"
        },
        "temperature": {
          "type": "number"
        },
        "topP": {
          "type": "string"
        },
        "topK": {
          "type": "string"
        },
        "maxOutputTokens": {
          "type": "string"
        },
        "stopSequences": {
          "type": "string"
        },
        "responseMimeType": {
          "type": "string"
        },
        "responseSchema": {
          "type": "string"
        },
        "thinkingConfig": {
          "type": "string"
        },
        "tools": {
          "type": "string"
        },
        "google_search": {
          "type": "string"
        },
        "toolConfig": {
          "type": "string"
        },
        "safetySettings": {
          "type": "string"
        },
        "cachedContent": {
          "type": "string"
        },
        "stream": {
          "type": "string"
        },
        "dlp_mode": {
          "type": "string"
        },
        "restore_pii": {
          "type": "string"
        },
        "prompt_injection_guard": {
          "type": "string"
        }
      },
      "required": [
        "transfer_consent"
      ],
      "additionalProperties": true
    },
    "byokEnv": "GEMINI_API_KEY",
    "byokHeader": "X-Gemini-Key"
  },
  {
    "name": "dexmond_gemini_embeddings",
    "service": "unified",
    "operation": "gemini_embeddings",
    "unifiedServiceId": "I-30",
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": true
    },
    "description": "[I-30 | 3 cr | min_plan=starter] Google Gemini Vector Embeddings API (BYOK-Only): Strictly BYOK-only Google Gemini Embeddings API (/v1/gemini/embeddings, single embedContent and batchEmbedContents via x-goog-api-key header only) supporting gemini-embedding-001 and gemini-embedding-2 with DataGuardian DLP, OWASP LLM01 pre-gate, and caller-asserted GDPR Art. 49 transfer_consent.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "model": {
          "type": "string",
          "enum": [
            "gemini-embedding-001",
            "gemini-embedding-2"
          ]
        },
        "input": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "text": {
          "type": "string"
        },
        "texts": {
          "type": "string"
        },
        "content": {
          "type": "string"
        },
        "requests": {
          "type": "string"
        },
        "taskType": {
          "type": "string"
        },
        "title": {
          "type": "string"
        },
        "outputDimensionality": {
          "type": "string"
        },
        "dimensions": {
          "type": "string"
        },
        "dlp_mode": {
          "type": "string"
        },
        "prompt_injection_guard": {
          "type": "string"
        }
      },
      "required": [
        "transfer_consent"
      ],
      "additionalProperties": true
    },
    "byokEnv": "GEMINI_API_KEY",
    "byokHeader": "X-Gemini-Key"
  },
  {
    "name": "dexmond_xmod_deliberate",
    "service": "unified",
    "operation": "xmod_deliberate",
    "unifiedServiceId": "E-01",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": true
    },
    "description": "[E-01 | 75 cr | min_plan=enterprise] Four-Model Adversarial Deliberation & Fact-Audited Brief (XMOD Deliberate): Bounded multi-round adversarial model debate with evidence URL verification, arithmetic checking, and claim adjudication (BYOK).",
    "inputSchema": {
      "type": "object",
      "properties": {
        "prompt": {
          "type": "string"
        },
        "providers": {
          "type": "string"
        },
        "rounds": {
          "type": "integer"
        },
        "mode": {
          "type": "string"
        },
        "evidence_urls": {
          "type": "string"
        },
        "transfer_consent": {
          "type": "array",
          "items": {
            "type": "string"
          }
        }
      },
      "required": [
        "prompt"
      ],
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_atlas_twin",
    "service": "unified",
    "operation": "atlas_twin",
    "unifiedServiceId": "E-02",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": false
    },
    "description": "[E-02 | 50 cr | min_plan=enterprise] Infrastructure Digital Twin, Drift & Attack-Path Analysis (ATLAS Twin): Read-only & customer-imported infrastructure Digital Twin queries, drift/change inspection, impact analysis, and security attack-path enumeration with X-Atlas-Customer isolation.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "operation": {
          "type": "string",
          "enum": [
            "digital_twin",
            "changes",
            "inventory",
            "impact",
            "attack_paths",
            "import_inventory"
          ]
        },
        "tenant_id": {
          "type": "string"
        },
        "payload": {
          "type": "object"
        }
      },
      "required": [
        "operation",
        "tenant_id"
      ],
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_atlas_analytics",
    "service": "unified",
    "operation": "atlas_analytics",
    "unifiedServiceId": "E-03",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": false
    },
    "description": "[E-03 | 60 cr | min_plan=enterprise] Operational What-If, Monte Carlo & Process Simulation (ATLAS Analytics): Bounded what-if financial/capacity scenario modeling, scenario comparison, and capped Monte Carlo process simulations (<=2,000 runs) per tenant workspace.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "operation": {
          "type": "string",
          "enum": [
            "what_if",
            "finance_what_if",
            "capacity_what_if",
            "scenarios_compare",
            "process_simulate",
            "company_report"
          ]
        },
        "tenant_id": {
          "type": "string"
        },
        "process_id": {
          "type": "string"
        },
        "payload": {
          "type": "object"
        }
      },
      "required": [
        "operation",
        "tenant_id"
      ],
      "additionalProperties": true
    }
  },
  {
    "name": "dexmond_atlas_remediate",
    "service": "unified",
    "operation": "atlas_remediate",
    "unifiedServiceId": "E-04",
    "annotations": {
      "readOnlyHint": true,
      "destructiveHint": false,
      "idempotentHint": true,
      "openWorldHint": false
    },
    "description": "[E-04 | 40 cr | min_plan=enterprise] Pre-Flight Change Gate & Exact Minimum-Cost Attack-Path Remediation Solver: Enumerates simple attack paths (from raw nodes/edges or Terraform HCL / Kubernetes YAML IaC), computes pre-flight delta for proposed topology changes, solves the exact minimum-cost hitting-set cut via Branch-and-Bound, and independently proves 0 reachable crown jewels via BFS.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "nodes": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "edges": {
          "type": "array",
          "items": {
            "type": "object"
          }
        },
        "terraform_hcl": {
          "type": "string"
        },
        "kubernetes_yaml": {
          "type": "string"
        },
        "entry_points": {
          "type": "string"
        },
        "crown_jewels": {
          "type": "string"
        },
        "proposed_changes": {
          "type": "string"
        },
        "max_budget": {
          "type": "integer"
        },
        "max_paths": {
          "type": "integer"
        }
      },
      "required": [
        "nodes",
        "edges"
      ],
      "additionalProperties": true
    }
  },

  // --- GOOGLE CLOUD ECOSYSTEM M4 CONNECTORS (EU-SOVEREIGN, READ-ONLY) ---
  {
    name: 'dexmond_google_vertex_models',
    service: 'google',
    operation: 'vertex_models',
    unifiedMethod: 'GET',
    unifiedPath: '/v1/google/vertex/models',
    publicEndpoint: true,
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    description: 'List supported EU-sovereign Google Vertex AI models and allowed EU locations (europe-west1, europe-west3, europe-west4, europe-west9, europe-north1) from Dexmond Unified API v1.4 (GET /v1/google/vertex/models, read-only, no API key required).',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'dexmond_google_adk_validate',
    service: 'google',
    operation: 'adk_validate',
    unifiedMethod: 'POST',
    unifiedPath: '/v1/google/adk/validate',
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    description: 'Validate a Google ADK Agent Card, tool_call, or a2a_envelope JSON payload against Dexmond zero-trust security, SSRF, and policy guardrails (POST /v1/google/adk/validate, read-only).',
    inputSchema: {
      type: 'object',
      required: ['mode', 'payload'],
      properties: {
        mode: {
          type: 'string',
          enum: ['agent_card', 'tool_call', 'a2a_envelope'],
          description: 'Validation mode: agent_card, tool_call, or a2a_envelope.',
        },
        payload: {
          type: 'object',
          description: 'Google ADK Agent Card, tool_call, or a2a_envelope JSON object to validate.',
        },
        policy: {
          type: 'object',
          description: 'Optional validation policy overrides.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'dexmond_google_scc_export',
    service: 'google',
    operation: 'scc_export',
    unifiedMethod: 'POST',
    unifiedPath: '/v1/google/exports/scc',
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    description: 'Export Dexmond security findings into Google Cloud Security Command Center (SCC) v2 JSON payloads (POST /v1/google/exports/scc, read-only).',
    inputSchema: {
      type: 'object',
      required: ['findings'],
      properties: {
        organization_id: {
          type: 'string',
          description: 'GCP numeric organization ID.',
        },
        source_id: {
          type: 'string',
          description: 'GCP Security Command Center source ID.',
        },
        event_time: {
          type: 'string',
          description: 'Optional RFC 3339 event timestamp.',
        },
        findings: {
          type: 'array',
          items: { type: 'object' },
          description: 'Array of Dexmond findings to export into Google Cloud SCC v2 format.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'dexmond_google_bigquery_audit_format',
    service: 'google',
    operation: 'bigquery_audit_format',
    unifiedMethod: 'POST',
    unifiedPath: '/v1/google/exports/bigquery-audit',
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    description: 'Format Dexmond execution proof receipts into Google BigQuery-ready EU audit table rows and schema (POST /v1/google/exports/bigquery-audit, read-only).',
    inputSchema: {
      type: 'object',
      properties: {
        receipt: {
          type: 'object',
          description: 'Single Dexmond execution proof receipt to format as a BigQuery audit row.',
        },
        receipts: {
          type: 'array',
          items: { type: 'object' },
          description: 'Array of Dexmond execution proof receipts to format as BigQuery audit rows.',
        },
      },
      additionalProperties: false,
    },
  },

  // --- LOCAL LOOPBACK EDGE AGENT BRIDGES (SELF-HOSTED ON 127.0.0.1) ---
  {
    name: 'dexmond_prolab_local_bridge',
    service: 'prolab_bridge',
    operation: 'local_bridge',
    localBridge: 'prolab',
    description: 'Call your local loopback-only Android ProLab Agent Bridge v1.1 (PROLAB_BRIDGE_URL, default http://127.0.0.1:18765) for read-only ADB/fastboot diagnostics or explicitly confirmed state-mutating device actions. Never sends requests to non-loopback hosts.',
    inputSchema: {
      type: 'object',
      required: ['operation'],
      properties: {
        operation: {
          type: 'string',
          enum: [
            'health',
            'capabilities',
            'prolab.devices.list',
            'prolab.device.info',
            'prolab.device.battery',
            'prolab.device.logcat',
            'prolab.device.packages',
            'prolab.device.diagnostics',
            'prolab.device.tcpip',
            'prolab.device.reboot',
          ],
          description: 'ProLab bridge operation (read_only diagnostics, health/capabilities, or confirmation-gated tcpip/reboot).',
        },
        input: {
          type: 'object',
          description: 'Operation input payload (e.g. { serial, lines, mode }).',
        },
        confirm_action: {
          type: 'boolean',
          default: false,
          description: 'Set true ONLY after explicit human authorization to send X-Dexmond-Confirm-Action: true for state_mutating operations.',
        },
      },
    },
  },
  {
    name: 'dexmond_sentinel_edge_bridge',
    service: 'sentinel_bridge',
    operation: 'edge_bridge',
    localBridge: 'sentinel',
    description: 'Call your local loopback-only Sentinel 2.0 Edge Agent Bridge v1.1 (SENTINEL_BRIDGE_URL, default http://127.0.0.1:18766) for read-only threat/rule/flow inspection or explicitly confirmed dynamic rule, throttle, or IPS rule enforcement. Never sends requests to non-loopback hosts.',
    inputSchema: {
      type: 'object',
      required: ['endpoint'],
      properties: {
        endpoint: {
          type: 'string',
          enum: [
            'health',
            'capabilities',
            'core/status',
            'core/rules',
            'core/threats',
            'evaluate_flow',
            'enforce/dynamic_rule',
            'enforce/throttle',
            'enforce/ips_rule',
          ],
          description: 'Sentinel Edge Bridge v1.1 endpoint (GET for health/capabilities/core/*, POST for evaluate_flow and enforce/*).',
        },
        input: {
          type: 'object',
          description: 'JSON payload for POST endpoints (FlowFeatures or enforcement parameters).',
        },
        confirm_action: {
          type: 'boolean',
          default: false,
          description: 'Set true ONLY after explicit human authorization to send X-Dexmond-Confirm-Action: true for state_mutating enforce/* endpoints.',
        },
      },
    },
  },
];

const PROLAB_BRIDGE_ALLOWED_OPS = new Set([
  'health',
  'capabilities',
  'prolab.devices.list',
  'prolab.device.info',
  'prolab.device.battery',
  'prolab.device.logcat',
  'prolab.device.packages',
  'prolab.device.diagnostics',
  'prolab.device.tcpip',
  'prolab.device.reboot',
]);

const SENTINEL_BRIDGE_GET_ENDPOINTS = new Set([
  'health',
  'capabilities',
  'core/status',
  'core/rules',
  'core/threats',
]);

const SENTINEL_BRIDGE_POST_ENDPOINTS = new Set([
  'evaluate_flow',
  'enforce/dynamic_rule',
  'enforce/throttle',
  'enforce/ips_rule',
]);

function validateLoopbackBridgeUrl(rawUrl, envName) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch (_) {
    throw new Error(`Invalid ${envName}: must be a valid loopback HTTP(S) URL.`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Rejected ${envName}: only http:// or https:// loopback URLs are permitted.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`Rejected ${envName}: embedded URL credentials are forbidden.`);
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
  if (!isLoopback) {
    throw new Error(
      `SSRF_BLOCKED: ${envName} must target loopback only (127.0.0.1, localhost, or [::1]); got "${parsed.hostname}".`
    );
  }
  return `${parsed.protocol}//${parsed.host}`;
}

async function invokeLocalBridge(bridgeType, args) {
  const isProlab = bridgeType === 'prolab';
  const urlEnvName = isProlab ? 'PROLAB_BRIDGE_URL' : 'SENTINEL_BRIDGE_URL';
  const tokenEnvName = isProlab ? 'PROLAB_BRIDGE_TOKEN' : 'SENTINEL_BRIDGE_TOKEN';
  const defaultUrl = isProlab ? 'http://127.0.0.1:18765' : 'http://127.0.0.1:18766';

  let baseUrl;
  try {
    baseUrl = validateLoopbackBridgeUrl(process.env[urlEnvName] || defaultUrl, urlEnvName);
  } catch (err) {
    return { isError: true, content: [{ type: 'text', text: String(err.message || err) }] };
  }

  const token = (process.env[tokenEnvName] || '').trim();
  const confirmAction = args?.confirm_action === true;
  let method = 'GET';
  let path = '';
  let body = undefined;
  let needsAuth = true;

  if (isProlab) {
    const operation = String(args?.operation || '').trim();
    if (!PROLAB_BRIDGE_ALLOWED_OPS.has(operation)) {
      return { isError: true, content: [{ type: 'text', text: `Unsupported ProLab bridge operation: "${operation}".` }] };
    }
    if (operation === 'health') {
      method = 'GET';
      path = '/v1/health';
      needsAuth = false;
    } else if (operation === 'capabilities') {
      method = 'GET';
      path = '/v1/capabilities';
    } else {
      method = 'POST';
      path = '/v1/execute';
      body = JSON.stringify({ operation, input: args?.input && typeof args.input === 'object' ? args.input : {} });
    }
  } else {
    const endpoint = String(args?.endpoint || '').trim();
    if (SENTINEL_BRIDGE_GET_ENDPOINTS.has(endpoint)) {
      method = 'GET';
      path = `/v1/${endpoint}`;
      needsAuth = endpoint !== 'health';
    } else if (SENTINEL_BRIDGE_POST_ENDPOINTS.has(endpoint)) {
      method = 'POST';
      path = `/v1/${endpoint}`;
      body = JSON.stringify(args?.input && typeof args.input === 'object' ? args.input : {});
    } else {
      return { isError: true, content: [{ type: 'text', text: `Unsupported Sentinel bridge endpoint: "${endpoint}".` }] };
    }
  }

  if (needsAuth && !token) {
    return {
      isError: true,
      content: [{
        type: 'text',
        text: `${tokenEnvName} is not set. Start your local ${isProlab ? 'Android ProLab' : 'Sentinel 2.0'} bridge and configure ${tokenEnvName} in your MCP server environment.`,
      }],
    };
  }

  const headers = { Accept: 'application/json' };
  if (needsAuth) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (confirmAction) headers['X-Dexmond-Confirm-Action'] = 'true';

  const res = await fetch(`${baseUrl}${path}`, {
    method,
    redirect: 'error',
    headers,
    body,
    signal: AbortSignal.timeout(15000),
  });
  const text = await res.text();
  const parsed = parseJsonOrNull(text);
  return {
    isError: !res.ok || (parsed && parsed.ok === false),
    content: [{ type: 'text', text: parsed ? JSON.stringify(parsed, null, 2) : text }],
  };
}

function parseJsonOrNull(text) {
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err;
    return null;
  }
}

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}

const MODULES_URL = API_URL.replace(/\/commerce\.php$/, '/modules.php');

const FORBIDDEN_CREDENTIAL_ARG_RE = /^(?:api[_-]?key|x[_-]?api[_-]?key|dexmond[_-]?key|x[_-]?dexmond[_-]?key|openai[_-]?(?:api[_-]?)?key|x[_-]?openai[_-]?key|anthropic[_-]?(?:api[_-]?)?key|x[_-]?anthropic[_-]?key|gemini[_-]?(?:api[_-]?)?key|x[_-]?gemini[_-]?key|google[_-]?api[_-]?key|x[_-]?goog[_-]?api[_-]?key|xai[_-]?(?:api[_-]?)?key|x[_-]?xai[_-]?key|upstream[_-]?api[_-]?key|client[_-]?secret|access[_-]?token|vertex[_-]?access[_-]?token|x[_-]?vertex[_-]?access[_-]?token|oauth[_-]?token|bearer[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|wif[_-]?token|oidc[_-]?token|token|jwt|authorization|credentials|gcp[_-]?credentials|service[_-]?account|private[_-]?key|private[_-]?key[_-]?id|service[_-]?account[_-]?(?:key|json|credentials?)|google[_-]?application[_-]?credentials)$/i;
const FORBIDDEN_QUERY_CREDENTIAL_RE = /^(?:access[_-]?token|key|api[_-]?key|token|auth|secret|x[_-]?vertex[_-]?access[_-]?token|private[_-]?key)$/i;
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const PEM_PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const SA_JSON_STR_RE = /"type"\s*:\s*"service_account"/i;
const SA_PRIVATE_KEY_JSON_RE = /"private_key"\s*:\s*"/i;
const SECRET_VALUE_RE = /(?:\bya29\.[A-Za-z0-9._-]{8,}|\bAIza[0-9A-Za-z_-]{16,}|\bAQ\.[A-Za-z0-9._-]{8,}|\bdx[mk]_(?:live|test)_[A-Za-z0-9_-]{8,}\b|\bdx_(?:live|test)_[A-Za-z0-9_-]{8,}\b|\bdxk_[A-Za-z0-9_-]{8,}\b|\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b)/;
const BASE64_CHUNK_RE = /[A-Za-z0-9+/_-]{32,}={0,2}/g;
const CONTROL_CHAR_RE = /[\r\n\x00-\x1f\x7f]/;
const VALID_ADK_MODES = new Set(['agent_card', 'tool_call', 'a2a_envelope']);

function decodeUnicodeEscapes(str) {
  if (typeof str !== 'string' || !str.includes('\\u')) return str;
  return str.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function isBlockedUnifiedIpv4(ip) {
  const parts = String(ip || '').split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c, d] = parts;
  if (a === 127) return !(b === 0 && c === 0 && d === 1);
  if (a === 0 || a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a >= 224) return true;
  return false;
}

function parseUnifiedIpv6Hextets(rawIpv6) {
  const noZone = String(rawIpv6 || '').split('%')[0].toLowerCase();
  if (!noZone || !noZone.includes(':')) return null;
  const doubleColonParts = noZone.split('::');
  if (doubleColonParts.length > 2) return null;
  const parseSide = (side) => {
    if (!side) return [];
    const tokens = side.split(':');
    const out = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (!tok) return null;
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const octets = tok.split('.').map(Number);
        if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };
  const left = parseSide(doubleColonParts[0]);
  if (left === null) return null;
  if (doubleColonParts.length === 1) return left.length === 8 ? left : null;
  const right = parseSide(doubleColonParts[1]);
  if (right === null) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

function isBlockedUnifiedIpv6(rawIpv6) {
  const h = parseUnifiedIpv6Hextets(rawIpv6);
  if (!h) return true;
  const isLoopback = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0
    && h[4] === 0 && h[5] === 0 && h[6] === 0 && h[7] === 1;
  if (isLoopback) return false;
  // Block all reserved 0000::/16 (::, ::/96 IPv4-compatible, ::ffff:0:0/96 IPv4-mapped, ::ffff:0:0:0/96 IPv4-translated SIIT)
  if (h[0] === 0) return true;
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) return true;
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001) return true;
  if (h[0] === 0x2002) return true;
  if ((h[0] & 0xff00) === 0xff00) return true;
  if ((h[0] & 0xffc0) === 0xfe80 || (h[0] & 0xffc0) === 0xfec0) return true;
  if ((h[0] & 0xfe00) === 0xfc00) return true;
  if (h[0] === 0x2001 && (h[1] === 0x0db8 || h[1] === 0x0000)) return true;
  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;
  return false;
}

function resolvePinnedUnifiedUrl(rawBaseUrl, requestPath) {
  const trimmed = String(rawBaseUrl || '').trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) {
    throw new Error('INVALID_URL: DEXMOND_UNIFIED_API_URL must be a valid https:// URL (or http:// loopback).');
  }
  let base;
  try {
    base = new URL(trimmed);
  } catch {
    throw new Error(`INVALID_URL: DEXMOND_UNIFIED_API_URL is not a valid URL: "${trimmed}".`);
  }
  if (base.protocol !== 'https:' && base.protocol !== 'http:') {
    throw new Error(`INVALID_URL: Unsupported DEXMOND_UNIFIED_API_URL scheme "${base.protocol}".`);
  }
  if (base.username || base.password || base.search || base.hash) {
    throw new Error('INVALID_URL: DEXMOND_UNIFIED_API_URL must not embed credentials, query strings, or fragments.');
  }
  const host = base.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1';
  if (
    !host
    || host === 'metadata.google.internal'
    || host === 'metadata.goog'
    || host.endsWith('.metadata.goog')
    || host === 'metadata'
    || host === 'instance-data'
    || host.endsWith('.internal')
    || host.endsWith('.local')
    || host.endsWith('.localhost')
    || host.endsWith('.lan')
    || host.endsWith('.arpa')
    || (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) && isBlockedUnifiedIpv4(host))
    || (host.includes(':') && isBlockedUnifiedIpv6(host))
  ) {
    throw new Error(`SSRF_BLOCKED: Refusing private, link-local, or cloud metadata host "${base.hostname}" for DEXMOND_UNIFIED_API_URL.`);
  }
  if (base.protocol === 'http:' && !isLoopback) {
    throw new Error(`INSECURE_URL: DEXMOND_UNIFIED_API_URL requires https:// for non-loopback hosts (got "${base.origin}").`);
  }
  if (
    typeof requestPath !== 'string'
    || !requestPath.startsWith('/')
    || requestPath.startsWith('//')
    || CONTROL_CHAR_RE.test(requestPath)
    || requestPath.includes('#')
    || requestPath.includes('://')
    || requestPath.includes('\\')
    || requestPath.includes('..')
    || /%2e|%2f|%5c/i.test(requestPath)
  ) {
    throw new Error(`INVALID_PATH: Rejected unsafe Unified API path "${String(requestPath)}".`);
  }
  const cleanBasePath = base.pathname === '/' ? '' : base.pathname.replace(/\/+$/, '');
  const resolved = new URL(`${base.origin}${cleanBasePath}${requestPath}`);
  if (resolved.origin !== base.origin || resolved.protocol !== base.protocol || resolved.username || resolved.password || resolved.hash) {
    throw new Error('SSRF_BLOCKED: Resolved Unified API URL origin mismatch or fragment rejected.');
  }
  for (const [paramKey] of resolved.searchParams.entries()) {
    if (FORBIDDEN_QUERY_CREDENTIAL_RE.test(paramKey)) {
      throw new Error(`CREDENTIAL_IN_QUERY_FORBIDDEN: Forbidden credential query param "${paramKey}".`);
    }
  }
  return resolved.toString();
}

function hasBase64ServiceAccount(str) {
  if (typeof str !== 'string' || str.length < 32) return false;
  const matches = str.match(BASE64_CHUNK_RE);
  if (!matches) return false;
  for (const chunk of matches.slice(0, 16)) {
    if (chunk.length > 32768) continue;
    const normalized = chunk.replace(/-/g, '+').replace(/_/g, '/');
    const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
    try {
      const decoded = decodeUnicodeEscapes(Buffer.from(normalized + pad, 'base64').toString('utf8'));
      if (PEM_PRIVATE_KEY_RE.test(decoded) || SA_JSON_STR_RE.test(decoded) || SA_PRIVATE_KEY_JSON_RE.test(decoded)) {
        return true;
      }
    } catch {
      // Ignore non-base64 sequences
    }
  }
  return false;
}

function hasForbiddenCredentialString(str) {
  if (typeof str !== 'string' || !str) return false;
  const unescaped = decodeUnicodeEscapes(str);
  if (
    PEM_PRIVATE_KEY_RE.test(unescaped)
    || SA_JSON_STR_RE.test(unescaped)
    || SA_PRIVATE_KEY_JSON_RE.test(unescaped)
    || SECRET_VALUE_RE.test(unescaped)
  ) {
    return true;
  }
  return hasBase64ServiceAccount(str);
}

function hasForbiddenCredentialArg(val, depth = 0, ancestors = new Set(), budget = { count: 0 }) {
  if (val === null || val === undefined) return false;
  budget.count += 1;
  if (budget.count > 5000) return true;
  if (typeof val === 'string') {
    return hasForbiddenCredentialString(val);
  }
  if (typeof val !== 'object') return false;
  // Fail closed on excessive nesting depth or cyclic objects.
  if (depth > 16 || ancestors.has(val)) return true;
  ancestors.add(val);
  try {
    const ownKeys = Object.getOwnPropertyNames(val);
    for (const k of ownKeys) {
      if (FORBIDDEN_PROTO_KEYS.has(k)) return true;
    }
    if (Array.isArray(val)) {
      return val.some((item) => hasForbiddenCredentialArg(item, depth + 1, ancestors, budget));
    }
    if (typeof val.type === 'string' && decodeUnicodeEscapes(val.type).trim().toLowerCase() === 'service_account') {
      return true;
    }
    for (const k of ownKeys) {
      if (FORBIDDEN_CREDENTIAL_ARG_RE.test(decodeUnicodeEscapes(k))) return true;
      if (hasForbiddenCredentialArg(val[k], depth + 1, ancestors, budget)) return true;
    }
    return false;
  } finally {
    ancestors.delete(val);
  }
}

async function invokeDexmond(tool, args) {
  if (hasForbiddenCredentialArg(args)) {
    return {
      isError: true,
      content: [{
        type: 'text',
        text: JSON.stringify({
          ok: false,
          error: 'API_KEY_IN_ARGUMENTS_FORBIDDEN',
          message: 'Never pass API keys, access_token, private_key, Service Account JSON keys, JWTs, or X-Vertex-Access-Token inside MCP tool arguments. Configure DEXMOND_API_KEY and BYOK provider keys via MCP server environment variables.',
        }, null, 2),
      }],
    };
  }
  if (tool.localBridge) {
    return invokeLocalBridge(tool.localBridge, args || {});
  }
  if (tool.publicDiscovery) {
    const qs = new URLSearchParams();
    if (args?.module) qs.set('module', String(args.module));
    if (args?.category) qs.set('category', String(args.category));
    if (args?.access_class) qs.set('access_class', String(args.access_class));
    const res = await fetch(`${MODULES_URL}${qs.toString() ? `?${qs}` : ''}`, {
      redirect: 'error',
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(30000),
    });
    const text = await res.text();
    return { isError: !res.ok, content: [{ type: 'text', text }] };
  }
  if (tool.unifiedToolsDiscovery) {
    const qs = new URLSearchParams();
    qs.set('format', String(args?.format || 'mcp'));
    if (args?.module) qs.set('module', String(args.module));
    if (args?.tier) qs.set('tier', String(args.tier));
    const res = await fetch(`${UNIFIED_API_URL}/v1/tools?${qs.toString()}`, {
      redirect: 'error',
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(30000),
    });
    const text = await res.text();
    const parsed = parseJsonOrNull(text);
    return {
      isError: !res.ok || (parsed && parsed.ok === false),
      content: [{ type: 'text', text: parsed ? JSON.stringify(parsed, null, 2) : text }],
    };
  }
  if (tool.unifiedPath) {
    let targetUrl;
    try {
      targetUrl = resolvePinnedUnifiedUrl(UNIFIED_API_URL, tool.unifiedPath);
    } catch (err) {
      return { isError: true, content: [{ type: 'text', text: String(err.message || err) }] };
    }
    const method = (tool.unifiedMethod || 'POST').toUpperCase();
    if (tool.name === 'dexmond_google_adk_validate') {
      const mode = args?.mode;
      if (typeof mode !== 'string' || !VALID_ADK_MODES.has(mode)) {
        return {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'INVALID_ADK_MODE', message: 'mode must be "agent_card", "tool_call", or "a2a_envelope".' }, null, 2) }],
        };
      }
      if (!args?.payload || typeof args.payload !== 'object' || Array.isArray(args.payload)) {
        return {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'INVALID_PAYLOAD', message: 'payload must be a JSON object.' }, null, 2) }],
        };
      }
    }
    if (tool.publicEndpoint) {
      const res = await fetch(targetUrl, {
        method,
        redirect: 'error',
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(30000),
      });
      const text = await res.text();
      const parsed = parseJsonOrNull(text);
      return {
        isError: !res.ok || (parsed && parsed.ok === false),
        content: [{ type: 'text', text: parsed ? JSON.stringify(parsed, null, 2) : text }],
      };
    }
    if (!API_KEY) {
      return {
        isError: true,
        content: [{ type: 'text', text: 'DEXMOND_API_KEY is not set. Create a key at https://dexmond.com/dashboard.html#developer' }],
      };
    }
    const idem = 'mcp-' + crypto.randomBytes(10).toString('hex');
    const headers = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Dexmond-Key': API_KEY,
      'X-API-Key': API_KEY,
      'Idempotency-Key': idem,
    };
    const res = await fetch(targetUrl, {
      method,
      redirect: 'error',
      headers,
      signal: AbortSignal.timeout(30000),
      ...(method === 'GET' ? {} : { body: JSON.stringify(args || {}) }),
    });
    const text = await res.text();
    const parsed = parseJsonOrNull(text);
    return {
      isError: !res.ok || (parsed && parsed.ok === false),
      content: [{ type: 'text', text: parsed ? JSON.stringify(parsed, null, 2) : text }],
    };
  }
  if (!API_KEY) {
    return {
      isError: true,
      content: [{ type: 'text', text: 'DEXMOND_API_KEY is not set. Create a key at https://dexmond.com/dashboard.html#developer' }],
    };
  }
  const idem = 'mcp-' + crypto.randomBytes(10).toString('hex');
  if (tool.unifiedServiceId) {
    const headers = {
      'Content-Type': 'application/json',
      'X-Dexmond-Key': API_KEY,
      'X-API-Key': API_KEY,
      'Idempotency-Key': idem,
    };
    if (tool.byokEnv && tool.byokHeader) {
      const byokVal = (process.env[tool.byokEnv] || '').trim();
      if (byokVal) {
        if (/[\r\n\x00-\x1f\x7f]/.test(byokVal)) {
          return { isError: true, content: [{ type: 'text', text: `Invalid ${tool.byokEnv} value (control characters rejected).` }] };
        }
        headers[tool.byokHeader] = byokVal;
      }
    }
    if (args?.confirm_action === true) {
      headers['X-Dexmond-Confirm-Action'] = 'true';
    }
    const res = await fetch(`${UNIFIED_API_URL}/v1/execute`, {
      method: 'POST',
      redirect: 'error',
      headers,
      signal: AbortSignal.timeout(30000),
      body: JSON.stringify({
        service_id: tool.unifiedServiceId,
        params: args || {},
      }),
    });
    const text = await res.text();
    const parsed = parseJsonOrNull(text);
    return {
      isError: !res.ok || (parsed && parsed.ok === false),
      content: [{ type: 'text', text: parsed ? JSON.stringify(parsed, null, 2) : text }],
    };
  }
  const res = await fetch(API_URL, {
    method: 'POST',
    redirect: 'error',
    headers: {
      'Content-Type': 'application/json',
      'X-API-Key': API_KEY,
      'Idempotency-Key': idem,
    },
    signal: AbortSignal.timeout(30000),
    body: JSON.stringify({
      service: tool.service,
      operation: tool.operation,
      input: args || {},
    }),
  });
  const text = await res.text();
  const parsed = parseJsonOrNull(text);
  return {
    isError: !res.ok || (parsed && parsed.ok === false),
    content: [{ type: 'text', text: parsed ? JSON.stringify(parsed, null, 2) : text }],
  };
}

const SERVER_VERSION = '2.8.0';
const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];

const MUTATING_TOOLS = new Set([
  'dexmond_stealthdrive_vault',
  'dexmond_prolab_local_bridge',
  'dexmond_sentinel_edge_bridge',
]);
const NON_IDEMPOTENT_TOOLS = new Set([
  'dexmond_cyphernight_encrypt',
  'dexmond_stealthdrive_vault',
  'dexmond_shielded_ai',
  'dexmond_prolab_local_bridge',
  'dexmond_sentinel_edge_bridge',
]);
const OPEN_WORLD_TOOLS = new Set([
  'dexmond_domain_audit',
  'dexmond_orbital_intel',
  'dexmond_global_risk',
  'dexmond_shielded_ai',
  'dexmond_intellidex_analyze',
]);

function buildToolAnnotations(tool) {
  const title = tool.name
    .replace(/^dexmond_/, '')
    .split('_')
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
  const defaults = {
    title: `Dexmond ${title}`,
    readOnlyHint: !MUTATING_TOOLS.has(tool.name),
    destructiveHint: false,
    idempotentHint: !NON_IDEMPOTENT_TOOLS.has(tool.name),
    openWorldHint: OPEN_WORLD_TOOLS.has(tool.name),
  };
  return tool.annotations ? { ...defaults, ...tool.annotations } : defaults;
}

const PROMPTS = [
  {
    name: 'audit-pr-diff',
    description: 'Run a full Dexmond zero-trust security review on a pull request diff (DLP secrets, CWE static audit, and SQL/RLS checks).',
    arguments: [{ name: 'diff', description: 'Git diff or changed code snippet to audit', required: true }],
  },
  {
    name: 'audit-sql-migration',
    description: 'Audit a PostgreSQL / Supabase SQL migration for SQLi, COPY PROGRAM RCE, permissive USING(true) policies, and missing ENABLE/FORCE RLS.',
    arguments: [{ name: 'sql', description: 'SQL migration or schema DDL', required: true }],
  },
  {
    name: 'gdpr-ai-act-review',
    description: 'Screen a privacy policy, feature spec, or data-processing flow against EU GDPR (Arts. 6–44) and EU AI Act (Art. 5 & Annex III).',
    arguments: [{ name: 'document', description: 'Policy text or product specification', required: true }],
  },
  {
    name: 'compile-zero-trust-firewall',
    description: 'Validate firewall rules and compile hardened nftables (ct state invalid drop) + Kubernetes NetworkPolicy YAML via Sentinel 2.0.',
    arguments: [{ name: 'rules_json', description: 'JSON array of firewall rules (action, protocol, port, source_cidr)', required: true }],
  },
];

const RESOURCES = [
  {
    uri: 'dexmond://catalog/tools',
    name: 'Dexmond MCP Tool Catalog (75 Tools)',
    description: 'Live JSON catalog of all 75 annotated tools (all 44 live api.dexmond.com/mcp Unified API tools including SpaceXSI, OpenAI, Anthropic Claude, Google Gemini, Sentinel, MIE, AUTODRONE, ATLAS, plus 4 Google Cloud M4 read-only tools, legacy aliases & local loopback edge bridges).',
    mimeType: 'application/json',
  },
  {
    uri: 'dexmond://security/benchmark',
    name: 'Dexmond Adversarial Benchmark Metrics',
    description: 'Verified CI benchmark metrics (143 assertions, 25/25 Prompt Guard @ 0% FPR, 25/25 DLP @ 0% FPR, 17 CWE rules + TeslaForge physics & module safety invariants).',
    mimeType: 'application/json',
  },
  {
    uri: 'dexmond://modules/registry',
    name: 'Dexmond Operational Modules Discovery Registry',
    description: 'Live machine-readable registry of Dexmond operational modules, access classes, scopes & pricing (/api/v1/modules.php).',
    mimeType: 'application/json',
  },
];

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try { msg = JSON.parse(trimmed); } catch (_) { return; }

  const id = msg.id ?? null;
  const method = msg.method || '';

  if (method === 'initialize') {
    const reqProto = typeof msg.params?.protocolVersion === 'string' ? msg.params.protocolVersion : '';
    const negotiated = SUPPORTED_PROTOCOL_VERSIONS.includes(reqProto) ? reqProto : SUPPORTED_PROTOCOL_VERSIONS[0];
    return send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: negotiated,
        serverInfo: { name: 'dexmond-mcp', version: SERVER_VERSION },
        capabilities: { tools: {}, prompts: {}, resources: {} },
      },
    });
  }

  if (method === 'ping') {
    return send({ jsonrpc: '2.0', id, result: {} });
  }

  if (method === 'notifications/initialized') {
    return;
  }

  if (method === 'prompts/list') {
    return send({ jsonrpc: '2.0', id, result: { prompts: PROMPTS } });
  }

  if (method === 'prompts/get') {
    const pName = msg.params?.name;
    const pArgs = msg.params?.arguments || {};
    const promptDef = PROMPTS.find((p) => p.name === pName);
    if (!promptDef) {
      return send({ jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown prompt: ${pName}` } });
    }
    const templates = {
      'audit-pr-diff': `Audit the following PR diff using Dexmond MCP tools in sequence:\n1. Call dexmond_dlp_scan on the diff to detect leaked secrets/keys/PII.\n2. Call dexmond_security_review to detect OWASP/CWE vulnerabilities.\n3. If SQL is present, call dexmond_sqlalpha_audit.\nSummarize findings by severity with exact remediations.\n\nDIFF:\n${pArgs.diff || ''}`,
      'audit-sql-migration': `Call dexmond_sqlalpha_audit on the SQL below and report security_score, grade, missing ENABLE/FORCE RLS tables, permissive USING(true) policies, and RCE sinks:\n\n${pArgs.sql || ''}`,
      'gdpr-ai-act-review': `Call dexmond_law_gdpr_screen on the document below and summarize GDPR article gaps, EU AI Act Art. 5 prohibited practices, Annex III high-risk triggers, and concrete compliance fixes:\n\n${pArgs.document || ''}`,
      'compile-zero-trust-firewall': `Call dexmond_sentinel_policy_compile with default_inbound="deny" and these rules, then present warnings alongside both the compiled nftables_config and kubernetes_network_policy_yaml:\n\n${pArgs.rules_json || '[]'}`,
    };
    return send({
      jsonrpc: '2.0',
      id,
      result: {
        description: promptDef.description,
        messages: [{ role: 'user', content: { type: 'text', text: templates[pName] } }],
      },
    });
  }

  if (method === 'resources/list') {
    return send({ jsonrpc: '2.0', id, result: { resources: RESOURCES } });
  }

  if (method === 'resources/read') {
    const uri = msg.params?.uri;
    if (uri === 'dexmond://catalog/tools') {
      return send({
        jsonrpc: '2.0',
        id,
        result: {
          contents: [{
            uri,
            mimeType: 'application/json',
            text: JSON.stringify({ server: 'dexmond-mcp', version: SERVER_VERSION, tool_count: TOOLS.length, tools: TOOLS.map(({ name, service, operation, description }) => ({ name, service, operation, description })) }, null, 2),
          }],
        },
      });
    }
    if (uri === 'dexmond://security/benchmark') {
      return send({
        jsonrpc: '2.0',
        id,
        result: {
          contents: [{
            uri,
            mimeType: 'application/json',
            text: JSON.stringify({
              total_assertions: 148,
              prompt_guard_v2: { attacks_caught: '25/25', benign_fpr: '0.0%' },
              shield_dlp_v2: { detectors: 62, recall: '25/25', benign_fpr: '0.0%' },
              mie_malware_hashes: 29737,
              ai_security_review_v2_cwe_rules: 17,
              docs_url: 'https://dexmond.com/compare.html',
            }, null, 2),
          }],
        },
      });
    }
    if (uri === 'dexmond://modules/registry') {
      try {
        const res = await fetch(MODULES_URL, {
          redirect: 'error',
          headers: { Accept: 'application/json' },
          signal: AbortSignal.timeout(15000),
        });
        const text = await res.text();
        return send({ jsonrpc: '2.0', id, result: { contents: [{ uri, mimeType: 'application/json', text }] } });
      } catch (err) {
        return send({ jsonrpc: '2.0', id, result: { contents: [{ uri, mimeType: 'application/json', text: JSON.stringify({ error: String(err.message || err), fallback_url: MODULES_URL }) }] } });
      }
    }
    return send({ jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown resource URI: ${uri}` } });
  }

  if (method === 'tools/list') {
    return send({
      jsonrpc: '2.0',
      id,
      result: {
        tools: TOOLS.map((tool) => ({
          name: tool.name,
          description: tool.description,
          inputSchema: tool.inputSchema,
          annotations: buildToolAnnotations(tool),
        })),
      },
    });
  }

  if (method === 'tools/call') {
    const toolName = msg.params?.name;
    const toolArgs = msg.params?.arguments || {};
    const tool = TOOLS.find(t => t.name === toolName);
    if (!tool) {
      return send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${toolName}` } });
    }
    try {
      const result = await invokeDexmond(tool, toolArgs);
      return send({ jsonrpc: '2.0', id, result });
    } catch (err) {
      const rawMsg = String(err?.cause?.message || err?.message || err);
      const isRedirect = rawMsg.toLowerCase().includes('redirect');
      return send({
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: isRedirect ? 'REDIRECT_BLOCKED: HTTP redirects are forbidden.' : String(err.message || err) }],
        },
      });
    }
  }

  if (id !== null) {
    send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } });
  }
});

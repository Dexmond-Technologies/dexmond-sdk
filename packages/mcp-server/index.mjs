#!/usr/bin/env node
/**
 * Official Dexmond Technologies MCP Server v2.7.1 (Zero-Dependency stdio JSON-RPC 2.0)
 * Exposes the Full Dexmond Commercial & Unified API v1.4 Suite + Local Loopback Edge Bridges
 * (34 annotated tools, 4 prompts, 3 resources; MCP 2025-06-18 / 2025-03-26 / 2024-11-05)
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
    description: 'Discover model-agnostic Dexmond Unified API v1.4 tool schemas across all 21 commercial services in OpenAI, Claude, Gemini, or MCP format (GET /v1/tools, free, no API key required).',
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

async function invokeDexmond(tool, args) {
  if (tool.localBridge) {
    return invokeLocalBridge(tool.localBridge, args || {});
  }
  if (tool.publicDiscovery) {
    const qs = new URLSearchParams();
    if (args?.module) qs.set('module', String(args.module));
    if (args?.category) qs.set('category', String(args.category));
    if (args?.access_class) qs.set('access_class', String(args.access_class));
    const res = await fetch(`${MODULES_URL}${qs.toString() ? `?${qs}` : ''}`, { headers: { Accept: 'application/json' } });
    const text = await res.text();
    return { isError: !res.ok, content: [{ type: 'text', text }] };
  }
  if (tool.unifiedToolsDiscovery) {
    const qs = new URLSearchParams();
    qs.set('format', String(args?.format || 'mcp'));
    if (args?.module) qs.set('module', String(args.module));
    if (args?.tier) qs.set('tier', String(args.tier));
    const res = await fetch(`${UNIFIED_API_URL}/v1/tools?${qs.toString()}`, { headers: { Accept: 'application/json' } });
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
    const res = await fetch(`${UNIFIED_API_URL}/v1/execute`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Dexmond-Key': API_KEY,
        'X-API-Key': API_KEY,
        'Idempotency-Key': idem,
      },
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
    headers: {
      'Content-Type': 'application/json',
      'X-API-Key': API_KEY,
      'Idempotency-Key': idem,
    },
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

const SERVER_VERSION = '2.7.1';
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
    name: 'Dexmond MCP Tool Catalog (34 Tools)',
    description: 'Live JSON catalog of all 34 EU-hosted security, AI firewall, MCP audit, SQL, GDPR/AI Act, malware, AUTODRONE safety, Sentinel DPI, SBOM/LOD, StealthDrive, Attack-Path Solver, Unified API v1.4 discovery, and local loopback bridge tools.',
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
        const res = await fetch(MODULES_URL, { headers: { Accept: 'application/json' } });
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
      return send({ jsonrpc: '2.0', id, result: { isError: true, content: [{ type: 'text', text: String(err.message || err) }] } });
    }
  }

  if (id !== null) {
    send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } });
  }
});

# Official MCP Registry Security Benchmark (100 Public Servers)

- **Generated:** 2026-12-11T01:36:18.834Z
- **Source:** `https://registry.modelcontextprotocol.io/v0.1/servers`
- **Methodology:** Passive read-only audit of public Official MCP Registry manifests (zero code executed).
- **Reproduce locally:** `node scripts/benchmark_mcp_registry.mjs --limit 100`

## Aggregate Findings

| Metric | Value |
|---|---:|
| Unique Public MCP Servers Audited | **100** |
| Clean Servers (0 findings) | **24** (24%) |
| Servers with >=1 Finding | **76** (76%) |
| Mean Security Score | **97.72 / 100** |
| Grade Distribution | A: 100 · B: 0 · C: 0 · D: 0 · F: 0 |

## Findings Breakdown by Rule

| Rule ID | Occurrences |
|---|---:|
| `MCP_MISSING_REPOSITORY_PROVENANCE` | 76 |

## First 25 Audited Servers (Full 100-Server Dataset in JSON)

| Server Name | Version | Packaging | Grade (Score) | Findings |
|---|---|---|---|---:|
| `ac.compare/air-conditioners` | 1.0.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ac.inference.sh/mcp` | 1.0.0 | 0 pkg / 2 remote | **A** (97) | 1 |
| `ac.mizan/registry` | 1.2.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ac.snag/snag` | 1.0.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ac.tandem/docs-mcp` | 0.3.0 | 0 pkg / 1 remote | **A** (100) | 0 |
| `academy.apexai/apex-ai-academy` | 1.0.0 | 0 pkg / 1 remote | **A** (100) | 0 |
| `academy.ase/periodic-system` | 2026.4.1 | 0 pkg / 1 remote | **A** (97) | 1 |
| `academy.jasonlau/classes` | 1.0.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `academy.mycontent/google-ads` | 0.1.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `academy.serviceengineer/se-ai` | 1.0.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ad.apogee/apogee` | 1.1.0 | 0 pkg / 1 remote | **A** (100) | 0 |
| `ad.getle/leads` | 1.0.0 | 0 pkg / 1 remote | **A** (100) | 0 |
| `ad.inside/inside-ads` | 1.0.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ad.pantheon/mcp` | 1.0.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ad.spiral/spiral` | 1.0.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ad.tide/mcp` | 2.0.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ad.tributs/mcp` | 1.0.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ae.alexeysound/alexey-sound` | 1.0.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ae.beachclubs/mcp` | 0.2.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ae.begad/account` | 1.0.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ae.begad/shop` | 1.0.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ae.brainy.tax/uae-tax-rules` | 0.1.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ae.brainy.tipline/gta6` | 1.0.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ae.brainy/brainy-48` | 0.1.0 | 0 pkg / 1 remote | **A** (97) | 1 |
| `ae.brainy/grocery-prices` | 1.0.0 | 0 pkg / 1 remote | **A** (97) | 1 |

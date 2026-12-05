<#
.SYNOPSIS
  One-Command Local Loopback Edge Bridge Bootstrap for Dexmond MCP Server v2.5.0 (Windows PowerShell).
  Generates high-entropy 256-bit Bearer tokens, writes user-private ~/.dexmond/mcp-bridges.json,
  and prints exact startup & verification commands.
#>
$ErrorActionPreference = "Stop"

$ConfigDir = if ($env:DEXMOND_CONFIG_DIR) { $env:DEXMOND_CONFIG_DIR } else { Join-Path $HOME ".dexmond" }
$EnvFile   = Join-Path $ConfigDir "bridges.ps1"
$McpFile   = Join-Path $ConfigDir "mcp-bridges.json"

if (-not (Test-Path $ConfigDir)) {
    New-Item -ItemType Directory -Path $ConfigDir -Force | Out-Null
}

function New-HexToken {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    return ([System.BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
}

if (-not (Test-Path $EnvFile)) {
    $prolabTok   = New-HexToken
    $sentinelTok = New-HexToken
    $prolabLog   = Join-Path $ConfigDir "prolab_bridge_audit.jsonl"
    $sentinelLog = Join-Path $ConfigDir "sentinel_bridge_audit.jsonl"
    @"
# Dexmond Local Loopback Edge Bridge Environment (user-private — never commit!)
`$env:PROLAB_BRIDGE_URL       = "http://127.0.0.1:18765"
`$env:PROLAB_BRIDGE_TOKEN     = "$prolabTok"
`$env:PROLAB_ALLOW_MUTATIONS  = "false"
`$env:PROLAB_AUDIT_LOG        = "$prolabLog"

`$env:SENTINEL_BRIDGE_URL     = "http://127.0.0.1:18766"
`$env:SENTINEL_BRIDGE_TOKEN   = "$sentinelTok"
`$env:SENTINEL_ALLOW_ENFORCE  = "false"
`$env:SENTINEL_AUDIT_LOG      = "$sentinelLog"
"@ | Set-Content -Path $EnvFile -Encoding UTF8
    Write-Host "[OK] Created $EnvFile (read-only mode by default)." -ForegroundColor Green
} else {
    Write-Host "[OK] Preserved existing $EnvFile." -ForegroundColor Green
}

. $EnvFile

$apiKey = if ($env:DEXMOND_API_KEY) { $env:DEXMOND_API_KEY } else { "dx_live_REPLACE_WITH_YOUR_KEY" }
$mcpConfig = @{
    mcpServers = @{
        dexmond = @{
            command = "npx"
            args    = @("-y", "@dexmond/mcp-server@2.5.0")
            env     = @{
                DEXMOND_API_KEY       = $apiKey
                PROLAB_BRIDGE_URL     = $env:PROLAB_BRIDGE_URL
                PROLAB_BRIDGE_TOKEN   = $env:PROLAB_BRIDGE_TOKEN
                SENTINEL_BRIDGE_URL   = $env:SENTINEL_BRIDGE_URL
                SENTINEL_BRIDGE_TOKEN = $env:SENTINEL_BRIDGE_TOKEN
            }
        }
    }
}
$mcpConfig | ConvertTo-Json -Depth 6 | Set-Content -Path $McpFile -Encoding UTF8
Write-Host "[OK] Wrote MCP configuration snippet to $McpFile." -ForegroundColor Green

Write-Host "`nNext steps:" -ForegroundColor Cyan
Write-Host "  1. Load bridge env:      . `"$EnvFile`""
Write-Host "  2. Start ProLab bridge:  node C:\path\to\android-prolab\agent-bridge\bridge_server.mjs"
Write-Host "  3. Verify live:          npx @dexmond/sdk@3.5.2 doctor  (or: dexmond-py doctor)"

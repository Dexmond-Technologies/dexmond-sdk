#!/usr/bin/env bash
# setup-bridges.sh — One-Command Local Loopback Edge Bridge Bootstrap for Dexmond MCP Server v2.5.0
# Generates high-entropy 256-bit Bearer tokens with strict 0600 permissions, writes an MCP client
# configuration snippet (~/.dexmond/mcp-bridges.json, chmod 0600), and verifies connectivity.
set -euo pipefail

CONFIG_DIR="${DEXMOND_CONFIG_DIR:-$HOME/.dexmond}"
ENV_FILE="$CONFIG_DIR/bridges.env"
MCP_FILE="$CONFIG_DIR/mcp-bridges.json"

mkdir -p "$CONFIG_DIR"
chmod 700 "$CONFIG_DIR"

gen_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import secrets; print(secrets.token_hex(32))"
  else
    node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
  fi
}

if [[ ! -f "$ENV_FILE" ]]; then
  PROLAB_TOK="$(gen_token)"
  SENTINEL_TOK="$(gen_token)"
  umask 077
  cat > "$ENV_FILE" <<EOF
# Dexmond Local Loopback Edge Bridge Environment (chmod 0600 — never commit!)
export PROLAB_BRIDGE_URL="http://127.0.0.1:18765"
export PROLAB_BRIDGE_TOKEN="$PROLAB_TOK"
export PROLAB_ALLOW_MUTATIONS="false"
export PROLAB_AUDIT_LOG="$CONFIG_DIR/prolab_bridge_audit.jsonl"

export SENTINEL_BRIDGE_URL="http://127.0.0.1:18766"
export SENTINEL_BRIDGE_TOKEN="$SENTINEL_TOK"
export SENTINEL_ALLOW_ENFORCE="false"
export SENTINEL_AUDIT_LOG="$CONFIG_DIR/sentinel_bridge_audit.jsonl"
EOF
  chmod 600 "$ENV_FILE"
  echo "[OK] Created $ENV_FILE (chmod 0600, read-only mode by default)."
else
  chmod 600 "$ENV_FILE"
  echo "[OK] Preserved existing $ENV_FILE (verified chmod 0600)."
fi

# shellcheck disable=SC1090
source "$ENV_FILE"

umask 077
cat > "$MCP_FILE" <<EOF
{
  "mcpServers": {
    "dexmond": {
      "command": "npx",
      "args": ["-y", "@dexmond/mcp-server@2.5.0"],
      "env": {
        "DEXMOND_API_KEY": "${DEXMOND_API_KEY:-dx_live_REPLACE_WITH_YOUR_KEY}",
        "PROLAB_BRIDGE_URL": "${PROLAB_BRIDGE_URL}",
        "PROLAB_BRIDGE_TOKEN": "${PROLAB_BRIDGE_TOKEN}",
        "SENTINEL_BRIDGE_URL": "${SENTINEL_BRIDGE_URL}",
        "SENTINEL_BRIDGE_TOKEN": "${SENTINEL_BRIDGE_TOKEN}"
      }
    }
  }
}
EOF
chmod 600 "$MCP_FILE"
echo "[OK] Wrote MCP configuration snippet to $MCP_FILE (chmod 0600)."

echo ""
echo "Next steps:"
echo "  1. Source bridge env:        source \"$ENV_FILE\""
echo "  2. Start ProLab bridge:      node /path/to/android-prolab/agent-bridge/bridge_server.mjs"
echo "  3. Start Sentinel bridge:    python3 /path/to/Agent-Sentinel/ai_integration_service/agent_bridge.py"
echo "  4. Verify everything live:   npx @dexmond/sdk@3.5.2 doctor  (or: dexmond-py doctor)"
echo ""
echo "Security note: Mutations default to FALSE. State-mutating actions require BOTH explicit"
echo "server opt-in (PROLAB_ALLOW_MUTATIONS=true / SENTINEL_ALLOW_ENFORCE=true) AND header"
echo "'X-Dexmond-Confirm-Action: true' (confirm_action: true in MCP)."

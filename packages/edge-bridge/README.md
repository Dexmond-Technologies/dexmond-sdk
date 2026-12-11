# `@dexmond/edge-bridge`

Hardened, zero-dependency **`127.0.0.1`-only Loopback EdgeBridge Daemon** exposing strictly allowlisted local Sentinel firewall and Android ProLab read-only hooks to authorized local MCP/AI agents with zero public port exposure.

## Security Guarantees

- **Loopback-Only Bind:** Refuses `0.0.0.0`, `::`, or any non-loopback IP at startup (`EDGE_BRIDGE_NON_LOOPBACK_REFUSED`).
- **256-bit Bearer Auth:** Constant-time SHA-256 `crypto.timingSafeEqual` verification on `X-Edge-Token` / `Authorization: Bearer`.
- **Anti-DNS-Rebinding:** Rejects any `Host` header other than `127.0.0.1`, `localhost`, or `[::1]` (`403`).
- **Anti-CSRF Browser Refusal:** Rejects any request carrying a browser `Origin` header (`403`).
- **Allowlist-Only Operations:** Zero arbitrary shell execution (`shell: false` everywhere), strict Android serial validation (`/^[A-Za-z0-9._:-]{4,64}$/`), 64 KiB body cap, and per-minute rate limiting.

## Usage

```bash
# Start strictly on 127.0.0.1:8795 and write session token with mode 0600
node packages/edge-bridge/bin/dexmond-edge-bridge.mjs --port 8795 --token-file /tmp/dexmond-edge.token
```

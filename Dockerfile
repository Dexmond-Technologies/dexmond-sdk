# Root Dockerfile for Glama MCP introspection & container builds of @dexmond/mcp-server
FROM node:22-alpine

LABEL org.opencontainers.image.title="Dexmond MCP Server" \
      org.opencontainers.image.description="Official zero-dependency Dexmond Technologies MCP Server (79 annotated tools: all 47 live Unified API tools incl. I-10/I-31/I-32, CloudCut v2, 4 Google Cloud M4 tools & loopback edge bridges)" \
      org.opencontainers.image.url="https://dexmond.com/integrations.html" \
      org.opencontainers.image.source="https://github.com/Dexmond-Technologies/dexmond-sdk" \
      org.opencontainers.image.vendor="Dexmond Technologies Ltd" \
      org.opencontainers.image.version="2.9.0" \
      org.opencontainers.image.licenses="MIT" \
      io.modelcontextprotocol.server.name="com.dexmond/dexmond-mcp"

WORKDIR /app

COPY --chown=node:node packages/mcp-server/package.json packages/mcp-server/index.mjs packages/mcp-server/LICENSE packages/mcp-server/README.md packages/mcp-server/server.json ./

USER node

ENV NODE_ENV=production

ENTRYPOINT ["node", "/app/index.mjs"]

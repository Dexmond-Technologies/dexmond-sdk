FROM node:22-alpine

LABEL org.opencontainers.image.title="Dexmond MCP Server" \
      org.opencontainers.image.description="Official zero-dependency Dexmond Technologies MCP Server (85 annotated tools: all 47 live Unified API tools incl. I-10/I-31/I-32, CloudCut v2, 4 Google Cloud M4 tools, 6 DNSSEC Guardian tools & loopback edge bridges)" \
      org.opencontainers.image.url="https://dexmond.com/integrations.html" \
      org.opencontainers.image.source="https://github.com/Dexmond-Technologies/dexmond-sdk" \
      org.opencontainers.image.vendor="Dexmond Technologies Ltd" \
      org.opencontainers.image.version="2.9.0" \
      org.opencontainers.image.licenses="MIT" \
      io.modelcontextprotocol.server.name="com.dexmond/dexmond-mcp"

WORKDIR /app

COPY --chown=node:node package.json index.mjs LICENSE README.md server.json ./

USER node

ENV NODE_ENV=production

ENTRYPOINT ["node", "/app/index.mjs"]

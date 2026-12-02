# syntax=docker/dockerfile:1.7
# pPanel MCP server — production image (P13, docs/P13_MCP_CONTRACT.md, docs/MCP_ARCHITECTURE.md).
# Build context = repo root:
#   docker build -f apps/mcp/Dockerfile -t ppanel-mcp:$(cat VERSION) \
#     --build-arg PPANEL_VERSION=$(cat VERSION) --build-arg PPANEL_COMMIT=$(git rev-parse --short HEAD) .
# Runtime: non-root (uid 1001), read-only app files, `node dist/main.js`. The MCP server is an adapter over the
# Center API: no database, no Docker socket, no host access.

ARG NODE_IMAGE=node:22.23.5-alpine3.24@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a

FROM ${NODE_IMAGE} AS base
ENV PNPM_HOME=/pnpm \
    COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable && corepack prepare pnpm@10.33.0 --activate
WORKDIR /repo

# ---------------------------------------------------------------- build
FROM base AS build
COPY pnpm-workspace.yaml package.json pnpm-lock.yaml tsconfig.base.json ./
COPY apps/mcp/package.json apps/mcp/
COPY packages/shared-contracts/package.json packages/shared-contracts/
RUN --mount=type=cache,id=ppanel-pnpm-store,target=/pnpm/store \
    pnpm install --frozen-lockfile --filter @ppanel/mcp...
COPY packages/shared-contracts packages/shared-contracts
COPY apps/mcp apps/mcp
RUN pnpm --filter @ppanel/mcp build
# production dependency closure only
RUN --mount=type=cache,id=ppanel-pnpm-store,target=/pnpm/store \
    pnpm --filter @ppanel/mcp deploy --prod --legacy /out \
 && cd /out \
 && rm -rf src test tsconfig.json tsup.config.ts vitest.config.ts eslint.config.mjs Dockerfile \
 && rm -rf /out/dist && cp -r /repo/apps/mcp/dist /out/dist \
 && find /out/node_modules/.pnpm -type f \( -name '*.map' -o -name '*.d.ts' -o -name '*.d.mts' -o -name '*.d.cts' -o -name '*.md' \) -delete

# ---------------------------------------------------------------- runtime
FROM ${NODE_IMAGE} AS runtime
RUN apk add --no-cache tini \
 && addgroup -S -g 1001 ppanel \
 && adduser -S -D -H -u 1001 -G ppanel -h /nonexistent ppanel
WORKDIR /app
# app files stay root-owned and read-only for the service user
COPY --from=build /out/node_modules ./node_modules
COPY --from=build /out/package.json ./
COPY --from=build /out/dist ./dist

ARG PPANEL_VERSION=0.0.0-dev
ARG PPANEL_COMMIT=unknown
ARG PPANEL_BUILD_DATE=
ENV NODE_ENV=production \
    PPANEL_MCP_PORT=4200 \
    PPANEL_VERSION=${PPANEL_VERSION} \
    PPANEL_COMMIT=${PPANEL_COMMIT} \
    PPANEL_BUILD_DATE=${PPANEL_BUILD_DATE}
LABEL org.opencontainers.image.title="ppanel-mcp" \
      org.opencontainers.image.description="pPanel MCP server (Streamable HTTP adapter over the Center API)" \
      org.opencontainers.image.source="https://github.com/pepcompat/p-panel" \
      org.opencontainers.image.version="${PPANEL_VERSION}" \
      org.opencontainers.image.revision="${PPANEL_COMMIT}" \
      org.opencontainers.image.created="${PPANEL_BUILD_DATE}"
USER 1001:1001
EXPOSE 4200
HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=6 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PPANEL_MCP_PORT||4200)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["node", "--enable-source-maps", "dist/main.js"]

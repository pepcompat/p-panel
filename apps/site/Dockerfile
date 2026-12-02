# syntax=docker/dockerfile:1.7
# pPanel marketing + docs site: a static SPA served by Nginx.
# Build context = repo root:  docker build -f apps/site/Dockerfile -t ppanel-site:$(cat VERSION) .
# Run:                        docker run --rm -p 8080:8080 ppanel-site:$(cat VERSION)
# Runtime: nginx as uid 101 (the image's `nginx` user), listening on 8080, no root needed.

ARG NODE_IMAGE=node:22.23.5-alpine3.24@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
ARG NGINX_IMAGE=nginx:1.27-alpine

FROM ${NODE_IMAGE} AS build
ENV PNPM_HOME=/pnpm \
    COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable && corepack prepare pnpm@10.33.0 --activate
WORKDIR /repo
COPY pnpm-workspace.yaml package.json pnpm-lock.yaml tsconfig.base.json ./
COPY apps/site/package.json apps/site/
RUN --mount=type=cache,id=ppanel-pnpm-store,target=/pnpm/store \
    pnpm install --frozen-lockfile --filter @ppanel/site...
COPY apps/site apps/site
RUN pnpm --filter @ppanel/site build \
 && test -f apps/site/dist/index.html

FROM ${NGINX_IMAGE} AS runtime
ARG PPANEL_VERSION=0.0.0-dev
ARG PPANEL_COMMIT=unknown
LABEL org.opencontainers.image.title="ppanel-site" \
      org.opencontainers.image.description="pPanel website and documentation" \
      org.opencontainers.image.source="https://github.com/pepcompat/p-panel" \
      org.opencontainers.image.version="${PPANEL_VERSION}" \
      org.opencontainers.image.revision="${PPANEL_COMMIT}"
# replace the stock config (it listens on :80 and writes its pid under /var/run, both need root)
RUN rm -f /etc/nginx/conf.d/default.conf /docker-entrypoint.d/*
COPY apps/site/nginx.conf /etc/nginx/nginx.conf
COPY --from=build /repo/apps/site/dist /usr/share/nginx/html
USER 101:101
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
CMD ["nginx", "-g", "daemon off;"]

# @ppanel/site

The pPanel website: a landing page at `/` and the documentation at `/docs/<slug>`. It is a static single-page app
(Vite 7, React 19, react-router 7, Tailwind CSS 4). Docs pages are the Markdown files in `src/content/docs/`; the
content contract (front matter, sections, callouts, links) is `src/content/docs/README.md`.

Release strings (version, repository and release URLs, the install one-liner) live in one place: `src/config.ts`.
Bump `VERSION` there on every release.

## Local development

From the repository root (Node 22+, pnpm 10):

```bash
pnpm install
pnpm --filter @ppanel/site dev        # http://localhost:5173
```

Other scripts: `build`, `preview` (serves `dist/` on http://localhost:4173), `typecheck`, `lint`, `test` (vitest, for
the front-matter parser, nav builder and search).

Pages with missing or invalid front matter are skipped and reported with `[docs] skipped …` in the build output and the
browser console. `vite build` also warns about links to `/docs/<slug>` pages that do not exist. Neither fails the build.

For local experiments you can put pages in `src/content/docs/_dev/`. They show up in `pnpm dev` only and are never
part of a production build.

## Build

```bash
pnpm --filter @ppanel/site build      # type-checks, then writes apps/site/dist/
```

`dist/` is plain static files: `index.html`, hashed files under `assets/`, `favicon.svg`, `theme-init.js`,
`robots.txt` and `_redirects`. Every route (`/`, `/docs/...`, unknown paths) must be served `index.html`; the app
renders the 404 page itself, so unknown paths answer HTTP 200 with the "Page not found" page.

## Deploy

The site is part of a pnpm workspace, so installs must run against the root `pnpm-lock.yaml`.

### Vercel

`apps/site/vercel.json` holds the build settings and the SPA rewrite. In the Vercel project:

- **Root Directory**: `apps/site`. Keep "Include files outside the root directory in the Build Step" enabled (the
  default): the install needs the root `pnpm-lock.yaml` and `pnpm-workspace.yaml`.
- Framework, install, build and output settings come from `vercel.json`: framework `vite`, install
  `pnpm install --frozen-lockfile --filter @ppanel/site...` (pnpm finds the workspace root above `apps/site` and
  installs only the site and its dependencies), build `pnpm run build`, output `dist`.
- **Node.js version**: 22.x or later.
- Vercel chooses the pnpm major from the lockfile (`lockfileVersion: '9.0'` works with pnpm 9 and 10). To use exactly
  the `packageManager` version from the root `package.json` (`pnpm@10.33.0`), add the environment variable
  `ENABLE_EXPERIMENTAL_COREPACK=1`.

### Netlify

`public/_redirects` (`/* /index.html 200`) is copied into `dist/` and gives the SPA fallback. Site settings:

- **Base directory**: empty (the repository root, where `pnpm-lock.yaml` is). Netlify detects pnpm from the
  lockfile and runs `pnpm install` there.
- **Build command**: `pnpm --filter @ppanel/site build`
- **Publish directory**: `apps/site/dist`
- Environment: `NODE_VERSION=22` (or later).

### Any static host (S3, Cloudflare Pages, GitHub Pages behind a proxy, a plain web server)

Run the build and upload `apps/site/dist/`. Configure the host to answer unknown paths with `/index.html` (status 200)
and to cache `/assets/*` forever (file names are content-hashed). Serve `index.html` with `Cache-Control: no-cache`.
For Nginx, `apps/site/nginx.conf` is a complete working config.

### Docker

The image builds the site and serves it with Nginx as a non-root user on port 8080. Build from the **repo root**:

```bash
docker build -f apps/site/Dockerfile -t ppanel-site:$(cat VERSION) .
docker run --rm -p 8080:8080 ppanel-site:$(cat VERSION)   # http://localhost:8080
```

- The build stage installs only `@ppanel/site` and its dependencies (`pnpm install --frozen-lockfile --filter
@ppanel/site...`) and fails if `dist/index.html` is missing.
- The runtime stage is `nginx:1.27-alpine` with `nginx.conf` replacing the stock config: listens on 8080, runs as uid
  101, writes only to `/tmp` (works with `--read-only --tmpfs /tmp`), SPA fallback, long-lived caching for
  `/assets/`, security headers and a strict CSP (`script-src 'self'`; the pre-paint theme script is the external file
  `theme-init.js` for that reason).
- `GET /healthz` returns `ok`; the image `HEALTHCHECK` uses it.
- Put TLS in front of it (a reverse proxy or load balancer); the container speaks plain HTTP.

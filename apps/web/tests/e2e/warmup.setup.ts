/**
 * P14 flake fix: the mock suite runs against `next dev`, which compiles each route on its first hit.
 * Under full parallel load that first compile (5–20 s) used to exceed client-navigation waits. Global
 * setup requests every route pattern once, sequentially, before any spec starts.
 */
const PAGES = [
  '/login',
  '/overview',
  '/servers',
  '/servers/groups',
  '/servers/new',
  '/servers/x/overview',
  '/servers/x',
  '/applications',
  '/applications/x',
  '/applications/x/overview',
  '/deployments',
  '/deployments/new',
  '/deployments/x',
  '/approvals',
  '/imports',
  '/imports/x',
  '/incidents/x',
  '/network',
  '/network/connectivity',
  '/network/gateways',
  '/network/gateways/x',
  '/network/gateways/x/plans/y',
  '/network/inventory',
  '/network/providers',
  '/firewall',
  '/firewall/policies/x',
  '/firewall/rollouts/x',
  '/firewall/rollouts/new',
  '/ssh',
  '/plugins',
  '/plugins/x',
  '/plugins/x/install',
  '/runtimes',
  '/databases',
  '/monitoring',
  '/logs',
  '/backups',
  '/backups/runs/x',
  '/restore/new',
  '/alerts',
  '/ai-mcp',
  '/settings',
  '/settings/audit',
  '/settings/integrations',
  '/settings/security',
  '/settings/users',
  '/setup/2fa',
  '/oauth/consent',
];

export default async function warmup() {
  if (process.env.E2E_BASE_URL || process.env.E2E_SKIP_WARMUP) return;
  const base = 'http://localhost:3100';
  const t0 = Date.now();
  for (const p of PAGES) {
    try {
      await fetch(base + p, { signal: AbortSignal.timeout(120_000) }).then((r) => r.text());
    } catch {
      /* a slow or failing page is reported by its own spec */
    }
  }
  console.warn(`[e2e warmup] ${PAGES.length} routes compiled in ${Date.now() - t0} ms`);
}

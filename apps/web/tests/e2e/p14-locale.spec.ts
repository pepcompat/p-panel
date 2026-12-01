import { expect, test, type Page } from '@playwright/test';
import { en } from '../../src/i18n/en';
import { thDenylist } from '../i18n-curated';

// P14-02 TH pass (mock mode): every top-level route and every server-detail tab renders in Thai with
// no raw message key, no un-interpolated {placeholder} and no leftover everyday English UI label.
// Command output, logs, terminals and code are excluded (never translated by design).

const ROUTES = [
  '/overview',
  '/servers',
  '/servers/groups',
  '/servers/new',
  '/applications',
  '/deployments',
  '/deployments/new',
  '/approvals',
  '/imports',
  '/network',
  '/network/connectivity',
  '/network/gateways',
  '/network/inventory',
  '/network/providers',
  '/firewall',
  '/firewall/rollouts/new',
  '/ssh',
  '/plugins',
  '/runtimes',
  '/databases',
  '/monitoring',
  '/logs',
  '/backups',
  '/restore/new',
  '/alerts',
  '/ai-mcp',
  '/settings',
  '/settings/audit',
  '/settings/integrations',
  '/settings/security',
  '/settings/users',
];
// mirrors SERVER_TABS in src/lib/servers.ts (that module pulls '@/…' aliases Playwright does not map)
const SERVER_TABS = [
  'overview',
  'applications',
  'network',
  'terminal',
  'firewall',
  'software',
  'runtimes',
  'databases',
  'monitoring',
  'logs',
  'backups',
  'events',
  'settings',
];

const KEYS = Object.keys(en);
const DENY = thDenylist();

test.describe.configure({ mode: 'parallel' });
test.setTimeout(240_000);

async function signInTh(page: Page) {
  await page.addInitScript(() => localStorage.setItem('ppanel.lang', 'th'));
  await page.goto('/login?next=%2Foverview');
  await page.waitForLoadState('networkidle');
  // the login form is rendered in TH too: fill by input type, not by EN label
  await page.locator('input[autocomplete="username"]').first().fill('admin');
  await page.locator('input[type="password"]').first().fill('password');
  await page.locator('form button[type="submit"]').first().click();
  try {
    await expect(page).toHaveURL(/\/overview/, { timeout: 10_000 });
  } catch {
    await page.goto('/overview');
    await expect(page).toHaveURL(/\/overview/, { timeout: 20_000 });
  }
}

interface Finding {
  kind: 'raw-key' | 'placeholder' | 'english';
  text: string;
}

async function scan(page: Page): Promise<Finding[]> {
  return page.evaluate(
    ({ keys, deny }) => {
      const keySet = new Set(keys);
      const denySet = new Set(deny);
      const EXCLUDE =
        'pre, code, kbd, samp, textarea, script, style, [data-testid*="log"], [data-testid*="terminal"], .xterm, [aria-hidden="true"], [hidden]';
      const out: Array<{ kind: 'raw-key' | 'placeholder' | 'english'; text: string }> = [];
      const root = document.querySelector('main') ?? document.body;
      const scope = [root, document.querySelector('nav[aria-label]')].filter(Boolean) as Element[];
      for (const r of scope) {
        for (const el of Array.from(r.querySelectorAll('*'))) {
          if (el.closest(EXCLUDE)) continue;
          const style = window.getComputedStyle(el);
          if (style.display === 'none' || style.visibility === 'hidden') continue;
          const own = Array.from(el.childNodes)
            .filter((n) => n.nodeType === Node.TEXT_NODE)
            .map((n) => n.textContent ?? '')
            .join('')
            .replace(/\s+/g, ' ')
            .trim();
          const labels = [
            own,
            el.getAttribute('aria-label') ?? '',
            el.getAttribute('placeholder') ?? '',
          ]
            .map((s) => s.trim())
            .filter(Boolean);
          for (const s of labels) {
            if (keySet.has(s)) out.push({ kind: 'raw-key', text: s });
            else if (/\{[a-zA-Z]\w*\}/.test(s)) out.push({ kind: 'placeholder', text: s });
            else if (denySet.has(s)) out.push({ kind: 'english', text: s });
          }
        }
      }
      return out;
    },
    { keys: KEYS, deny: DENY },
  );
}

async function settle(page: Page) {
  await page.waitForLoadState('networkidle');
  await expect(page.locator('main')).toBeVisible({ timeout: 30_000 });
  // skeletons / loading states finish before the scan
  await expect(page.locator('main [aria-busy="true"]')).toHaveCount(0, { timeout: 20_000 });
}

async function visitAll(page: Page, urls: (id: string) => string[]) {
  await page.setViewportSize({ width: 1440, height: 1000 });
  await signInTh(page);
  expect(await page.evaluate(() => localStorage.getItem('ppanel.lang'))).toBe('th');
  let id = '';
  if (urls('').some((u) => u.includes('{server}'))) {
    await page.goto('/servers');
    await settle(page);
    const href = await page.getByRole('link', { name: 'db-prod-01' }).first().getAttribute('href');
    id = href!.split('/')[2]!;
  }
  const problems: string[] = [];
  for (const u of urls(id)) {
    const url = u.replace('{server}', id);
    await page.goto(url);
    await settle(page);
    await expect(page.locator('html')).toHaveAttribute('lang', 'th');
    for (const f of await scan(page)) problems.push(`${url} [${f.kind}] ${f.text}`);
  }
  expect([...new Set(problems)]).toEqual([]);
}

// four route chunks + the server tabs run on separate workers (each signs in on its own)
const CHUNKS = 4;
for (let c = 0; c < CHUNKS; c++) {
  const part = ROUTES.filter((_, i) => i % CHUNKS === c);
  test(`TH: top-level routes ${c + 1}/${CHUNKS} are translated`, async ({ page }) => {
    await visitAll(page, () => part);
  });
}

test('TH: every server-detail tab is translated', async ({ page }) => {
  await visitAll(page, () => SERVER_TABS.map((tab) => `/servers/{server}/${tab}`));
});

test('control: the same scan in EN flags the denylisted labels (detector is live)', async ({
  page,
}) => {
  expect(DENY.length).toBeGreaterThan(30);
  await page.setViewportSize({ width: 1440, height: 1000 });
  await signInTh(page);
  await page.evaluate(() => localStorage.setItem('ppanel.lang', 'en'));
  await page.addInitScript(() => localStorage.setItem('ppanel.lang', 'en'));
  await page.goto('/overview');
  await settle(page);
  const control = await scan(page);
  expect(control.filter((f) => f.kind === 'english').length).toBeGreaterThan(3);
});

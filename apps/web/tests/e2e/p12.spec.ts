import { expect, test, type Page } from '@playwright/test';

// P12 journeys in mock mode (NEXT_PUBLIC_API_MOCK=1): catalog honesty (unsupported / untrusted are
// not installable), the install wizard to a verified install, a PORT_IN_USE preflight block, a
// production plan with self-approval blocked and a second approver with step-up, rolled-back and
// manual-recovery states with their recovery steps, a database created without any password on
// screen, and runtimes with host-wide vs app-scoped Node side by side.
// Fixtures: src/mocks/p12-routes.ts (state in sessionStorage).

async function signIn(page: Page, user: string, next = '/overview') {
  await page.goto(`/login?next=${encodeURIComponent(next)}`);
  await page.waitForLoadState('networkidle');
  await page.getByLabel('Email').fill(user);
  await page.getByLabel('Password').fill('password');
  await page.getByRole('button', { name: 'Continue' }).click();
  if (user === 'superadmin') {
    await page.getByLabel('Digit 1 of 6').fill('123456');
    await page.getByRole('button', { name: 'Confirm' }).click();
  }
  const path = next.split('?')[0];
  try {
    await expect(page).toHaveURL((u) => u.pathname === path, { timeout: 10_000 });
  } catch {
    await page.goto(next);
    await expect(page).toHaveURL((u) => u.pathname === path, { timeout: 20_000 });
  }
}
const switchUser = (page: Page) =>
  page.evaluate(() => sessionStorage.removeItem('ppanel.mock.session'));
const pickTarget = (page: Page, name: string) =>
  page.getByTestId('target-option').filter({ hasText: name }).getByRole('checkbox').check();

test.beforeEach(async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1100 });
});

test('catalog: unsupported and untrusted entries are shown but not installable', async ({
  page,
}) => {
  test.setTimeout(90_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await signIn(page, 'superadmin', '/plugins');
  await expect(page.getByTestId('preview-banner')).toHaveCount(0);
  const card = (id: string) => page.locator(`[data-testid="plugin-card"][data-plugin="${id}"]`);
  await expect(card('fail2ban')).toHaveAttribute('data-installable', 'true', { timeout: 20_000 });
  await expect(card('fail2ban').getByTestId('install-link')).toBeVisible();
  await expect(card('nginx')).toHaveAttribute('data-installable', 'false');
  await expect(card('nginx').getByTestId('support')).toHaveText('unsupported');
  await expect(card('nginx').getByTestId('not-installable')).toContainText('no verified adapter');
  await expect(card('nginx').getByTestId('install-link')).toHaveCount(0);
  await expect(card('netdata').getByTestId('trust')).toHaveText('untrusted');
  await expect(card('netdata').getByTestId('trust-error')).toContainText('SIGNATURE_INVALID');
  await expect(card('netdata').getByTestId('install-link')).toHaveCount(0);
  await expect(card('php-fpm').getByTestId('installed-on')).toContainText('need recovery');
  // category filter + search
  await page.getByRole('button', { name: /^Databases/ }).click();
  await expect(card('postgresql')).toBeVisible();
  await expect(card('fail2ban')).toHaveCount(0);
  await page.getByRole('button', { name: /^All/ }).click();
  await page.getByLabel('Search the catalog').fill('mongo');
  await expect(page.getByTestId('plugin-card')).toHaveCount(1);
  await page.screenshot({ path: 'test-results/p12-catalog.png', fullPage: true });
  // the unsupported detail page has no install action either
  await page.goto('/plugins/nginx');
  await expect(page.getByRole('heading', { name: 'Nginx', level: 1 })).toBeVisible();
  await expect(page.getByTestId('not-installable')).toBeVisible();
  await expect(page.getByTestId('install-link')).toHaveCount(0);
  expect(errors).toEqual([]);
});

test('install wizard: targets → options → preflight → plan → run → verified install', async ({
  page,
}) => {
  test.setTimeout(120_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await signIn(page, 'superadmin', '/plugins/fail2ban');
  await page.getByTestId('install-link').click();
  await expect(page).toHaveURL(/\/plugins\/fail2ban\/install$/);
  await expect(page.getByTestId('wizard-stepper')).toBeVisible();
  await pickTarget(page, 'dev-01');
  await page.getByTestId('wizard-next').click();
  // typed options only
  await expect(page.getByLabel('Option banTime')).toHaveValue('1h');
  await expect(page.locator('textarea')).toHaveCount(0);
  await page.getByLabel('Option maxRetry').selectOption('3');
  await page.getByRole('button', { name: 'Run preflight' }).click();
  await expect(page).toHaveURL(/\/plugins\/fail2ban\/install\?plan=/);
  const target = page.locator('[data-testid="preflight-target"][data-server="dev-01"]');
  await expect(target).toHaveAttribute('data-blocked', 'false', { timeout: 20_000 });
  await expect(target).toContainText('Preflight passed');
  await page.getByTestId('wizard-next').click();
  await expect(page.getByTestId('plan-actions')).toContainText('apt-get install -y -- fail2ban');
  await expect(page.getByTestId('approval-note')).toContainText('No approval needed');
  await page.getByTestId('wizard-next').click();
  await page.getByTestId('plan-execute').click();
  const dlg = page.getByRole('dialog');
  await dlg.getByRole('button', { name: 'Install now…' }).click();
  await expect(dlg).toBeHidden();
  const result = page.getByTestId('plan-result');
  await expect(result).toHaveAttribute('data-tone', 'ok', { timeout: 30_000 });
  await expect(result).toContainText('Installed and verified on 1 server(s).');
  const op = page.locator('[data-testid="op-target"][data-server="dev-01"]');
  await expect(op.getByTestId('verify-checks')).toHaveAttribute('data-ok', 'true');
  await page.screenshot({ path: 'test-results/p12-installed.png', fullPage: true });
  await page.getByRole('link', { name: 'Back to the plugin' }).click();
  const inst = page.locator('[data-testid="installation"][data-server="dev-01"]');
  await expect(inst.getByTestId('install-state')).toHaveAttribute('data-state', 'installed');
  await expect(inst.getByTestId('install-state')).toHaveAttribute('data-tone', 'ok');
  expect(errors).toEqual([]);
});

test('PORT_IN_USE blocks PostgreSQL at preflight with the reason; nothing can run', async ({
  page,
}) => {
  test.setTimeout(90_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await signIn(page, 'superadmin', '/plugins/postgresql/install');
  await pickTarget(page, 'app-uat-01');
  await page.getByTestId('wizard-next').click();
  await expect(page.getByTestId('bind-note')).toContainText('localhost only');
  // bind any is never offered
  await expect(page.getByLabel('Option bind').locator('option')).toHaveText([
    'localhost',
    'private',
  ]);
  await page.getByRole('button', { name: 'Run preflight' }).click();
  const finding = page.locator('[data-testid="finding"][data-code="PORT_IN_USE"]');
  await expect(finding).toBeVisible({ timeout: 20_000 });
  await expect(finding).toContainText('docker-proxy');
  await expect(page.getByTestId('target-stopped')).toBeVisible();
  await expect(page.getByTestId('preflight-blocked')).toBeVisible();
  await expect(page.getByTestId('plan-status')).toHaveAttribute('data-status', 'blocked');
  await expect(page.getByTestId('wizard-next')).toBeDisabled();
  await page.screenshot({ path: 'test-results/p12-port-in-use.png', fullPage: true });
  expect(errors).toEqual([]);
});

test('production plan: warnings acknowledged, self-approval blocked, second approver with 2FA', async ({
  page,
}) => {
  test.setTimeout(150_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  // admin (ops_admin on production, no MFA) plans fail2ban on app-prod-02
  await signIn(page, 'admin', '/plugins/fail2ban/install');
  await pickTarget(page, 'app-prod-02');
  await page.getByTestId('wizard-next').click();
  await page.getByRole('button', { name: 'Run preflight' }).click();
  await expect(page.locator('[data-testid="finding"][data-code="SERVICE_EXISTS"]')).toBeVisible({
    timeout: 20_000,
  });
  const next = page.getByTestId('wizard-next');
  await expect(next).toBeDisabled();
  await page.getByRole('checkbox', { name: /SERVICE_EXISTS on app-prod-02/ }).check();
  await expect(next).toBeEnabled();
  await next.click();
  await expect(page.getByTestId('approval-note')).toContainText('production target');
  await page.getByTestId('wizard-next').click();
  await expect(page.getByTestId('self-approval-note')).toBeVisible();
  await expect(page.getByTestId('approve-self')).toBeDisabled();
  const url = page.url();
  await switchUser(page);

  // superadmin approves with 2FA, then runs it with 2FA (production)
  await signIn(page, 'superadmin', url.replace(/^https?:\/\/[^/]+/, ''));
  await page.getByRole('checkbox', { name: /SERVICE_EXISTS on app-prod-02/ }).check({
    timeout: 20_000,
  });
  await page.getByTestId('wizard-next').click();
  await page.getByTestId('wizard-next').click();
  await page.getByTestId('approve').click();
  let dlg = page.getByRole('dialog');
  await dlg.getByLabel('2FA code').fill('123456');
  await dlg.getByRole('button', { name: 'Approve…' }).click();
  await expect(dlg).toBeHidden();
  await expect(page.getByTestId('approved-by')).toContainText('Super Admin');
  await page.getByTestId('wizard-next').click();
  await page.getByTestId('plan-execute').click();
  dlg = page.getByRole('dialog');
  await dlg.getByLabel('2FA code').fill('123456');
  await dlg.getByRole('button', { name: 'Install now…' }).click();
  await expect(dlg).toBeHidden();
  await expect(page.getByTestId('plan-result')).toHaveAttribute('data-tone', 'ok', {
    timeout: 30_000,
  });
  await page.screenshot({ path: 'test-results/p12-approved-installed.png', fullPage: true });

  // superadmin's own fixture plan (host-wide Node.js on app-prod-01) can't be self-approved
  await page.goto('/plugins/nodejs-system');
  await page.getByTestId('open-plan').getByRole('link').click();
  await page.getByTestId('wizard-next').click();
  await expect(page.getByTestId('impact')).toContainText('storefront-web');
  await page.getByTestId('wizard-next').click();
  await expect(page.getByTestId('approve-self')).toBeDisabled();
  await expect(page.getByTestId('self-approval-note')).toBeVisible();
  expect(errors).toEqual([]);
});

test('rolled back and manual recovery: honest state with recovery steps; server card highlight', async ({
  page,
}) => {
  test.setTimeout(90_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await signIn(page, 'admin', '/plugins/fail2ban');
  const rb = page.locator('[data-testid="installation"][data-server="dev-01"]');
  await expect(rb.getByTestId('install-state')).toHaveAttribute('data-state', 'rolled_back', {
    timeout: 20_000,
  });
  await expect(rb.getByTestId('install-state')).not.toHaveAttribute('data-tone', 'ok');
  await expect(rb.getByTestId('recovery')).toContainText('dpkg state matches the pre-install');
  await expect(rb.locator('[data-testid="verify-check"][data-ok="false"]')).toContainText(
    'sshd jail present',
  );
  await page.screenshot({ path: 'test-results/p12-rolled-back.png', fullPage: true });
  await page.goto('/plugins/php-fpm');
  await expect(page.getByTestId('manual-summary')).toContainText('app-uat-01');
  const manual = page.locator('[data-testid="installation"][data-server="app-uat-01"]');
  await expect(manual.getByTestId('recovery')).toHaveAttribute('data-manual', 'true');
  await expect(manual.getByTestId('recovery')).toContainText('sudo dpkg --configure -a');
  await expect(manual.getByTestId('install-state')).toHaveAttribute('data-tone', 'crit');
  await page.goto('/servers');
  await expect(
    page.getByTestId('server-card').filter({ hasText: 'app-uat-01' }).getByTestId('sw-manual'),
  ).toContainText('manual recovery', { timeout: 20_000 });
  expect(errors).toEqual([]);
});

test('database: create without any password on screen; localhost/private bind shown', async ({
  page,
}) => {
  test.setTimeout(90_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await signIn(page, 'superadmin', '/databases');
  const inst = page.locator('[data-testid="db-instance"][data-server="dev-01"]');
  await expect(inst.getByTestId('db-bind')).toHaveText('localhost only', { timeout: 20_000 });
  await expect(
    page.locator('[data-testid="db-instance"][data-server="app-prod-02"]').getByTestId('db-bind'),
  ).toHaveText('private network only');
  await expect(inst.locator('[data-testid="db-row"][data-db="analytics"]')).toContainText(
    'no backup policy',
  );
  await inst.getByTestId('db-create').click();
  const dlg = page.getByRole('dialog');
  await expect(dlg.getByTestId('db-credential-note')).toContainText('No password to type or copy');
  await dlg.getByTestId('db-name').fill('Bad-Name');
  await expect(dlg.getByRole('button', { name: 'Create database' })).toBeDisabled();
  await dlg.getByTestId('db-name').fill('reports_dev');
  await dlg.getByLabel('Give the password to an application (optional)').selectOption({
    label: 'reports-dev',
  });
  await expect(dlg.getByTestId('db-reference-note')).toContainText('REPORTS_DEV_DB_PASSWORD');
  expect(await page.locator('input[type="password"]').count()).toBe(0);
  await dlg.getByRole('button', { name: 'Create database' }).click();
  await expect(dlg).toBeHidden();
  const row = inst.locator('[data-testid="db-row"][data-db="reports_dev"]');
  await expect(row.getByTestId('db-status')).toHaveAttribute('data-status', 'ready', {
    timeout: 20_000,
  });
  await expect(row).toContainText('password never shown');
  await expect(row).toContainText('REPORTS_DEV_DB_PASSWORD');
  expect(await page.locator('input[type="password"]').count()).toBe(0);
  await page.screenshot({ path: 'test-results/p12-databases.png', fullPage: true });
  expect(errors).toEqual([]);
});

test('runtimes: host-wide and app-scoped Node side by side; bound runtime removal → RUNTIME_IN_USE', async ({
  page,
}) => {
  test.setTimeout(90_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await signIn(page, 'superadmin', '/runtimes');
  await page.getByLabel('Server').selectOption({ label: 'dev-01 · development' });
  const host = page.getByTestId('rt-host');
  const app = page.getByTestId('rt-app');
  await expect(host.getByTestId('rt-node-system')).toContainText('node 18.19.1', {
    timeout: 20_000,
  });
  await expect(host.getByTestId('rt-node-system').getByTestId('scope')).toHaveAttribute(
    'data-scope',
    'host',
  );
  await expect(host.getByTestId('rt-node-system').getByTestId('unmanaged')).toBeVisible();
  const appNode = app.getByTestId('rt-node-app');
  await expect(appNode).toContainText('/opt/ppanel/runtimes/node/22.11.0');
  await expect(appNode.getByTestId('scope')).toHaveAttribute('data-scope', 'app');
  await expect(appNode).toContainText('shop-web-dev');
  await expect(page.locator('[data-testid="binding"][data-app="shop-web-dev"]')).toContainText(
    'app-scoped',
  );
  await appNode.getByTestId('rt-remove').click();
  await expect(page.getByTestId('runtime-in-use')).toContainText('shop-web-dev');
  await page.screenshot({ path: 'test-results/p12-runtimes.png', fullPage: true });
  // the same inventory on the server detail tab
  await page.goto('/servers');
  await page.getByRole('link', { name: 'dev-01' }).first().click();
  await page
    .getByRole('navigation', { name: 'Server sections' })
    .getByRole('link', { name: 'Runtimes' })
    .click();
  await expect(page.getByTestId('server-runtimes')).toBeVisible();
  await expect(page.getByTestId('rt-node-app')).toBeVisible();
  expect(errors).toEqual([]);
});

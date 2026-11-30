import { expect, test, type Page } from '@playwright/test';

// P11 journeys in mock mode (NEXT_PUBLIC_API_MOCK=1): firewall inventory, a blocked lockout plan, the
// safety wizard to "awaiting approval", self-approval blocked, approval + start with step-up and risk
// acknowledgement through canary → committed, a partially applied rollout retried, drift review with
// step-up and the DigitalOcean write toggle with step-up.
// Fixtures: src/mocks/p11-routes.ts (state in sessionStorage; plans evaluated by the shared validator).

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
const status = (page: Page) =>
  page.getByTestId('rollout-detail').getByTestId('rollout-status').first();

test.beforeEach(async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1100 });
});

test('inventory: per-server backends with capability badges, drift, DO separate; server card line', async ({
  page,
}) => {
  test.setTimeout(90_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await signIn(page, 'superadmin', '/firewall');
  await expect(page.getByTestId('preview-banner')).toHaveCount(0);
  const cards = page.getByTestId('fw-server-card');
  await expect(cards).toHaveCount(8, { timeout: 20_000 });
  const legacy = cards.filter({ hasText: 'web-legacy-02' });
  await expect(legacy.getByTestId('backend-kind')).toHaveText('UFW');
  await expect(cards.filter({ hasText: 'db-prod-01' }).getByTestId('drift')).toHaveAttribute(
    'data-drift',
    'unreviewed',
  );
  await expect(cards.filter({ hasText: 'dev-sandbox-02' })).toContainText('No firewall backend');
  await page.getByRole('tab', { name: 'DigitalOcean' }).click();
  await expect(page.getByTestId('cloud-fw')).toHaveCount(2);
  await expect(page.getByTestId('cloud-fw').first()).toContainText('DO Cloud Firewall');
  await page.screenshot({ path: 'test-results/p11-inventory.png', fullPage: true });
  await page.goto('/servers');
  const line = page
    .getByTestId('server-card')
    .filter({ hasText: 'db-prod-01' })
    .getByTestId('fw-line');
  await expect(line).toContainText('drift', { timeout: 20_000 });
  expect(errors).toEqual([]);
});

test('blocked lockout plan: LOCKOUT_SSH hard-blocks the wizard with the management path explained', async ({
  page,
}) => {
  test.setTimeout(90_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await signIn(page, 'superadmin', '/firewall?tab=policies');
  await page.getByRole('link', { name: 'uat-ssh-lockdown' }).click();
  await expect(page.getByRole('heading', { name: 'uat-ssh-lockdown', level: 1 })).toBeVisible();
  await expect(page.getByTestId('version-diff')).toContainText('ssh-center');
  await page.getByRole('link', { name: /Plan a rollout of this version/ }).click();
  await expect(page).toHaveURL(/\/firewall\/rollouts\/new\?policy=/);
  const next = page.getByTestId('wizard-next');
  await expect(next).toBeEnabled({ timeout: 20_000 });
  await next.click();
  await expect(page.getByTestId('wizard-target')).toHaveCount(2);
  await expect(page.getByTestId('external-preserved').first()).toBeVisible();
  await page.getByRole('button', { name: 'Next: impact' }).click();
  await expect(page.getByTestId('plan-blocked')).toBeVisible();
  await expect(page.getByText('Apply blocked: this plan would lock pPanel out')).toBeVisible();
  const lock = page.locator('[data-testid="finding"][data-code="LOCKOUT_SSH"]').first();
  await expect(lock).toContainText('Protected management path');
  await expect(page.getByTestId('no-override')).toBeVisible();
  await expect(page.getByTestId('wizard-next')).toBeDisabled();
  await page.screenshot({ path: 'test-results/p11-blocked.png', fullPage: true });
  expect(errors).toEqual([]);
});

test('wizard → awaiting approval; self-approval blocked; approval and start with step-up; canary first', async ({
  page,
}) => {
  test.setTimeout(150_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  // admin (ops_admin on production, no MFA) plans prod-web v3
  await signIn(page, 'admin', '/firewall/rollouts/new');
  await page
    .getByLabel('Policy', { exact: true })
    .selectOption({ label: 'prod-web · Host firewall' });
  await expect(page.getByLabel('Version', { exact: true })).toHaveValue('fwp-prod-web-v3');
  await page.getByTestId('wizard-next').click();
  const targets = page.getByTestId('wizard-target');
  await expect(targets).toHaveCount(3);
  await expect(
    targets.first().getByTestId('diff-added').filter({ hasText: 'redis-any' }),
  ).toHaveCount(1);
  await page.getByRole('button', { name: 'Next: impact' }).click();
  await expect(
    page.locator('[data-testid="finding"][data-code="DB_PORT_PUBLIC"]').first(),
  ).toBeVisible();
  const next = page.getByTestId('wizard-next');
  await expect(next).toBeDisabled();
  await page.getByRole('checkbox', { name: /DB_PORT_PUBLIC/ }).check();
  await expect(next).toBeEnabled();
  await next.click();
  await expect(page.getByTestId('approval-note')).toContainText('second person');
  await page.getByTestId('wizard-create').click();
  await expect(page).toHaveURL(/\/firewall\/rollouts\/fwr-/);
  const url = page.url();
  await expect(status(page)).toHaveAttribute('data-status', 'awaiting_approval');
  await expect(page.getByTestId('approve-self')).toBeDisabled();
  await expect(page.getByTestId('self-approval-note')).toBeVisible();
  await expect(page.getByTestId('start-blocked')).toBeDisabled();
  await switchUser(page);

  // superadmin: own awaiting rollout cannot be self-approved
  await signIn(page, 'superadmin', '/firewall/rollouts/fwr-web-v2');
  await expect(page.getByTestId('approve-self')).toBeDisabled({ timeout: 20_000 });
  await page.getByTestId('approve-self').locator('..').focus();
  await expect(page.getByRole('tooltip')).toContainText('cannot approve it');

  // …but approves admin's rollout with 2FA, then starts it with the acknowledgement + 2FA
  await page.goto(url);
  await page.getByRole('button', { name: 'Approve', exact: true }).click();
  let dlg = page.getByRole('dialog');
  await dlg.getByLabel('2FA code').fill('123456');
  await dlg.getByRole('button', { name: 'Approve', exact: true }).click();
  await expect(dlg).toBeHidden();
  await expect(page.getByTestId('approved-by')).toContainText('Super Admin');
  await expect(status(page)).toHaveAttribute('data-status', 'ready');
  await page.getByRole('button', { name: 'Start rollout' }).click();
  dlg = page.getByRole('dialog');
  const go = dlg.getByRole('button', { name: 'Start rollout' });
  await dlg.getByLabel('2FA code').fill('123456');
  await expect(go).toBeDisabled();
  await dlg.getByRole('checkbox', { name: /DB_PORT_PUBLIC/ }).check();
  await go.click();
  await expect(dlg).toBeHidden();
  // canary first: the other targets wait
  const rows = page.getByTestId('target-row');
  await expect(rows.first()).toContainText('canary');
  await expect(rows.nth(1)).toHaveAttribute('data-status', 'pending');
  await expect(status(page)).toHaveAttribute('data-status', 'completed', { timeout: 40_000 });
  await expect(status(page)).toHaveAttribute('data-tone', 'ok');
  for (let i = 0; i < 3; i++) await expect(rows.nth(i)).toHaveAttribute('data-status', 'committed');
  await page.screenshot({ path: 'test-results/p11-rollout-committed.png', fullPage: true });
  expect(errors).toEqual([]);
});

test('partially applied rollout is never green; retry completes it', async ({ page }) => {
  test.setTimeout(90_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await signIn(page, 'admin', '/firewall?tab=rollouts');
  const row = page.locator('[data-testid="rollout-row"][data-rollout="fwr-uat-partial"]');
  await expect(row.getByTestId('rollout-status')).toHaveAttribute('data-tone', 'warn', {
    timeout: 20_000,
  });
  await expect(row.getByTestId('rollout-status')).toContainText('partially applied · 1/2');
  await row.getByRole('link').first().click();
  await expect(page.getByTestId('partial-banner')).toContainText('1 of 2');
  const failed = page.locator('[data-testid="target-row"][data-server="worker-uat-01"]');
  await expect(failed).toContainText('POST_PROBE_FAILED');
  await expect(page.getByRole('button', { name: 'Restore' })).toBeVisible();
  await page.screenshot({ path: 'test-results/p11-partial.png', fullPage: true });
  await page.getByRole('button', { name: 'Retry failed' }).click();
  const dlg = page.getByRole('dialog');
  await dlg.getByRole('button', { name: 'Retry failed' }).click();
  await expect(dlg).toBeHidden();
  await expect(status(page)).toHaveAttribute('data-status', 'completed', { timeout: 30_000 });
  await expect(page.getByTestId('partial-banner')).toHaveCount(0);
  await expect(failed).toHaveAttribute('data-status', 'committed');
  expect(errors).toEqual([]);
});

test('drift: blocks plans until reviewed with step-up on the server Firewall tab', async ({
  page,
}) => {
  test.setTimeout(120_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await signIn(page, 'superadmin', '/firewall/rollouts/new?policy=fwp-db&version=fwp-db-v2');
  await page.getByTestId('wizard-next').click();
  await page.getByRole('button', { name: 'Next: impact' }).click();
  await expect(page.locator('[data-testid="finding"][data-code="DRIFT_UNREVIEWED"]')).toBeVisible();
  await expect(page.getByTestId('wizard-next')).toBeDisabled();

  await page.goto('/firewall');
  await page
    .getByTestId('fw-server-card')
    .filter({ hasText: 'db-prod-01' })
    .getByRole('link', { name: 'db-prod-01' })
    .click();
  await expect(page).toHaveURL(/\/servers\/.+\/firewall$/);
  await expect(page.getByTestId('drift-banner')).toBeVisible({ timeout: 20_000 });
  await expect(page.getByTestId('server-diff')).toContainText('manual-hotfix');
  await expect(page.getByTestId('external-rules')).toContainText('f2b-table');
  await page.getByRole('button', { name: 'Review drift' }).click();
  const dlg = page.getByRole('dialog');
  const confirm = dlg.getByRole('button', { name: 'Record review' });
  await dlg.getByLabel('2FA code').fill('123456');
  await expect(confirm).toBeDisabled();
  await dlg.getByLabel('What did you check?').fill('on-call hotfix, superseded by db-private v2');
  await confirm.click();
  await expect(dlg).toBeHidden();
  await expect(page.getByTestId('drift-reviewed')).toContainText('Super Admin');
  await page.screenshot({ path: 'test-results/p11-drift.png', fullPage: true });

  await page.goto('/firewall/rollouts/new?policy=fwp-db&version=fwp-db-v2');
  await page.getByTestId('wizard-next').click();
  await page.getByRole('button', { name: 'Next: impact' }).click();
  await expect(page.locator('[data-testid="finding"][data-code="DRIFT_UNREVIEWED"]')).toHaveCount(
    0,
  );
  await expect(page.getByTestId('plan-blocked')).toHaveCount(0);
  expect(errors).toEqual([]);
});

test('DigitalOcean: read only until writes are enabled with a strong warning and step-up', async ({
  page,
}) => {
  test.setTimeout(90_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await signIn(page, 'superadmin', '/firewall?tab=cloud');
  const state = page.getByTestId('cloud-write-state');
  await expect(state).toHaveAttribute('data-enabled', 'false', { timeout: 20_000 });
  await expect(page.getByTestId('cloud-fw').first()).toContainText('read only');
  await page.getByRole('button', { name: 'Enable firewall writes…' }).click();
  const dlg = page.getByRole('dialog');
  await expect(dlg.getByRole('alert')).toContainText('cut every droplet');
  const confirm = dlg.getByRole('button', { name: 'Enable writes' });
  await expect(confirm).toBeDisabled();
  await dlg.getByLabel('2FA code').fill('123456');
  await confirm.click();
  await expect(dlg).toBeHidden();
  await expect(state).toHaveAttribute('data-enabled', 'true');
  await expect(state).toHaveText('writes enabled');
  await page.getByRole('radio', { name: 'TH' }).click();
  await expect(page.getByRole('tab', { name: 'นโยบาย' })).toBeVisible();
  await page.screenshot({ path: 'test-results/p11-cloud-th.png', fullPage: true });
  expect(errors).toEqual([]);
});

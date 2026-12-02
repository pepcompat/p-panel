import { expect, test, type Page } from '@playwright/test';

// 0.9.0-rc.2 gap closure (API_CONTRACTS §16) in mock mode: Approval Inbox lists Nginx revisions from
// the fleet route, backup repository creation + server access, container configuration edit
// (happy path and a version conflict). Assertions target rows / test ids, never panel text.

const SHOP_API = '01934f2a-c001-7000-8000-000000000001';
const PENDING_REVISION = '01934f2a-7e01-7000-8000-000000000005';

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

test('Approval Inbox lists a pending Nginx revision from GET /nginx-revisions', async ({
  page,
}) => {
  await signIn(page, 'superadmin', '/approvals');
  const row = page.locator(
    `[data-testid="pending-revision"][data-revision-id="${PENDING_REVISION}"]`,
  );
  await expect(row).toBeVisible({ timeout: 20_000 });
  await expect(row.getByRole('cell').nth(0)).toHaveText('secure-example-lab');
  await expect(row.getByRole('cell').nth(1)).toContainText('app-uat-01');
  await expect(row.getByRole('cell').nth(3)).toHaveText('Ops Admin');
  await expect(row.getByTestId('revision-can-approve')).toHaveAttribute('data-can', 'true');
  await row.getByRole('link', { name: 'Review →' }).click();
  await expect(page).toHaveURL(/\/applications\/01934f2a-a991-7000-8000-000000000003\/nginx$/);
});

test('create a backup repository, then give a server access', async ({ page }) => {
  await signIn(page, 'superadmin', '/backups?tab=repositories');
  await page.getByTestId('repo-new').click();
  const form = page.getByTestId('repo-create-form');
  await form.getByTestId('repo-name').fill('offsite-lab-2');
  await form.getByTestId('repo-base-url').fill('ftp://wrong');
  await page.getByTestId('repo-create-submit').click();
  await expect(form.getByRole('alert')).toHaveText(
    'Use http(s)://host[:port]/ with no path or credentials.',
  );
  await form.getByTestId('repo-base-url').fill('https://backup2.lab.internal:8000/');
  await page.getByTestId('repo-create-submit').click();
  await expect(form).toBeHidden();
  const card = page.locator('[data-testid="repo-card"]').filter({
    has: page.getByRole('heading', { name: 'offsite-lab-2', exact: true }),
  });
  await expect(card).toBeVisible();
  await expect(card.getByTestId('access-empty')).toBeVisible();

  await card.getByTestId('access-add').click();
  const access = page.getByTestId('access-form');
  await access.getByTestId('access-server').selectOption({ label: 'app-uat-01' });
  await expect(access.getByTestId('access-rest-user')).toHaveValue('app-uat-01');
  await access.getByTestId('access-rest-password').fill('a-long-rest-password');
  await page.getByTestId('access-submit').click();
  await expect(access).toBeHidden();
  const row = card.locator('[data-testid="repo-access"][data-server="app-uat-01"]');
  await expect(row).toBeVisible();
  await expect(row.getByTestId('repo-not-initialized')).toBeVisible();
});

test('edit a container app configuration (applies on next deploy)', async ({ page }) => {
  await signIn(page, 'superadmin', `/applications/${SHOP_API}/settings`);
  const card = page.getByTestId('container-config');
  await card.getByTestId('cfg-edit').click();
  await expect(card.getByTestId('cfg-notice')).toBeVisible();
  await card.getByTestId('cfg-port').fill('9090');
  await card.getByTestId('cfg-memory').fill('1024');
  await card.getByTestId('cfg-save').click();
  await expect(card.getByTestId('cfg-form')).toBeHidden();
  await expect(card.getByTestId('cfg-edit')).toBeVisible();
  await expect(card.locator('dd').nth(1)).toHaveText('9090');
  await expect(card.locator('dd').nth(3)).toHaveText('1024 MiB · 1 vCPU');
});

test('container configuration: a concurrent edit → 409 → reloaded → save again', async ({
  page,
}) => {
  await signIn(page, 'superadmin', `/applications/${SHOP_API}/settings`);
  const card = page.getByTestId('container-config');
  await card.getByTestId('cfg-edit').click();
  await card.getByTestId('cfg-port').fill('8181');
  // mock-only hook: someone else's edit lands right before ours
  await page.evaluate(() => sessionStorage.setItem('ppanel.mock.containerConflictOnce', '1'));
  await card.getByTestId('cfg-save').click();
  await expect(card.getByTestId('cfg-conflict')).toBeVisible();
  await expect(card.getByTestId('cfg-port')).toHaveValue('8181');
  await card.getByTestId('cfg-save').click();
  await expect(card.getByTestId('cfg-form')).toBeHidden();
  await expect(card.locator('dd').nth(1)).toHaveText('8181');
});

import { expect, test, type Page } from '@playwright/test';

// P14 (SEC-P14-01) in mock mode: granting or removing a role binding asks for a fresh 2FA code
// (X-Step-Up) every time; without it the confirm button stays disabled and the API (here the in-page
// mock adapter, which enforces the same rule) refuses.
async function signIn(page: Page, next: string) {
  await page.goto(`/login?next=${encodeURIComponent(next)}`);
  await page.waitForLoadState('networkidle');
  await page.getByLabel('Email').fill('superadmin');
  await page.getByLabel('Password').fill('password');
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByLabel('Digit 1 of 6').fill('123456');
  await page.getByRole('button', { name: 'Confirm' }).click();
  try {
    await expect(page).toHaveURL((u) => u.pathname === next, { timeout: 10_000 });
  } catch {
    await page.goto(next);
    await expect(page).toHaveURL((u) => u.pathname === next, { timeout: 20_000 });
  }
}

test('role binding add / remove needs the 2FA code (step-up)', async ({ page }) => {
  test.setTimeout(90_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await signIn(page, '/settings/users');
  const row = page.getByRole('row').filter({ hasText: 'dev@ppanel.local' });
  await expect(row).toBeVisible({ timeout: 20_000 });

  // add: confirm disabled until a 6-digit code is entered; the request carries X-Step-Up
  await row.getByRole('button', { name: '+ Role binding' }).click();
  const add = page.getByRole('dialog');
  await expect(add.getByText(/fresh code from your authenticator/)).toBeVisible();
  const submit = add.getByRole('button', { name: 'Add binding' });
  await expect(submit).toBeDisabled();
  await add.getByLabel('Role').selectOption('viewer');
  await add.getByLabel('2FA code').fill('123456');
  await expect(submit).toBeEnabled();
  // the mock adapter (in-page) refuses the call without a valid X-Step-Up, like the Center
  await submit.click();
  await expect(add).toBeHidden();
  await expect(row.getByRole('button', { name: /Remove binding Viewer/ })).toBeVisible();

  // remove: same rule
  await row.getByRole('button', { name: /Remove binding Viewer/ }).click();
  const rm = page.getByRole('dialog');
  const confirm = rm.getByRole('button', { name: 'Confirm' });
  await expect(confirm).toBeDisabled();
  await rm.getByLabel('2FA code').fill('123456');
  await confirm.click();
  await expect(rm).toBeHidden();
  await expect(row.getByRole('button', { name: /Remove binding Viewer/ })).toHaveCount(0);
  expect(errors).toEqual([]);
});

test('TH: the step-up hint is translated', async ({ page }) => {
  await signIn(page, '/settings/users');
  await page.getByRole('radio', { name: 'TH' }).click();
  const row = page.getByRole('row').filter({ hasText: 'dev@ppanel.local' });
  await row.getByRole('button').last().click();
  await expect(page.getByRole('dialog').getByText(/Authenticator ทุกครั้ง/)).toBeVisible();
});

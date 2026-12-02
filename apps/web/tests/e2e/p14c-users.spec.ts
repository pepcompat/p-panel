import { expect, test, type Page } from '@playwright/test';

// 0.9.0-rc.4 in mock mode: Settings → Users & roles → Add user. Creating a user needs a fresh 2FA
// code (X-Step-Up, SEC-P14-01) like role bindings; the in-page mock adapter enforces the same rule
// and validates the body with the shared createUserSchema.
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

test('add user with an initial role binding (step-up) and see it in the list', async ({ page }) => {
  test.setTimeout(90_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  const password = 'e2e-initial-password-1';
  const sent: string[] = [];
  page.on('console', (m) => sent.push(m.text()));

  await signIn(page, '/settings/users');
  const rows = page.getByTestId('user-row');
  await expect(rows.first()).toBeVisible({ timeout: 20_000 });
  const before = await rows.count();
  await expect(
    page.locator('[data-testid="user-row"][data-email="new.person@ppanel.local"]'),
  ).toHaveCount(0);

  await page.getByTestId('add-user').click();
  const dialog = page.getByRole('dialog');
  const submit = dialog.getByTestId('create-user-submit');
  await dialog.getByLabel('Display name').fill('New Person');
  await dialog.getByLabel('Email').fill('New.Person@ppanel.local');
  await dialog.getByLabel('Initial password').fill(password);
  await dialog.getByLabel('Initial role (optional)').selectOption('viewer');
  await dialog.getByLabel('Scope', { exact: true }).selectOption('environment');
  await dialog.getByLabel('Scope target').selectOption('uat');
  // no code yet: cannot submit
  await expect(submit).toBeDisabled();
  await dialog.getByLabel('2FA code').fill('123456');
  await expect(submit).toBeEnabled();
  await submit.click();
  await expect(dialog).toBeHidden();

  const row = page.locator('[data-testid="user-row"][data-email="new.person@ppanel.local"]');
  await expect(row).toBeVisible();
  await expect(rows).toHaveCount(before + 1);
  await expect(row.getByRole('button', { name: /Remove binding Viewer/ })).toBeVisible();

  // a second create with the same email is refused (409) and the dialog stays open
  await page.getByTestId('add-user').click();
  const again = page.getByRole('dialog');
  await again.getByLabel('Display name').fill('Duplicate');
  await again.getByLabel('Email').fill('new.person@ppanel.local');
  await again.getByLabel('Initial password').fill(password);
  await again.getByLabel('2FA code').fill('123456');
  await again.getByTestId('create-user-submit').click();
  await expect(again.getByRole('alert').filter({ hasText: 'HTTP 409' })).toBeVisible();
  await again.getByRole('button', { name: 'Cancel' }).click();
  await expect(again).toBeHidden();
  await expect(rows).toHaveCount(before + 1);

  // the password never reaches the console or the DOM after close
  expect(sent.some((s) => s.includes(password))).toBe(false);
  expect(await page.content()).not.toContain(password);
  expect(errors).toEqual([]);
});

import { expect, test, type Page } from '@playwright/test';

// P13 journeys in mock mode (NEXT_PUBLIC_API_MOCK=1): an AI client created with its secret shown
// exactly once, a client revoked with typed confirmation + 2FA, a policy edited with step-up, the
// Approval Inbox (owner of the requesting AI client blocked, requester blocked, a second person
// approves with 2FA, the AI timeline then shows the human approval and Center execution), an
// invalidated request that offers no approve control, the OAuth consent page and a denied tool
// call with its evidence. Fixtures: src/mocks/p13-routes.ts (state in sessionStorage).

// fixture ids (src/mocks/p13-routes.ts P13_IDS)
const ID = {
  claude: '01934f2a-a13c-7000-8000-000000000001',
  uatBot: '01934f2a-a13c-7000-8000-000000000003',
  hermes: '01934f2a-a13c-7000-8000-000000000004',
  legacy: '01934f2a-a13c-7000-8000-000000000005',
  aprPending: '01934f2a-a13a-7000-8000-000000000001',
  aprInvalid: '01934f2a-a13a-7000-8000-000000000002',
  aprConsumed: '01934f2a-a13a-7000-8000-000000000003',
  aprExpired: '01934f2a-a13a-7000-8000-000000000004',
  aprUser: '01934f2a-a13a-7000-8000-000000000005',
  depPending: '01934f2a-a13d-7000-8000-000000000002',
  depLegacy: '01934f2a-a13d-7000-8000-000000000009',
  invDenied: '01934f2a-a13e-7000-8000-000000000004',
  invProdReq: '01934f2a-a13e-7000-8000-000000000003',
  consent: '01934f2a-a13f-7000-8000-000000000001',
};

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
const card = (page: Page, id: string) =>
  page.locator(`[data-testid="client-card"][data-client="${id}"]`);
const item = (page: Page, id: string) =>
  page.locator(`[data-testid="approval-item"][data-id="${id}"]`);

test.beforeEach(async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1100 });
});

test('AI agents: create a client, secret shown once then gone; revoke with 2FA', async ({
  page,
}) => {
  test.setTimeout(120_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await signIn(page, 'superadmin', '/ai-mcp?tab=agents');
  await expect(page.getByTestId('preview-banner')).toHaveCount(0);
  await expect(card(page, ID.hermes)).toHaveAttribute('data-status', 'disabled', {
    timeout: 20_000,
  });
  await expect(card(page, ID.legacy)).toHaveAttribute('data-status', 'revoked');
  await expect(
    card(page, ID.legacy).locator(
      '[data-testid="client-rotate"], [data-testid="client-disable"], [data-testid="client-enable"], [data-testid="client-revoke"]',
    ),
  ).toHaveCount(0);

  await page.getByTestId('new-client').click();
  const wiz = page.getByTestId('client-wizard');
  await wiz.getByLabel('Name').fill('E2E release bot');
  await wiz.getByTestId('wizard-next').click();
  await wiz.getByTestId('scope-option-deploy:uat').getByRole('checkbox').check();
  await wiz.getByTestId('scope-option-logs:read').getByRole('checkbox').check();
  await wiz.getByTestId('wizard-next').click();
  await wiz.getByTestId('wizard-next').click();
  await expect(wiz.getByTestId('wizard-review')).toContainText('deploy:uat');
  await expect(
    wiz.locator('[data-testid="scope-row"][data-scope="deploy:uat"] [data-risk]'),
  ).toHaveAttribute('data-risk', 'HIGH');
  await wiz.getByTestId('wizard-create').click();
  const dlg = page.getByRole('dialog');
  const confirm = dlg.getByRole('button', { name: 'Create client' });
  await expect(confirm).toBeDisabled();
  await dlg.getByLabel('2FA code').fill('123456');
  await confirm.click();
  await expect(dlg).toBeHidden();

  const panel = page.getByTestId('one-time-secret');
  await expect(panel).toBeVisible();
  const secret = (await panel.getByTestId('secret-value').innerText()).trim();
  expect(secret).toMatch(/^ppmcp_[A-Za-z0-9]{40}$/);
  await page.screenshot({ path: 'test-results/p13-secret-once.png', fullPage: true });
  await panel.getByTestId('secret-done').click();
  await expect(page.getByTestId('one-time-secret')).toHaveCount(0);
  expect(await page.content()).not.toContain(secret);
  const stored = await page.evaluate(() =>
    JSON.stringify({ s: { ...sessionStorage }, l: { ...localStorage } }),
  );
  expect(stored).not.toContain(secret);
  const created = page.getByTestId('client-card').filter({ hasText: 'E2E release bot' });
  await expect(created).toHaveAttribute('data-status', 'active');
  await page.reload();
  await expect(page.getByTestId('client-card').filter({ hasText: 'E2E release bot' })).toBeVisible({
    timeout: 20_000,
  });
  expect(await page.content()).not.toContain(secret);

  // revoke the UAT bot: typed confirmation + 2FA
  await card(page, ID.uatBot).getByTestId('client-revoke').click();
  const rdlg = page.getByRole('dialog');
  const revoke = rdlg.getByRole('button', { name: 'Revoke permanently' });
  await rdlg.getByLabel('2FA code').fill('123456');
  await expect(revoke).toBeDisabled();
  await rdlg.getByLabel(/Type “Nightly UAT bot” to confirm/).fill('Nightly UAT bot');
  await revoke.click();
  await expect(rdlg).toBeHidden();
  await expect(card(page, ID.uatBot)).toHaveAttribute('data-status', 'revoked');
  await expect(page.getByTestId('client-action-result')).toContainText(
    'queued deployment(s) cancelled; running ones finish',
  );
  expect(errors).toEqual([]);
});

test('connections: copy-safe snippets contain placeholders, never a secret', async ({ page }) => {
  test.setTimeout(90_000);
  await signIn(page, 'superadmin', '/ai-mcp');
  const snips = page.getByTestId('snippet');
  await expect(snips.first()).toBeVisible({ timeout: 20_000 });
  await expect(page.getByTestId('mcp-endpoint')).toContainText('2025-11-25');
  await page.getByLabel('Snippets for').selectOption({ label: 'Claude Code — release' });
  const tokenSnippet = page.locator('[data-testid="snippet"][data-kind="token"]');
  await expect(tokenSnippet).toContainText(`client_id=${ID.claude}`);
  await expect(tokenSnippet).toContainText('$PPANEL_MCP_CLIENT_SECRET');
  const text = await page.getByTestId('mcp-snippets').innerText();
  expect(text).not.toMatch(/ppmcp_[A-Za-z0-9]{8,}|eyJ[A-Za-z0-9_-]{8,}/);
});

test('policies: edit the production policy to dry run with step-up', async ({ page }) => {
  test.setTimeout(90_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await signIn(page, 'superadmin', '/ai-mcp?tab=policies');
  const row = page.locator(`[data-testid="policy-row"][data-client="${ID.claude}"]`);
  const prod = row.locator('[data-testid="policy-cell"][data-env="production"]');
  await expect(prod.getByTestId('policy-mode')).toHaveAttribute('data-mode', 'active', {
    timeout: 20_000,
  });
  await expect(row.locator('[data-testid="policy-cell"][data-env="development"]')).toContainText(
    'Not one of the client’s environments',
  );
  await prod.getByTestId('policy-edit').click();
  const dlg = page.getByRole('dialog');
  await expect(dlg.getByTestId('policy-editor')).toContainText('w3_deployment_create');
  await dlg.getByRole('radio', { name: 'Dry run' }).click();
  const save = dlg.getByRole('button', { name: 'Save policy' });
  await expect(save).toBeDisabled();
  await dlg.getByLabel('2FA code').fill('123456');
  await save.click();
  await expect(dlg).toBeHidden();
  await expect(page.getByTestId('policy-saved')).toContainText('Dry run');
  await expect(prod.getByTestId('policy-mode')).toHaveAttribute('data-mode', 'dry_run');
  await page.screenshot({ path: 'test-results/p13-policies.png', fullPage: true });
  expect(errors).toEqual([]);
});

test('approval inbox: owner and requester blocked; a second person approves with 2FA', async ({
  page,
}) => {
  test.setTimeout(150_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  // admin owns the AI client that requested the checkout-web production deploy
  await signIn(page, 'admin', '/approvals');
  await item(page, ID.aprPending).click({ timeout: 20_000 });
  const detail = page.getByTestId('approval-detail');
  await expect(detail).toContainText('AI proposed');
  await expect(detail.getByTestId('requester')).toContainText('AI: Claude Code — release');
  await expect(detail.getByTestId('approve-blocked')).toHaveAttribute('data-reason', 'owner');
  await expect(detail.getByTestId('approve')).toHaveCount(0);
  await expect(detail.getByTestId('expiry')).toHaveAttribute('data-expired', 'false');
  await page.screenshot({ path: 'test-results/p13-owner-blocked.png', fullPage: true });
  await switchUser(page);

  // superadmin requested the status-page rollback: can't approve their own
  await signIn(page, 'superadmin', '/approvals');
  await item(page, ID.aprUser).click({ timeout: 20_000 });
  await expect(page.getByTestId('waiting-approver')).toBeVisible();
  await expect(page.getByTestId('approval-detail').getByTestId('approve')).toHaveCount(0);

  // ...but approves the AI request with a fresh 2FA code
  await item(page, ID.aprPending).click();
  const panel = page.getByTestId('approval-panel');
  const hash = (await panel.getByTestId('plan-hash').innerText()).trim();
  expect(hash).toMatch(/^[0-9a-f]{16,}$/);
  await expect(panel.getByTestId('plan-change').first()).toContainText('image');
  const approve = panel.getByRole('button', { name: /^Approve plan/ });
  await expect(approve).toBeDisabled();
  await panel.getByLabel('2FA code').fill('123456');
  await approve.click();
  // the decided request leaves the Pending list once the approve call has landed
  await expect(item(page, ID.aprPending)).toHaveCount(0, { timeout: 30_000 });
  await page.getByRole('radio', { name: 'All' }).click();
  // the All list refetches under load: re-select until the detail shows the decided request
  await expect(async () => {
    await item(page, ID.aprPending).click({ timeout: 5_000 });
    await expect(page.getByTestId('approval-detail')).toHaveAttribute(
      'data-status',
      /approved|consumed/,
      { timeout: 3_000 },
    );
  }).toPass({ timeout: 30_000 });
  await expect(page.getByTestId('approval-detail').getByTestId('approve-area')).toHaveCount(0);

  // the AI job timeline shows who did what
  await page.getByRole('link', { name: /AI job timeline/ }).click();
  await expect(page).toHaveURL(new RegExp(`/ai-mcp\\?tab=jobs&deployment=${ID.depPending}`));
  const step = (s: string) => page.locator(`[data-testid="timeline-step"][data-stage="${s}"]`);
  await expect(step('requested')).toHaveAttribute('data-actor', 'ai_proposed', { timeout: 20_000 });
  await expect(step('queued')).toHaveAttribute('data-actor', 'human');
  await expect(step('queued')).toContainText('Super Admin');
  await expect(page.getByTestId('job-detail')).toHaveAttribute('data-outcome', 'completed', {
    timeout: 30_000,
  });
  await expect(step('verify')).toHaveAttribute('data-actor', 'center_verified');
  await expect(step('terminal')).toContainText('Completed');
  await page.screenshot({ path: 'test-results/p13-ai-timeline.png', fullPage: true });
  expect(errors).toEqual([]);
});

test('invalidated and expired approvals show the reason and never offer approve', async ({
  page,
}) => {
  test.setTimeout(90_000);
  await signIn(page, 'superadmin', '/approvals?status=all');
  await item(page, ID.aprInvalid).click({ timeout: 20_000 });
  const d = page.getByTestId('approval-detail');
  await expect(d).toHaveAttribute('data-status', 'invalidated');
  await expect(d.getByTestId('invalidated-reason')).toContainText('Superseded by a newer');
  await expect(d.getByTestId('approve-area')).toHaveCount(0);
  await expect(d.getByRole('button', { name: /Approve/ })).toHaveCount(0);
  await page.screenshot({ path: 'test-results/p13-invalidated.png', fullPage: true });
  await item(page, ID.aprExpired).click();
  await expect(d.getByTestId('expired-reason')).toBeVisible();
  await expect(d.getByTestId('approve-area')).toHaveCount(0);
  await item(page, ID.aprConsumed).click();
  await expect(d.getByTestId('consumed-note')).toContainText('used once');
});

test('OAuth consent: client, scopes with risk, production warning, 2FA, redirect', async ({
  page,
}) => {
  test.setTimeout(90_000);
  // the API redirects with ?request=<id> only (no state)
  const q = new URLSearchParams({ request: ID.consent });
  await page.route('http://127.0.0.1:1455/**', (r) =>
    r.fulfill({ status: 200, contentType: 'text/html', body: '<h1>client callback</h1>' }),
  );
  // not logged in → login → back to the consent page with its parameters
  await page.goto(`/oauth/consent?${q.toString()}`);
  await expect(page).toHaveURL(/\/login\?next=/, { timeout: 20_000 });
  await signIn(page, 'superadmin', `/oauth/consent?${q.toString()}`);
  const c = page.getByTestId('oauth-consent');
  await expect(c.getByTestId('consent-client')).toHaveText('Codex — dev & UAT', {
    timeout: 20_000,
  });
  await expect(c.getByTestId('consent-redirect-host')).toHaveText('127.0.0.1:1455');
  await expect(
    c.locator('[data-testid="scope-row"][data-scope="deploy:production:request"] [data-risk]'),
  ).toHaveAttribute('data-risk', 'HIGH');
  await expect(c.getByTestId('consent-prod-warning')).toContainText('can never approve');
  const allow = c.getByTestId('consent-approve');
  await expect(allow).toBeDisabled();
  await page.screenshot({ path: 'test-results/p13-consent.png', fullPage: true });
  await c.getByLabel('2FA code').fill('123456');
  await allow.click();
  await page.waitForURL(/127\.0\.0\.1:1455\/callback\?/, { timeout: 20_000 });
  const u = new URL(page.url());
  expect(u.searchParams.get('state')).toBe('e2e-state-1');
  expect(u.searchParams.get('code')).toBeTruthy();

  // the request is single-use; a missing/unknown one is refused without redirecting anywhere
  await page.goto(`/oauth/consent?${q.toString()}`);
  await expect(page.getByTestId('consent-invalid')).toBeVisible({ timeout: 20_000 });
  await expect(page.getByTestId('consent-approve')).toHaveCount(0);
  await page.goto('/oauth/consent?request=nope');
  await expect(page.getByTestId('consent-invalid')).toContainText('missing');
});

test('activity: denied tool call shows its evidence; inputs are redacted', async ({ page }) => {
  test.setTimeout(90_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await signIn(page, 'superadmin', '/ai-mcp?tab=activity');
  await page.getByLabel('Outcome').selectOption('denied');
  const row = page.locator(`[data-testid="invocation-row"][data-id="${ID.invDenied}"]`);
  await row.click({ timeout: 20_000 });
  const d = page.getByTestId('invocation-detail');
  await expect(d).toHaveAttribute('data-outcome', 'denied');
  await expect(d.getByTestId('denied-evidence')).toContainText('SCOPE_DENIED');
  await expect(d.getByTestId('denied-evidence')).toContainText('deploy:production:request');
  await expect(d.getByTestId('idempotency-key')).toHaveText('nightly-2026-11-30');
  await expect(d.getByTestId('correlation-id')).toContainText('corr-');
  await page.screenshot({ path: 'test-results/p13-denied.png', fullPage: true });
  await page.getByLabel('Outcome').selectOption('');
  await page.locator(`[data-testid="invocation-row"][data-id="${ID.invProdReq}"]`).click();
  await expect(page.getByTestId('invocation-input')).toContainText(
    '"registryPassword": "[REDACTED]"',
  );

  // a job cancelled by the client's revocation says so (never "completed")
  await page.getByRole('tab', { name: 'AI jobs' }).click();
  await page
    .locator(`[data-testid="job-row"][data-id="${ID.depLegacy}"]`)
    .click({ timeout: 20_000 });
  await expect(page.getByTestId('job-detail')).toHaveAttribute(
    'data-outcome',
    'cancelled_by_revocation',
  );
  await expect(page.getByTestId('cancelled-note')).toBeVisible();
  await expect(page.locator('[data-testid="timeline-step"][data-stage="terminal"]')).toContainText(
    'Cancelled',
  );
  expect(errors).toEqual([]);
});

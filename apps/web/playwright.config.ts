import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: './tests/e2e',
  outputDir: './test-results/e2e',
  // P14: every route is compiled once before the specs (next dev compiles on first hit)
  globalSetup: './tests/e2e/warmup.setup.ts',
  // P14: the mock suite shares one `next dev` process; more than 4 browsers starve it (timing flakes)
  workers: process.env.E2E_WORKERS ? Number(process.env.E2E_WORKERS) : 4,
  expect: { timeout: 15_000 },
  timeout: 90_000,
  use: { baseURL: process.env.E2E_BASE_URL ?? 'http://localhost:3100', trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: process.env.E2E_BASE_URL
    ? undefined
    : {
        command: 'NEXT_PUBLIC_API_MOCK=1 pnpm dev',
        url: 'http://localhost:3100/login',
        reuseExistingServer: true,
        timeout: 120_000,
      },
});

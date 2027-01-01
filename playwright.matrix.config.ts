import { defineConfig, devices } from '@playwright/test';

/**
 * The commitment-mode × team-cap matrix (e2e/matrix): where each action ends — it runs, it waits for whom, or it is refused
 * with which sentence. Real Authority Server, three real gateways, the gateway pages in Chromium. It uses the phone suite's
 * global setup (the Authority Server with device keys on, its database, the approval app's origin).
 *
 *   npx playwright test -c playwright.matrix.config.ts
 *
 * The check is Touch ID through the debug helper (HAP_E2E_HELPER_APP) on a Mac, the unlock password anywhere else.
 */
export default defineConfig({
  testDir: './e2e/matrix',
  timeout: 600_000,
  retries: 0,
  workers: 1, // the rows share three gateways and one team; each row revokes the mandate of the row before
  globalSetup: './e2e/phone/global-setup.ts',
  reporter: [['list'], ['html', { outputFolder: 'playwright-report/matrix', open: 'never' }]],
  use: { headless: true, ignoreHTTPSErrors: true, screenshot: 'only-on-failure', trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});

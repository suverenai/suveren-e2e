import { defineConfig, devices } from '@playwright/test';

/**
 * The owner's release walkthrough, automated (README "The release walkthrough"): from the RELEASED previous gateway on npm,
 * through the update to the candidate, to the first give of each kind. Its own global setup installs both packages and starts
 * the Authority Server and the two people's gateways (e2e/walkthrough/global-setup.ts). The tests run in order and share the
 * walk's state on disk: one person's browser is one Chromium profile from the first step to the last.
 *
 *   SUVEREN_DB_URL=… HAP_E2E_HELPER_APP=<debug Suveren.app> npx playwright test -c playwright.walkthrough.config.ts
 *
 * An Apple silicon Mac only (the Touch ID walk); the mode × cap matrix (playwright.matrix.config.ts) runs everywhere.
 */
export default defineConfig({
  testDir: './e2e/walkthrough',
  timeout: 300_000,
  retries: 0,
  workers: 1,
  fullyParallel: false,
  globalSetup: './e2e/walkthrough/global-setup.ts',
  reporter: [['list'], ['html', { open: 'never', outputFolder: 'playwright-report/walkthrough' }]],
  // A control that is not there fails at its own line, not by the whole test's timeout (Playwright's default: no limit).
  use: { actionTimeout: 30_000, headless: true, screenshot: 'on', trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'], launchOptions: { args: ['--disable-blink-features=AutomationControlled'] } } }],
});

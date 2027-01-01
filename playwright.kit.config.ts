import { defineConfig, devices } from '@playwright/test';

/**
 * The self-hosted Authority Server kit together with a real gateway (workflow kit-gateway.yml, scripts in ci/kit-gateway/).
 * No global setup: the kit and the gateway are installed by the workflow's earlier steps, the way a customer installs them,
 * and the specs here only use them. Needs KITGW_DIR (state.json of the install steps) and NODE_EXTRA_CA_CERTS (the company CA).
 *
 *   npx playwright test -c playwright.kit.config.ts e2e/kit/01-team.spec.ts
 *   npx playwright test -c playwright.kit.config.ts e2e/kit/02-person.spec.ts
 */
export default defineConfig({
  testDir: './e2e/kit',
  timeout: 180_000,
  retries: 0,
  workers: 1,
  fullyParallel: false,
  reporter: [['list'], ['html', { open: 'never', outputFolder: 'playwright-report/kit' }]],
  use: { headless: true, screenshot: 'on', trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'], launchOptions: { args: ['--disable-blink-features=AutomationControlled', '--use-mock-keychain', '--password-store=basic'] } } }],
});

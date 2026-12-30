/**
 * Owner walkthrough of gateway 0.59 (2026-12-30): on the sign page of New mandate → Setup, a custom duration of 372 days
 * turned the give button off. The reason ("372 days is too long. …") showed only under Duration, far above the button,
 * and the owner did not see why the button was off. Decision (owner, 2026-12-30): a reason that keeps the give button
 * off is said right above the button too (role="alert"), and stays under Duration as well.
 *
 * Real Authority Server, real gateway, real browser, in a team account with Setup enabled.
 */
import { randomUUID } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { APIRequestContext } from '@playwright/test';
import { test, expect, SP_URL, signInToGateway, handleOnboarding, latestProfileId } from './fixtures';
import { registerAccount } from '../src/helpers/as-image';

const SHOTS = join(dirname(fileURLToPath(import.meta.url)), '..', 'test-results', 'give-blocked-reason');
const SETUP = latestProfileId('delegation');

async function teamAdminWithSetup(request: APIRequestContext): Promise<{ apiKey: string }> {
  const body = await registerAccount(SP_URL, 'Giver', `giver-${randomUUID()}@test.local`);
  const headers = { 'x-api-key': body.apiKey };
  const created = await request.post(`${SP_URL}/api/groups`, { headers, data: { name: `Giver Team ${Date.now()}` } });
  if (!created.ok()) throw new Error(`create team failed: ${created.status()} ${await created.text()}`);
  const { group } = await created.json() as { group: { id: string } };
  const enabled = await request.put(`${SP_URL}/api/groups/${group.id}/profile-config/${encodeURIComponent(SETUP)}`, {
    headers, data: { approvers: [body.user.id] },
  });
  if (!enabled.ok()) throw new Error(`enable ${SETUP} failed: ${enabled.status()} ${await enabled.text()}`);
  return { apiKey: body.apiKey };
}

test.describe('sign page: why the give button is off is said right above it', () => {
  test('a too-long custom duration is said under Duration AND right above the give button, in view with it', async ({ page, request }, testInfo) => {
    const { apiKey } = await teamAdminWithSetup(request);
    await signInToGateway(page, apiKey);
    await handleOnboarding(page);

    await page.waitForLoadState('networkidle');
    await page.click('.sidebar-item:has-text("Mandates")');
    await page.waitForURL('**/mandates**');
    await page.click('button:has-text("New mandate")');
    await page.waitForSelector('.profile-grid', { timeout: 10_000 });
    await page.locator('.card', { has: page.getByText('Setup', { exact: true }) }).first().locator('button:has-text("Give a mandate")').click();
    await page.waitForURL(url => url.toString().includes('/mandates/new/intent'), { timeout: 10_000 });
    await page.locator('button:has-text("Next")').click();
    await page.locator('textarea.intent-textarea').fill('Prepare the mandates my AI needs, one at a time.');
    await page.locator('button:has-text("Continue to Review")').click();
    await page.waitForURL(url => url.toString().includes('/mandates/new/sign'), { timeout: 10_000 });

    // Custom 372 days: longer than the profile allows.
    await page.getByLabel('Custom duration unit').selectOption('days');
    await page.getByLabel('Custom duration', { exact: true }).fill('372');
    await expect(page.getByTestId('duration-too-long')).toContainText('372 days is too long');

    const reason = page.getByTestId('give-blocked-reason');
    await expect(reason).toHaveText(await page.getByTestId('duration-too-long').innerText());
    await expect(reason).toHaveAttribute('role', 'alert');

    // The give button is off; scrolled into view, the sentence is on screen with it.
    const give = page.locator('button', { hasText: /^(Sign mandate|Give this mandate)/ }).last();
    await expect(give).toBeDisabled();
    await give.scrollIntoViewIfNeeded();
    await expect(reason).toBeInViewport({ ratio: 1 });
    // Directly above the button: the sentence ends above the button's top, with no more than a small gap between.
    const r = await reason.boundingBox();
    const g = await give.boundingBox();
    expect(r && g, 'both are laid out').toBeTruthy();
    expect(r!.y + r!.height).toBeLessThanOrEqual(g!.y);
    expect(g!.y - (r!.y + r!.height), 'gap between the sentence and the button').toBeLessThan(80);
    const body = await page.screenshot({ path: join(SHOTS, 'too-long-above-button.png') });
    await testInfo.attach('too-long-above-button', { body, contentType: 'image/png' });

    // A duration within the limit: the sentence goes and the button comes on.
    await page.getByLabel('Custom duration', { exact: true }).fill('30');
    await expect(reason).toHaveCount(0);
    await expect(page.getByTestId('duration-too-long')).toHaveCount(0);
    await expect(give).toBeEnabled();
  });
});

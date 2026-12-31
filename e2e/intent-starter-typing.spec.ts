/**
 * Owner walkthrough of gateway 0.59 (2026-12-30, Chrome on macOS): New mandate → Setup → Give a mandate → Next. The
 * starter text in the intent field was a placeholder that looked like text: at the FIRST key the person typed, all of it
 * vanished. Owner decision 2026-12-30: the starter text is real, editable text in the field from the start.
 *
 * Real Authority Server, real gateway, real browser, in a team account with Setup enabled. The keys are typed one by
 * one with page.keyboard (as a person does), never fill(): fill() sets the whole value at once and hid the bug.
 */
import { randomUUID } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { APIRequestContext, TestInfo, Page } from '@playwright/test';
import { test, expect, SP_URL, signInToGateway, handleOnboarding, latestProfileId } from './fixtures';
import { registerAccount } from '../src/helpers/as-image';

const SHOTS = join(dirname(fileURLToPath(import.meta.url)), '..', 'test-results', 'intent-starter-typing');
const SETUP = latestProfileId('delegation');

async function teamAdminWithSetup(request: APIRequestContext): Promise<{ apiKey: string }> {
  const body = await registerAccount(SP_URL, 'Starter', `starter-${randomUUID()}@test.local`);
  const headers = { 'x-api-key': body.apiKey };
  const created = await request.post(`${SP_URL}/api/groups`, { headers, data: { name: `Starter Team ${Date.now()}` } });
  if (!created.ok()) throw new Error(`create team failed: ${created.status()} ${await created.text()}`);
  const { group } = await created.json() as { group: { id: string } };
  const enabled = await request.put(`${SP_URL}/api/groups/${group.id}/profile-config/${encodeURIComponent(SETUP)}`, {
    headers, data: { approvers: [body.user.id] },
  });
  if (!enabled.ok()) throw new Error(`enable ${SETUP} failed: ${enabled.status()} ${await enabled.text()}`);
  return { apiKey: body.apiKey };
}

async function shot(page: Page, testInfo: TestInfo, name: string): Promise<void> {
  const body = await page.screenshot({ path: join(SHOTS, `${name}.png`), fullPage: true });
  await testInfo.attach(name, { body, contentType: 'image/png' });
}

test.describe('intent step: the starter text can be edited by typing', () => {
  test('the starter text is in the field; every typed key keeps it and adds to it; Continue only once changed', async ({ page, request }, testInfo) => {
    const { apiKey } = await teamAdminWithSetup(request);
    await signInToGateway(page, apiKey);
    await handleOnboarding(page);

    await page.waitForLoadState('networkidle');
    await page.click('.sidebar-item:has-text("Mandates")');
    await page.waitForURL('**/mandates**');
    await page.click('button:has-text("New mandate")');
    await page.waitForSelector('.profile-grid', { timeout: 10_000 });
    const card = page.locator('.card', { has: page.getByText('Setup', { exact: true }) }).first();
    await card.locator('button:has-text("Give a mandate")').click();
    await page.waitForURL(url => url.toString().includes('/mandates/new/intent'), { timeout: 10_000 });
    await expect(page.getByTestId('required-limits-empty')).toHaveCount(0);
    await page.locator('button:has-text("Next")').click();

    const field = page.locator('textarea.intent-textarea');
    await expect(field).toBeVisible();
    // The starter text is real text in the field from the start (owner decision 2026-12-30), not a placeholder.
    await expect.poll(async () => (await field.inputValue()).trim().length, { message: 'the starter text is in the field' }).toBeGreaterThan(20);
    const starter = await field.inputValue();
    expect(await field.getAttribute('placeholder'), 'no placeholder that a key would clear').toBeNull();
    await expect(page.getByTestId('intent-start-from-starter')).toHaveCount(0);
    // Unchanged, it is not the person's intent: Continue is off and the hint says why.
    const cont = page.locator('button:has-text("Continue to Review")');
    await expect(cont).toBeDisabled();
    await expect(page.getByTestId('intent-starter-unchanged')).toBeVisible();
    await shot(page, testInfo, '1-starter-in-field');

    // Click into the text, put the caret at its end (the same on every OS), and type key by key, as a person does.
    await field.click();
    await field.evaluate((el: HTMLTextAreaElement) => el.setSelectionRange(el.value.length, el.value.length));
    const added = ' Only the sales area.';
    for (let i = 0; i < added.length; i++) {
      await page.keyboard.type(added[i]);
      await expect(field, `after key ${i + 1} ("${added[i]}")`).toHaveValue(starter + added.slice(0, i + 1));
    }

    // Edited, it is the person's intent: Continue is on and the "unchanged" hint is gone.
    await expect(cont).toBeEnabled();
    await expect(page.getByTestId('intent-starter-unchanged')).toHaveCount(0);
    await shot(page, testInfo, '2-starter-edited');
  });
});

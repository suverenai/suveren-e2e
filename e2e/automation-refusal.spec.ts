/**
 * A browser that announces automation (`navigator.webdriver` is true) may not sign in, approve or give a mandate on the
 * gateway page (gateway #304, defense in depth: an AI that drives a browser must not decide for the person).
 *
 * Every other spec of this suite launches Chromium with `--disable-blink-features=AutomationControlled` (playwright.config.ts),
 * so that the page takes the browser for a person's. THIS spec launches a second Chromium WITHOUT that flag, and checks first
 * that it does announce automation. The same real stack as the approval panel: real Authority Server, simulation gateway,
 * practice CRM, an agent that is a real MCP client.
 *
 *   setup   (a person's browser, as every other spec): a review mandate; the agent proposes a contact, which waits.
 *   sign-in the automated browser sees the refusal words on the sign-in page, and typing the key and pressing Sign In sends
 *           nothing to the gateway;
 *   approve in an automated browser that is signed in (see "How the automated browser gets signed in" below): the card's
 *           Approve gives the refusal words; the contact does NOT exist and the proposal still waits;
 *           the same proposal approved from a person's browser then runs (positive control: the card was approvable);
 *   give    the wizard in the automated browser runs to the last step; "Sign mandate" gives the refusal words and the
 *           Authority Server holds no new mandate.
 *
 * How the automated browser gets signed in. The sign-in page refuses it, which is the point of the first case, and the page keeps
 * its session in the page's own memory (a reload ends it), so the other two cases need a page that is signed in AND announces
 * automation. The browser is launched without the flag, so it does announce it; while the person-side sign-in runs, an init script
 * hides it (`navigator.webdriver` answers false on the navigator itself), and then `delete navigator.webdriver` takes the hiding
 * away again: the page, still signed in, reads the browser's own true value, as it does when an automation takes over a
 * signed-in page. Approve and give then run through in-page navigation (no reload).
 *
 * The text is matched loosely ("controlled by automation"): the sentence around it is the gateway's to word.
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { chromium, type APIRequestContext, type Browser, type BrowserContext, type Page } from '@playwright/test';
import {
  test, expect,
  SP_URL, GW_URL, GW_MCP_URL, INTERNAL_SECRET,
  registerOnSP, signInToGateway, handleOnboarding, activateIntegration,
  spApiAttest, latestProfileId, waitForPageGate, openApprovalCard, selectQueueView,
} from './fixtures';
import { typeTitle } from '../src/helpers/give-page';
import { hashGateContent, computeBoundsHash, computeScopeHash } from '../src/helpers/crypto.js';

const CUSTOMERS_PROFILE = latestProfileId('customers');
const KEY_ORDER = ['profile', 'read_access', 'export_access', 'write_daily_max', 'delete_daily_max', 'setup_daily_max'];
const SCOPE = { contact_type: 'customer' };
const BOUNDS = { profile: CUSTOMERS_PROFILE, read_access: 'unlimited', export_access: 'none', write_daily_max: 20, delete_daily_max: 0, setup_daily_max: 0 };
const REFUSAL = /controlled by automation/i;

async function reviewMandate(request: APIRequestContext, apiKey: string, did: string): Promise<void> {
  const intent = 'Automation refusal e2e: review new customers.';
  const boundsHash = computeBoundsHash(BOUNDS, KEY_ORDER);
  const scopeHash = computeScopeHash(SCOPE, Object.keys(SCOPE));
  const att = await spApiAttest(request, apiKey, {
    profile_id: CUSTOMERS_PROFILE, domain: 'owner', did,
    bounds: BOUNDS, bounds_hash: boundsHash, scope_hash: scopeHash,
    gate_content_hashes: hashGateContent({ intent }),
    execution_context_hash: 'sha256:' + 'e'.repeat(64),
    commitment_mode: 'review', title: 'Customer review',
  });
  expect(att.status).toBe('active');
  const res = await fetch(`${GW_MCP_URL}/internal/gate-content`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Internal-Secret': INTERNAL_SECRET },
    body: JSON.stringify({ authorizationId: att.authorization_id, boundsHash, contextHash: scopeHash, context: SCOPE, path: CUSTOMERS_PROFILE, gateContent: { intent } }),
  });
  expect(res.ok, await res.text()).toBe(true);
}

async function withAgent<T>(fn: (c: Client) => Promise<T>): Promise<T> {
  const client = new Client({ name: 'automation-refusal-agent', version: '1.0.0' }, { capabilities: {} });
  await client.connect(new SSEClientTransport(new URL(`${GW_MCP_URL}/sse`)));
  try { return await fn(client); } finally { await client.close(); }
}

/** The agent proposes a contact (review mode: it waits for the person). */
async function propose(name: string): Promise<void> {
  await withAgent(async (client) => {
    const res = await client.callTool({
      name: 'crm__create_contact',
      arguments: { name, email: `${name.toLowerCase().replace(/\W+/g, '.')}@automation.example`, type: 'customer' },
    });
    const body = ((res.content as Array<{ text?: string }>) ?? [])[0]?.text ?? '';
    expect(res.isError, body).toBeFalsy();
    expect(body).toMatch(/Awaiting commitment/);
  });
}

async function contactExists(name: string): Promise<boolean> {
  return withAgent(async (client) => {
    const res = await client.callTool({ name: 'crm__find_contacts', arguments: { query: name } });
    return JSON.stringify(res.content).includes(name);
  });
}

/** A person's mandates at the Authority Server, newest state. */
async function mandateCount(request: APIRequestContext, apiKey: string): Promise<number> {
  const res = await request.get(`${SP_URL}/api/mandates/mine`, { headers: { 'x-api-key': apiKey } });
  expect(res.ok(), await res.text()).toBe(true);
  return ((await res.json()) as { mandates: unknown[] }).mandates.length;
}

test.describe.serial('The gateway page refuses an automated browser (real stack, simulation gateway)', () => {
  let apiKey: string;
  let person: Page; // a person's browser: the suite's own (the automation flag off)
  let robot: Browser; // Chromium launched the way Playwright does by default: it announces automation
  let robotContext: BrowserContext;

  test.beforeAll(async ({ browser }) => {
    person = await browser.newPage();
    // No --disable-blink-features=AutomationControlled. `args` is given explicitly: inside the test runner a launch without it
    // takes the config's launch options (which carry that flag), and the browser would not announce automation.
    robot = await chromium.launch({ headless: true, args: [] });
    robotContext = await robot.newContext();
  });
  test.afterAll(async () => { await robotContext?.close(); await robot?.close(); await person?.close(); });

  test('setup: the automated browser announces automation; a review mandate and a waiting proposal exist', async ({ request }) => {
    test.setTimeout(180_000);
    const probe = await robotContext.newPage();
    await probe.goto('about:blank');
    expect(await probe.evaluate(() => navigator.webdriver), 'this browser must announce automation for the rest to mean anything').toBe(true);
    await probe.close();
    expect(await person.evaluate(() => navigator.webdriver), 'the suite\'s own browser does not').toBe(false);

    apiKey = await registerOnSP(person, 'Automation Refusal');
    const sess = await request.post(`${SP_URL}/api/auth/session`, { headers: { 'x-api-key': apiKey } });
    const did = (await sess.json()).user.did as string;
    await signInToGateway(person, apiKey);
    await handleOnboarding(person);
    await activateIntegration(person, 'CRM');
    await reviewMandate(request, apiKey, did);
    await propose('Automated Anna');
  });

  test('sign-in: the page says why, and Sign In is off and sends nothing to the gateway', async () => {
    test.setTimeout(90_000);
    // A browser that never signed in (its own context, no cookie).
    const ctx = await robot.newContext();
    try {
      const page = await ctx.newPage();
      const sent: string[] = [];
      page.on('request', (r) => { if (r.method() !== 'GET') sent.push(`${r.method()} ${new URL(r.url()).pathname}`); });
      await page.goto(`${GW_URL}/login?account-key`, { waitUntil: 'networkidle' });
      await expect(page.locator('.error-message', { hasText: REFUSAL })).toBeVisible({ timeout: 15_000 });
      await page.locator('input[type="password"]').fill(apiKey);
      // The button is off, and Enter in the field does nothing either.
      await expect(page.locator('button:has-text("Sign In")')).toBeDisabled();
      await page.locator('input[type="password"]').press('Enter');
      await page.waitForTimeout(1500);
      await expect(page.locator('.error-message', { hasText: REFUSAL })).toBeVisible();
      expect(page.url(), 'still on the sign-in page').toContain('/login');
      expect(sent.filter((s) => /\/auth\/(login|device)/.test(s)), `requests sent: ${JSON.stringify(sent)}`).toEqual([]);
    } finally { await ctx.close(); }
  });

  /** A page of the automated browser, signed in (see the header), whose navigator answers with the browser's own value again. */
  let robotPage: Page;
  test('the automated browser holds a signed-in page that announces automation again', async () => {
    test.setTimeout(120_000);
    const ctx = await robot.newContext();
    await ctx.addInitScript(() => { Object.defineProperty(navigator, 'webdriver', { get: () => false, configurable: true }); });
    robotPage = await ctx.newPage();
    await signInToGateway(robotPage, apiKey);
    await handleOnboarding(robotPage);
    expect(await robotPage.evaluate(() => navigator.webdriver), 'hidden while signing in').toBe(false);
    await robotPage.evaluate(() => { delete (navigator as unknown as { webdriver?: boolean }).webdriver; });
    expect(await robotPage.evaluate(() => navigator.webdriver), 'the browser\'s own value is back').toBe(true);
    await expect(robotPage.locator('.page-title')).toBeVisible();
  });

  test('approve: the card refuses in an automated browser, nothing runs, and a person\'s browser can still approve it', async () => {
    test.setTimeout(180_000);
    await robotPage.click('.sidebar-item:has-text("Approvals")');
    await robotPage.waitForURL('**/approvals');
    await selectQueueView(robotPage, 'me');
    const card = await openApprovalCard(robotPage, 'automated.anna@automation.example');
    await card.locator('button:has-text("Approve")').click();
    await expect(card.getByText(REFUSAL)).toBeVisible({ timeout: 15_000 });
    await robotPage.waitForTimeout(3000);
    expect(await contactExists('Automated Anna'), 'the contact must not exist: nothing was approved').toBe(false);
    await expect(card.locator('button:has-text("Approve")'), 'the proposal still waits').toBeVisible();

    // Positive control: the same proposal, the same card, in a person's browser.
    await person.click('.sidebar-item:has-text("Approvals")');
    await person.waitForURL('**/approvals');
    await selectQueueView(person, 'me');
    const own = await openApprovalCard(person, 'automated.anna@automation.example');
    await own.locator('button:has-text("Approve")').click();
    await expect(async () => { expect(await contactExists('Automated Anna')).toBe(true); }).toPass({ timeout: 45_000 });
  });

  test('give: the wizard runs to the last step in an automated browser; "Sign mandate" refuses and nothing is given', async ({ request }) => {
    test.setTimeout(180_000);
    const before = await mandateCount(request, apiKey);
    const page = robotPage;
    await page.click('.sidebar-item:has-text("Mandates")');
    await page.waitForURL('**/mandates**');
    await page.click('button:has-text("New mandate")');
    await page.waitForSelector('.profile-grid', { timeout: 10_000 });
    const profileCard = page.locator('.card', { has: page.locator('text=CRM') }).first();
    await profileCard.locator('button:has-text("Give a mandate")').click();
    await page.waitForURL((u) => u.toString().includes('/mandates/new/intent'), { timeout: 10_000 });
    await page.locator('#bounds-field-write_daily_max').fill('10');
    await page.locator('button:has-text("Next")').click();
    await page.waitForSelector('.intent-textarea', { timeout: 5_000 });
    await page.fill('.intent-textarea', 'An automated browser tries to give this mandate.');
    await page.locator('button:has-text("Continue to Review")').click();
    await page.waitForURL((u) => u.toString().includes('/mandates/new/sign'), { timeout: 10_000 });
    await page.locator('button', { hasText: 'Review Each Action' }).click();
    await typeTitle(page, 'Automated give');
    if (await page.getByTestId('duration-needed').isVisible().catch(() => false)) await page.locator('button', { hasText: /^24 hours$/ }).click();
    await page.locator('button', { hasText: /^Sign mandate/ }).last().click();
    await expect(page.getByText(REFUSAL).first()).toBeVisible({ timeout: 15_000 });
    expect(page.url(), 'still on the signing step').toContain('/mandates/new/sign');
    await new Promise((r) => setTimeout(r, 2000));
    expect(await mandateCount(request, apiKey), 'no mandate was given').toBe(before);
  });
});

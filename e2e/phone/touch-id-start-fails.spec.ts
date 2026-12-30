/**
 * A Touch ID helper that does not start, on the gateway page, in a real browser (owner decision 2026-12-30; the 0.59 release blocker
 * was a helper that refused the gateway, `caller_refused`, and the page said nothing or said it far from the button).
 *
 * What is real: the Authority Server, the gateway (control plane + MCP server, built), the gateway page, the records connector, the AI
 * side as MCP calls. While the helper works it is the unlock helper's DEBUG build with its software backend (as touch-id.spec.ts;
 * HAP_E2E_HELPER_APP, the macOS job). Then the gateway is restarted with a helper that refuses it the way the real one does: a program
 * that exits with the helper's caller-refusal code 77 at start, hash-pinned in a manifest like the real one, so the gateway's own
 * start path (hash check, spawn, first call) meets the refusal. Nothing on the page or in the control plane is stubbed.
 *
 * For each button that asks for a touch (unlock, give on the give page, approve on the card) it checks: the words "… did not start …"
 * are shown, in a role="alert" region, directly above the button that was pressed, and that button is enabled again. Screenshots are
 * attached for a person to look at.
 */
import { test, expect, type Page, type Locator } from '@playwright/test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import type pg from 'pg';
import { createHash } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { titleField, typeTitle } from '../../src/helpers/give-page';
import { connectDb, enrolmentCode, newPerson, until, stackFromEnv, type PhoneStack } from '../../src/helpers/phone-app';
import { GatewayClient } from '../../src/helpers/gateway-client';
import { ProcessManager } from '../../src/helpers/process-manager';
import { GW_DIR, RECORDS_INTEGRATION, newSecret, startControlPlane, startMcpServer, type StackOptions } from '../../src/helpers/gateway-stack';

const helper = process.env.HAP_E2E_HELPER_APP;
const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
test.skip(!helper, 'Touch ID journeys need the debug unlock helper (HAP_E2E_HELPER_APP): the macOS CI job');
test.skip(!!unavailable, `chain gateway not available: ${unavailable}`);
test.skip(({ browserName }) => browserName !== 'chromium', 'the gateway page is the same in every browser');
// The gateway refuses approvals from a browser that announces automation (navigator.webdriver), as in touch-id.spec.ts.
test.use({ launchOptions: { args: ['--disable-blink-features=AutomationControlled'] } });

const PROFILES_DIR = process.env.HAP_E2E_PROFILES_DIR ?? join(import.meta.dirname, '..', '..', '..', 'hap-profiles');
const PASSWORD = 'correct horse battery staple 42';
// A gateway of this spec's own: it is restarted with a broken helper, which the suite's shared gateways must never see.
const CP_PORT = Number(process.env.HAP_E2E_TOUCHFAIL_CP_PORT ?? 19947);
const MCP_PORT = Number(process.env.HAP_E2E_TOUCHFAIL_MCP_PORT ?? 19948);
const gw = `http://localhost:${CP_PORT}`;

/** The owner-approved words (2026-12-30), Mac: the gateway of this job runs on macOS. */
const UNLOCK_NOT_STARTED = 'Touch ID did not start. Type your unlock password instead.';
const GIVE_NOT_STARTED = 'Touch ID did not start. Nothing changed. Try again.';
const APPROVE_NOT_STARTED = 'Touch ID did not start. Nothing changed. Try again.';

function newestProfileId(area: string): string {
  const dir = join(PROFILES_DIR, area);
  const versions = readdirSync(dir).filter((f) => f.endsWith('.profile.json')).map((f) => f.replace('.profile.json', ''));
  versions.sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  return JSON.parse(readFileSync(join(dir, `${versions.at(-1)!}.profile.json`), 'utf8')).id as string;
}

/**
 * A helper app that refuses this gateway at start, the way the real helper refuses a caller it does not serve: it exits with 77
 * before it reads anything (packages/unlock-helper client.ts). Pinned in a manifest beside the app, so the hash check passes and the
 * gateway really starts it.
 */
function refusingHelper(dir: string): string {
  const app = join(dir, 'Suveren.app');
  const exe = join(app, 'Contents', 'MacOS', 'suveren-unlock-helper');
  mkdirSync(join(app, 'Contents', 'MacOS'), { recursive: true });
  writeFileSync(exe, '#!/bin/sh\nexit 77\n');
  chmodSync(exe, 0o755);
  const sha = createHash('sha256').update(readFileSync(exe)).digest('hex');
  writeFileSync(join(dir, 'helper-manifest.json'), JSON.stringify({ v: 1, files: { 'Contents/MacOS/suveren-unlock-helper': sha } }));
  return app;
}

async function goInPage(page: Page, path: string): Promise<void> {
  await page.evaluate((to) => { window.history.pushState({}, '', to); window.dispatchEvent(new PopStateEvent('popstate')); }, path);
}

async function callTool(agent: Client, name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const r = await agent.callTool({ name, arguments: args }, undefined, { timeout: 120_000 });
  const content = (r.content ?? []) as Array<{ type: string; text?: string }>;
  return { text: content.map((x) => x.text ?? '').join('\n'), isError: r.isError === true };
}

/**
 * The words sit directly above the button: the box of the words ends above the button's top, close to it (nothing of the page between),
 * inside a role="alert" region; and the button can be pressed again.
 */
async function expectRightAbove(words: Locator, button: Locator, what: string): Promise<void> {
  await expect(words, `${what}: the words are shown`).toBeVisible({ timeout: 30_000 });
  await expect(button, `${what}: the button is offered again`).toBeEnabled({ timeout: 10_000 });
  const w = (await words.boundingBox())!;
  const b = (await button.boundingBox())!;
  expect(w.y + w.height, `${what}: the words end above the button`).toBeLessThanOrEqual(b.y + 1);
  expect(b.y - (w.y + w.height), `${what}: nothing else between the words and the button`).toBeLessThan(72);
  expect(await words.evaluate((el) => !!el.closest('[role="alert"]')), `${what}: read out at once (role="alert")`).toBe(true);
}

let stack: PhoneStack;
let db: pg.Client;
const pm = new ProcessManager();
let dataDir = '';
let brokenDir = '';
const secret = newSecret();
test.beforeAll(async () => {
  if (!helper || unavailable) return;
  stack = stackFromEnv();
  db = await connectDb(stack);
  dataDir = mkdtempSync(join(tmpdir(), 'hap-e2e-touchfail-gw-'));
  brokenDir = mkdtempSync(join(tmpdir(), 'hap-e2e-touchfail-helper-'));
});
test.afterAll(async () => {
  await pm.killAll().catch(() => undefined);
  await db?.end().catch(() => undefined);
  if (dataDir) rmSync(dataDir, { recursive: true, force: true });
  if (brokenDir) rmSync(brokenDir, { recursive: true, force: true });
});

const stackWith = (helperApp: string): StackOptions => ({
  dataDir, ports: { cp: CP_PORT, mcp: MCP_PORT }, secret, asUrl: stack.asUrl,
  extraEnv: {
    SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_APP_ORIGIN: stack.appUrl,
    SUVEREN_HELPER_APP: helperApp, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller',
  },
});

test('a Touch ID helper that does not start: the words right above the button pressed, and the button is offered again', async ({ page }, testInfo) => {
  test.setTimeout(480_000);
  const shot = async (name: string) => {
    const path = testInfo.outputPath(`${name}.png`);
    await page.screenshot({ path, fullPage: true });
    await testInfo.attach(name, { path, contentType: 'image/png' });
  };

  // ── While the helper works: set up with a check key, Touch ID unlock on, a Records mandate in review mode, an AI write waiting ──
  await startControlPlane(pm, stackWith(helper!), 'touchfail-cp');
  await startMcpServer(pm, stackWith(helper!), 'touchfail-mcp');
  const p = await newPerson(stack, 'Touch start fails');
  const login = await fetch(`${gw}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': p.apiKey }, body: '{}' });
  expect(login.status, await login.clone().text()).toBe(200);
  const set = await fetch(`${gw}/auth/password/set`, { method: 'POST', headers: { 'content-type': 'application/json', origin: gw, 'x-api-key': p.apiKey }, body: JSON.stringify({ password: PASSWORD }) });
  const setBody = (await set.json()) as { sessionToken?: string };
  expect(set.status, JSON.stringify(setBody)).toBe(200);
  const cookie = /suveren_page_session=([^;]+)/.exec(set.headers.get('set-cookie') ?? '')?.[1];
  const headers = { 'content-type': 'application/json', origin: gw, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': setBody.sessionToken! };
  const start = await fetch(`${gw}/auth/device/setup/start`, { method: 'POST', headers, body: JSON.stringify({ label: 'Office Mac', checkKey: true }) });
  const sb = (await start.json()) as { setupId: string };
  expect(start.status, JSON.stringify(sb)).toBe(200);
  const fin = await fetch(`${gw}/auth/device/setup/finish`, { method: 'POST', headers, body: JSON.stringify({ setupId: sb.setupId, enrolmentCode: await enrolmentCode(stack, db, p) }) });
  expect(fin.status, await fin.clone().text()).toBe(200);
  const en = await fetch(`${gw}/auth/platform/enable`, { method: 'POST', headers, body: JSON.stringify({ password: PASSWORD }) });
  expect(en.status, await en.clone().text()).toBe(200);
  const internal = new GatewayClient(`http://localhost:${MCP_PORT}`, secret);
  await internal.addIntegration(RECORDS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]);

  // This browser signs in here with the password once, as a person does: from then on it may ask for a touch (finding 1b).
  await page.goto(gw);
  await page.locator('#unlock-password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Unlock', exact: true }).click();
  await expect(page.locator('.page-title').first()).toBeVisible({ timeout: 60_000 });

  // A Records mandate in review mode, given on the give page with the working helper.
  const groups = await (await fetch(`${gw}/api/groups`, { headers })).json() as { groups?: Array<{ id: string; name?: string; isPersonal?: boolean }> };
  const personal = (groups.groups ?? []).find((g) => g.isPersonal)!;
  const records = newestProfileId('records');
  const delegation = newestProfileId('delegation');
  const openGive = async (area: 'records' | 'setup' = 'records') => {
    await page.evaluate(({ auth, gate }) => {
      sessionStorage.setItem('agentAuth', JSON.stringify(auth));
      sessionStorage.setItem('agentGate', JSON.stringify(gate));
    }, area === 'setup' ? {
      // The Setup mandate, as touch-id.spec.ts gives it: the AI may then propose mandates.
      auth: { profileId: delegation, groupId: personal.id, groupName: personal.name ?? null, domain: 'owner', isPersonal: true },
      gate: { bounds: { profile: delegation, read_access: 'unlimited', brief_daily_max: 5, mandate_daily_max: 30 }, context: { allowed_profiles: 'records', allowed_modes: 'review' }, gateContent: { intent: 'The AI prepares the mandates its work needs.' }, ttlConfig: { max: 86400 } },
    } : {
      auth: { profileId: records, groupId: personal.id, groupName: personal.name ?? null, domain: 'owner', isPersonal: true },
      gate: { bounds: { profile: records, read_access: 'unlimited', write_daily_max: 5, delete_access: 'none', archive_access: 'none' }, context: {}, gateContent: { intent: 'Keep the notes of the quotes.' }, ttlConfig: { max: 86400 } },
    });
    await goInPage(page, '/mandates/new/sign');
    await typeTitle(page, area === 'setup' ? 'Setup' : 'Notes');
    if (await page.getByTestId('duration-needed').isVisible().catch(() => false)) await page.locator('button', { hasText: /^24 hours$/ }).click();
    const button = page.getByTestId('give-touch-button');
    await expect(button).toBeEnabled({ timeout: 30_000 });
    return button;
  };
  const giveOnPage = async (area: 'records' | 'setup') => {
    await (await openGive(area)).click();
    await expect(page.getByTestId('give-touch-given')).toBeVisible({ timeout: 60_000 });
    await page.getByTestId('give-touch-close').click();
  };
  await giveOnPage('setup');

  const agent = new Client({ name: 'touch-start-fails', version: '1.0.0' }, { capabilities: {} });
  await agent.connect(new SSEClientTransport(new URL(`http://localhost:${MCP_PORT}/sse`)));
  let writeProposal = '';
  let mandateProposal = '';
  try {
    // The AI proposes a Records mandate: it waits on a card, to be given there in place (after the helper broke).
    await until('the Setup mandate is live for the AI', async () => (/delegation@/.test((await callTool(agent, 'list-authorizations', {})).text) ? true : undefined), 60_000);
    const proposed = await callTool(agent, 'setup__create_mandate', {
      profile: 'records', limits: { read_access: 'unlimited', write_daily_max: 1, delete_access: 'none', archive_access: 'none' },
      intent: 'Keep the notes of the calls.', mode: 'review', duration_hours: 24, title: 'Call notes',
    });
    expect(proposed.isError, proposed.text).toBe(false);
    mandateProposal = /Proposal ID: (\S+?)\./.exec(proposed.text)?.[1] ?? '';
    expect(mandateProposal, proposed.text).toBeTruthy();
    // A Records mandate in review mode, given on the give page while the helper works; the AI writes a note under it.
    await giveOnPage('records');
    await until('the Records mandate is live for the AI', async () => (/records@/.test((await callTool(agent, 'list-authorizations', {})).text) ? true : undefined), 90_000);
    const write = await callTool(agent, 'records__create_record', { title: 'Quote follow-up', content: 'Call back on Monday.', type: 'note' });
    writeProposal = /Proposal ID: (\S+?)\./.exec(write.text)?.[1] ?? '';
    expect(writeProposal, write.text).toBeTruthy();
  } finally {
    await agent.close().catch(() => undefined);
  }

  // ── The helper stops starting: the gateway is restarted with a helper that refuses it at start ─────────────────────────────────
  await pm.stopProcess('touchfail-mcp');
  await pm.stopProcess('touchfail-cp', { confirmDownUrl: `${gw}/health` });
  const broken = refusingHelper(brokenDir);
  await startControlPlane(pm, stackWith(broken), 'touchfail-cp-broken');
  await startMcpServer(pm, stackWith(broken), 'touchfail-mcp-broken');

  // 1. Unlock: the gateway restarted, so it is locked; the Touch ID button is there (this browser is known here).
  await page.goto(gw);
  const unlockTouch = page.getByRole('button', { name: 'Unlock with Touch ID' });
  await expect(unlockTouch).toBeVisible({ timeout: 30_000 });
  await unlockTouch.click();
  await expectRightAbove(page.getByTestId('unlock-error').getByText(UNLOCK_NOT_STARTED, { exact: true }), unlockTouch, 'unlock');
  await expect(page.getByTestId('unlock-touch-not-here'), 'never "not offered in this browser"').toHaveCount(0);
  await shot('f1-unlock-touch-did-not-start');
  // Pressed again: the same words, never silent (wait for the gateway's answer to THIS press, not the words of the first).
  await Promise.all([page.waitForResponse((r) => r.url().endsWith('/auth/unlock/platform')), unlockTouch.click()]);
  await expectRightAbove(page.getByTestId('unlock-error').getByText(UNLOCK_NOT_STARTED, { exact: true }), unlockTouch, 'unlock, second press');
  // 1b. What the owner met (2026-12-30): a browser this gateway does not know, opened with a single-use opener (the "unlock me"
  // notification, `suveren-gateway open`), whose touch did not start. The opener is used up by that press: the words say the touch did
  // not start, the button goes (no press could work here any more), the password field is the way in, and the screen never says
  // "Touch ID is not offered in this browser yet".
  const { writeOpener, TOUCH_OPENER_DIR } = await import(join(GW_DIR, 'bundle', 'lib', 'first-start-opener.mjs')) as { writeOpener: (dir: string, ttl?: number, now?: number, folder?: string) => string; TOUCH_OPENER_DIR: string };
  const fresh = await page.context().browser()!.newContext();
  try {
    const other = await fresh.newPage();
    await other.goto(`${gw}/#open=${writeOpener(dataDir, undefined, undefined, TOUCH_OPENER_DIR)}`);
    const otherTouch = other.getByRole('button', { name: 'Unlock with Touch ID' });
    await expect(otherTouch).toBeVisible({ timeout: 30_000 });
    await otherTouch.click();
    const words = other.getByTestId('unlock-error').getByText(UNLOCK_NOT_STARTED, { exact: true });
    await expect(words).toBeVisible({ timeout: 30_000 });
    await expect(otherTouch).toHaveCount(0);
    await expect(other.getByTestId('unlock-touch-not-here')).toHaveCount(0);
    await expect(other.getByText(/not offered in this browser/)).toHaveCount(0);
    const w = (await words.boundingBox())!;
    const field = (await other.locator('#unlock-password').boundingBox())!;
    expect(w.y + w.height, 'the words sit above the password field').toBeLessThanOrEqual(field.y);
    const path = testInfo.outputPath('f1b-unlock-opener-used-up.png');
    await other.screenshot({ path, fullPage: true });
    await testInfo.attach('f1b-unlock-opener-used-up', { path, contentType: 'image/png' });
  } finally {
    await fresh.close();
  }

  // The password is the way in, as the words say.
  await page.locator('#unlock-password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Unlock', exact: true }).click();
  await expect(page.locator('.page-title').first()).toBeVisible({ timeout: 60_000 });

  // 2. The give page: the refusal right above "Give this mandate with Touch ID", not at the top of the long form.
  const giveButton = await openGive();
  await giveButton.click();
  await expectRightAbove(page.getByTestId('give-error').getByText(GIVE_NOT_STARTED, { exact: true }), giveButton, 'give page');
  await expect(titleField(page)).toBeVisible();
  await shot('f2-give-touch-did-not-start');
  await giveButton.scrollIntoViewIfNeeded();
  await page.screenshot({ path: testInfo.outputPath('f2b-give-viewport.png') });
  await testInfo.attach('f2b-give-viewport', { path: testInfo.outputPath('f2b-give-viewport.png'), contentType: 'image/png' });

  // 3. The approval card: the refusal right above "Approve with Touch ID" in the card's footer.
  const openCard = async (id: string) => {
    // The panel may open by itself and slide over the list; the same card also exists hidden in the list behind it (touch-id.spec.ts).
    const card = page.locator(`[data-testid="approval-card"][data-proposal-id="${id}"]`).filter({ visible: true });
    for (let k = 0; k < 20 && !(await card.isVisible({ timeout: 2_000 }).catch(() => false)); k++) {
      const next = page.getByTestId('approval-next');
      if (await next.isVisible().catch(() => false)) {
        if (await next.isEnabled().catch(() => false)) { await next.click(); continue; }
        await page.getByTestId('approval-later').click().catch(() => undefined);
      }
      await goInPage(page, '/approvals');
      await page.waitForTimeout(1_500);
      const row = page.locator(`[data-testid="approval-row"][data-proposal-id="${id}"] button`).first();
      if (!(await card.isVisible().catch(() => false)) && (await row.isVisible({ timeout: 3_000 }).catch(() => false))) await row.click({ timeout: 5_000 }).catch(() => undefined);
    }
    await expect(card).toBeVisible({ timeout: 30_000 });
    return card;
  };
  const card = await openCard(writeProposal);
  const approve = card.getByTestId('btn-approve');
  await expect(approve).toHaveText('Approve with Touch ID', { timeout: 30_000 });
  await approve.click();
  await expectRightAbove(card.locator('.av3-error').getByText(APPROVE_NOT_STARTED, { exact: true }), approve, 'approval card');
  await shot('f3-approve-touch-did-not-start');
  // Nothing was approved: the Authority Server still has the proposal waiting.
  expect((await db.query('select status from proposals where id = $1', [writeProposal])).rows[0]?.status).toBe('pending');

  // 4. The AI's mandate proposal, given on the card in place: the refusal right above the card's give button, which is offered again
  // (no longer a problem at the top of the card with only a Close button).
  const mandateCard = await openCard(mandateProposal);
  await expect(mandateCard.getByTestId('btn-approve')).toHaveText('Give for 24 hours with Touch ID', { timeout: 30_000 });
  await mandateCard.getByTestId('btn-approve').click();
  const cardGive = mandateCard.getByTestId('give-touch-button');
  await expectRightAbove(mandateCard.getByTestId('give-touch-error').getByText(GIVE_NOT_STARTED, { exact: true }), cardGive, 'card give');
  await shot('f4-card-give-touch-did-not-start');
  // Pressed again: the same words, never silent, and still nothing given.
  await Promise.all([page.waitForResponse((r) => r.url().endsWith('/api/mandate/sign')), cardGive.click()]);
  await expectRightAbove(mandateCard.getByTestId('give-touch-error').getByText(GIVE_NOT_STARTED, { exact: true }), cardGive, 'card give, second press');
  expect((await db.query('select status from proposals where id = $1', [mandateProposal])).rows[0]?.status).toBe('pending');
});

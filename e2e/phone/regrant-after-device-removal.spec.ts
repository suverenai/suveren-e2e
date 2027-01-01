/**
 * What happens to a person's mandates when the device they were given on leaves the account, and the way back.
 *
 * A mandate counts only while the device that gave it is in the account (hap-core verifyGrant, NOT_ACTIVE). Until gateway 0.59 that was a
 * dead end: the page listed such mandates as active or offered a "Give again" that was always refused, "End" was refused too, the AI was told
 * they were revoked, and after a recovery with the master code the new computer could not give any mandate at all.
 *
 * Against the REAL stack of the phone suite: the Authority Server (device keys on), gateways of their own (control plane + MCP server built
 * from the checkout), the records connector, the real phone app in a browser (virtual authenticator, a camera that shows the QR), the AI as an
 * MCP client, and a person's browser on the gateway page and on the Authority Server's recovery page (the emailed link from its mail log).
 *
 *   b) the phone gives a mandate, then removes itself: the screen before says how many mandates stop; afterwards the AI is refused and told
 *      the fact; the page shows it on hold, never as active; Give again fills in the old limits and text and makes a NEW mandate (version 1,
 *      `replaces` = the old one) that this computer's check signed; the old one is ended; the count of the day goes on.
 *   a) recovery with the master code on a fresh computer: one code, one email link; the new computer can give mandates at once; the old
 *      mandates wait on hold, marked as the server's list; the old computer is refused; Give again with the old limits filled in and the text
 *      to write again (it was locked for the old computer); ending one that is not wanted works; the count goes on.
 *
 * Not covered: Touch ID with a real sensor (the debug helper does the check in software; on Linux the unlock password does it), a real phone.
 */
import { test, expect, type Page, type Browser } from '@playwright/test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import type pg from 'pg';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ProcessManager } from '../../src/helpers/process-manager';
import { GW_DIR, RECORDS_INTEGRATION, newSecret, startControlPlane, startMcpServer, type StackOptions } from '../../src/helpers/gateway-stack';
import { GatewayClient } from '../../src/helpers/gateway-client';
import { e2ePort } from '../../src/helpers/ports';
import { connectDb, enrolmentCode, qrMatrix, stackFromEnv, until, type PhoneStack } from '../../src/helpers/phone-app';
import { newAccount, type Account } from './connect-flow';

const helper = process.env.HAP_E2E_HELPER_APP;
const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
const HAS_PASSWORD_CHECK = existsSync(join(GW_DIR, 'apps', 'control-plane', 'src', 'lib', 'password-check.ts'));
const NO_TOUCH_ID_HERE = process.platform !== 'darwin' || process.arch !== 'arm64';
const MODE: 'touch' | 'password' | null = helper ? 'touch' : HAS_PASSWORD_CHECK && NO_TOUCH_ID_HERE ? 'password' : null;
// A gateway from before the fix (a compatibility run against a released gateway) has no way back to test.
const HAS_WAY_BACK = existsSync(join(GW_DIR, 'apps', 'ui', 'src', 'lib', 'give-again-texts.ts')) || process.env.HAP_E2E_REGRANT_FORCE === '1';
test.skip(!!unavailable, `chain gateway not available: ${unavailable}`);
test.skip(!MODE, 'a check key is needed: the password check key (Linux CI) or the debug unlock helper (HAP_E2E_HELPER_APP)');
test.skip(!HAS_WAY_BACK, 'this gateway has no way back for mandates given on a removed device (before 0.59)');
test.skip(({ browserName }) => browserName !== 'chromium', 'only Chromium has a virtual authenticator');
test.use({ launchOptions: { args: ['--disable-blink-features=AutomationControlled', '--use-mock-keychain', '--password-store=basic'] }, actionTimeout: 30_000 });
test.describe.configure({ mode: 'serial' });

const PASSWORD = 'correct horse battery staple 42';
const CLAIM = 'E2E-CLAIM-0001';
let port = Number(process.env.HAP_E2E_REGRANT_BASE_PORT ?? e2ePort(19730));
let stack: PhoneStack;
let db: pg.Client;
const pm = new ProcessManager();
const dirs: string[] = [];
test.beforeAll(async () => { if (unavailable || !MODE) return; stack = stackFromEnv(); db = await connectDb(stack); });
test.afterAll(async () => { await db?.end().catch(() => undefined); await pm.killAll(); for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

const withCheck = <T extends object>(b: T): T & { password?: string } => (MODE === 'password' ? { ...b, password: PASSWORD } : b);
/** A screenshot at the page's own width, and one at a phone's width. */
async function shot(p: Page, name: string): Promise<void> {
  const dir = process.env.HAP_E2E_SHOTS_DIR;
  const save = async (n: string) => { const path = dir ? join(dir, `${n}.png`) : test.info().outputPath(`${n}.png`); await p.screenshot({ path, fullPage: true }); await test.info().attach(n, { path, contentType: 'image/png' }); };
  await save(name);
  const size = p.viewportSize();
  if (size && size.width > 400) { await p.setViewportSize({ width: 375, height: 812 }); await p.waitForTimeout(300); await save(`${name}-375`); await p.setViewportSize(size); }
}

interface Gw { name: string; url: string; mcpUrl: string; so: StackOptions; headers: Record<string, string> }
async function gateway(name: string): Promise<Gw> {
  const dataDir = mkdtempSync(join(tmpdir(), `hap-e2e-regrant-${name}-`)); dirs.push(dataDir);
  const ports = { cp: port++, mcp: port++ };
  const so: StackOptions = { dataDir, ports, secret: newSecret(), asUrl: stack.asUrl, extraEnv: { SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_APP_ORIGIN: stack.appUrl, SUVEREN_DEVICE_KEYS: 'on', SUVEREN_FIRST_START_CLAIM: CLAIM, ...(MODE === 'touch' && helper ? { SUVEREN_HELPER_APP: helper, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' } : {}) } };
  await startControlPlane(pm, so, `${name}-cp`); await startMcpServer(pm, so, `${name}-mcp`);
  return { name, url: `http://localhost:${ports.cp}`, mcpUrl: `http://localhost:${ports.mcp}`, so, headers: {} };
}
async function signIn(g: Gw, a: Account) {
  const login = await fetch(`${g.url}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': a.apiKey }, body: '{}' });
  expect(login.status, await login.clone().text()).toBe(200);
  const set = await fetch(`${g.url}/auth/password/set`, { method: 'POST', headers: { 'content-type': 'application/json', origin: g.url, 'x-api-key': a.apiKey }, body: JSON.stringify({ password: PASSWORD }) });
  await session(g, set);
}
async function session(g: Gw, res: Response) {
  const b = (await res.json()) as { sessionToken?: string }; expect(res.status, JSON.stringify(b)).toBe(200);
  const cookie = /suveren_page_session=([^;]+)/.exec(res.headers.get('set-cookie') ?? '')?.[1];
  g.headers = { 'content-type': 'application/json', origin: g.url, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': b.sessionToken! };
}
async function call(g: Gw, method: 'GET' | 'POST', path: string, body?: unknown) {
  const res = await fetch(`${g.url}${path}`, { method, headers: g.headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const t = await res.text(); let json: any; try { json = JSON.parse(t); } catch { json = { raw: t.slice(0, 300) }; } return { status: res.status, json };
}
async function records(g: Gw) { const m = new GatewayClient(g.mcpUrl, g.so.secret); await m.addIntegration(RECORDS_INTEGRATION as never); await m.waitForIntegration('records'); }
async function ai(g: Gw) { const c = new Client({ name: g.name, version: '1' }, { capabilities: {} }); await c.connect(new SSEClientTransport(new URL(`${g.mcpUrl}/sse`))); return c; }
async function tool(c: Client, name: string, args: Record<string, unknown> = {}) { const r = await c.callTool({ name, arguments: args }, undefined, { timeout: 120_000 }); return { text: ((r.content ?? []) as Array<{ text?: string }>).map((x) => x.text ?? '').join('\n'), isError: r.isError === true }; }
const REQ = { profile: 'records', limits: { read_access: 'unlimited', write_daily_max: 10, delete_access: 'none', archive_access: 'none' }, scope: {}, intent: 'Keep the notes of customer calls.', mode: 'automatic', ttlSeconds: 86400, title: 'Customer notes', team: 'personal' };
async function give(g: Gw, req: Record<string, unknown> = REQ) {
  const pre = await call(g, 'POST', '/api/mandate/prepare', req); expect(pre.json.blocked ?? null, JSON.stringify(pre)).toBeNull();
  const s = await call(g, 'POST', '/api/mandate/sign', withCheck({ ...req, planHash: pre.json.planHash })); expect(s.status, JSON.stringify(s)).toBe(200); return s.json.authorizationId as string;
}
function cameraSeam(): void {
  const w = window as unknown as { __qr: boolean[][] | null }; w.__qr = null; if (!navigator.mediaDevices) return;
  navigator.mediaDevices.getUserMedia = async () => { const canvas = document.createElement('canvas'); const ctx = canvas.getContext('2d')!; const px = 6, quiet = 4;
    const draw = () => { const m = w.__qr; const n = m ? m.length : 21; canvas.width = canvas.height = (n + quiet * 2) * px; ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, canvas.width, canvas.height); if (m) { ctx.fillStyle = '#000'; m.forEach((row, r) => row.forEach((d, c) => { if (d) ctx.fillRect((c + quiet) * px, (r + quiet) * px, px, px); })); } };
    draw(); setInterval(draw, 100); return canvas.captureStream(10); };
}
async function phonePage(browser: Browser) {
  const context = await browser.newContext({ serviceWorkers: 'block', viewport: { width: 375, height: 812 }, ignoreHTTPSErrors: true });
  await context.addInitScript(cameraSeam); const page = await context.newPage(); const cdp = await context.newCDPSession(page); await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  return { page, close: () => context.close() };
}
async function pairPhone(g: Gw, ph: Page) {
  const st = await call(g, 'POST', '/auth/device/pairing/admit/start'); expect(st.status, JSON.stringify(st)).toBe(200);
  await ph.goto(stack.appUrl); await ph.evaluate((m) => { (window as any).__qr = m; }, qrMatrix(st.json.view.qr));
  await ph.getByRole('button', { name: 'Scan the code' }).click(); await ph.getByRole('button', { name: 'Add this phone to it' }).click({ timeout: 20_000 });
  await ph.locator('#join-name').fill('My phone'); await ph.getByRole('button', { name: 'Continue' }).click();
  await until('codes', async () => (await call(g, 'GET', '/auth/device/pairing/status')).json?.view?.step === 'choose' ? true : undefined, 60_000);
  const code = (await ph.getByTestId('compare-code').textContent())!.trim();
  const ok = await call(g, 'POST', '/auth/device/pairing/admit/choose', withCheck({ code })); expect(ok.status, JSON.stringify(ok)).toBe(200);
  await expect(ph.getByText('It is now one of your devices.')).toBeVisible({ timeout: 30_000 });
}
async function unlockPage(p: Page, g: Gw) { await p.goto(`${g.url}/login`); await p.locator('#unlock-password').fill(PASSWORD, { timeout: 30_000 }); await p.locator('#unlock-password').press('Enter'); await expect(p.locator('.page-title').first()).toBeVisible({ timeout: 30_000 }); }
const go = (p: Page, to: string) => p.evaluate((t) => { history.pushState({}, '', t); window.dispatchEvent(new PopStateEvent('popstate')); }, to);

// ─── What the Authority Server holds ───
const grantsOf = async (a: Account, authorizationId: string) => (await db.query(`select op, mandate_version, key_id, "grant" as g from mandate_grants where user_id = $1 and authorization_id = $2 order by stored_at`, [a.userId, authorizationId])).rows as Array<{ op: string; mandate_version: number; key_id: string; g: Record<string, any> }>;
const ended = async (authorizationId: string) => (await db.query(`select 1 from authorization_revocations where authorization_id = $1`, [authorizationId])).rowCount === 1;
const activeKeys = async (a: Account) => (await db.query(`select key_id from devices where user_id = $1 and removed_seq is null`, [a.userId])).rows.map((r) => r.key_id as string);

const write = async (c: Client, title: string) => tool(c, 'records__create_record', { title, content: 'x', type: 'note' });
/** The AI's own view of how much of today's limit is used. */
async function usedToday(c: Client): Promise<string> { return /(\d+) \/ 10/.exec((await tool(c, 'list-authorizations', { domain: 'records' })).text)?.[1] ?? 'none'; }
async function live(c: Client): Promise<void> { await until('the AI can use a records mandate', async () => (/Mandate id: authz_/.test((await tool(c, 'list-authorizations', { domain: 'records' })).text) ? true : undefined), 90_000, 1_000); }

async function openPhone(ph: Page, tab: string): Promise<void> {
  await ph.goto(stack.appUrl);
  await ph.getByRole('button', { name: /^Open with / }).click();
  await ph.getByRole('tab', { name: tab, exact: true }).click();
}
const heldCard = (p: Page, title: string) => p.getByTestId('held-card').filter({ hasText: title });
/** The give page has asked the gateway and can be confirmed. */
async function giveReady(p: Page): Promise<void> {
  await expect(p.getByTestId(MODE === 'password' ? 'give-password' : 'give-touch')).toBeVisible({ timeout: 30_000 });
}
/** The give page, from "what it says" to "Signed": the person's one confirmation. */
async function confirmGive(p: Page): Promise<void> {
  if (MODE === 'password') { await p.locator('#give-password').fill(PASSWORD, { timeout: 30_000 }); await p.getByTestId('give-password-button').click(); }
  else await p.getByTestId('give-touch-button').click({ timeout: 30_000 });
  await expect(p.getByTestId('give-done').or(p.getByTestId('give-touch-given')).first()).toBeVisible({ timeout: 60_000 });
}
/** The AI is refused with the fact and the one step: never "revoked", never the page's address. */
async function expectOnHoldForAi(c: Client, g: Gw): Promise<void> {
  const overview = (await tool(c, 'list-authorizations')).text;
  const refusal = await write(c, 'must not run');
  expect(refusal.isError, refusal.text).toBe(true);
  for (const text of [overview.slice(overview.indexOf('=== RULES ===') < 0 ? 0 : overview.indexOf('of the approver.') + 1), refusal.text]) {
    expect(text).toMatch(/on hold/i);
    expect(text).toContain("on a device that is no longer in the owner's account");
    expect(text).toContain('**Give again**');
    expect(text, 'nobody revoked it').not.toMatch(/revoked/i);
    expect(text, 'never the page address').not.toContain(g.url);
  }
  expect(refusal.text).toContain('No ticket was requested.');
}

let anna: Account;
let code = '';
let A: Gw;
let fromComputer = '';
let regiven = '';

test('b) the device a mandate was given on is removed: said before, on hold after, Give again makes a new mandate and the count goes on', async ({ browser }) => {
  test.setTimeout(600_000);
  anna = await newAccount(stack, 'Anna Muster');
  A = await gateway('a');
  await signIn(A, anna);
  const st = await call(A, 'POST', '/auth/device/setup/start', withCheck({ label: 'Office computer', checkKey: true }));
  expect(st.status, JSON.stringify(st)).toBe(200);
  const fin = await call(A, 'POST', '/auth/device/setup/finish', { setupId: st.json.setupId, enrolmentCode: await enrolmentCode(stack, db, anna) });
  expect(fin.status, JSON.stringify(fin)).toBe(200);
  code = st.json.recoveryCode;
  const computerKey = st.json.deviceKeyId as string;
  await records(A);
  const phone = await phonePage(browser);
  const ph = phone.page;
  await pairPhone(A, ph);

  // Given on the phone for this computer, and used twice by the AI.
  const req = { ...REQ, title: 'Customer notes' };
  const pre = await call(A, 'POST', '/api/mandate/prepare', req);
  const sent = await call(A, 'POST', '/api/mandate/give-on-phone', { ...req, planHash: pre.json.planHash });
  expect(sent.status, JSON.stringify(sent)).toBe(200);
  await ph.goto(stack.appUrl);
  await ph.getByRole('button', { name: /^Open with / }).click();
  await ph.getByTestId('btn-give').click({ timeout: 30_000 });
  const old = await until('the phone gave it', async () => (await call(A, 'GET', `/api/mandate/give-on-phone/${sent.json.mandateId}`)).json?.authorizationId as string | undefined, 60_000, 1_000);
  const agent = await ai(A);
  const cx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  try {
    await live(agent);
    for (const t of ['one', 'two']) expect((await write(agent, t)).isError).toBe(false);
    expect(await usedToday(agent)).toBe('2');
    const [oldGrant] = await grantsOf(anna, old);
    expect(oldGrant.key_id, 'the phone signed it').not.toBe(computerKey);

    // Before the person confirms: how many mandates stop.
    await openPhone(ph, 'Devices');
    await ph.getByTestId('device-row').filter({ hasText: 'My phone' }).getByTestId('device-remove').click();
    await expect(ph.getByTestId('remove-mandates')).toContainText('1 mandate was given on this phone. It stops', { timeout: 20_000 });
    await shot(ph, 'b1-phone-remove');
    await ph.getByTestId('remove-confirm').click();
    await until('the phone is removed', async () => ((await activeKeys(anna)).length === 1 ? true : undefined), 30_000);

    // Afterwards: refused, with the fact; on hold on the page, never active.
    await call(A, 'POST', '/resync-gates');
    await expectOnHoldForAi(agent, A);
    const held = (await call(A, 'GET', '/api/mandate/held-back')).json.held as Array<Record<string, unknown>>;
    expect(held.map((h) => [h.authorizationId, h.code, h.ownerIsYou])).toEqual([[old, 'given_on_removed_device', true]]);
    const p = await cx.newPage();
    await unlockPage(p, A);
    await go(p, '/mandates');
    await expect(heldCard(p, 'Customer notes')).toContainText('You gave this on a device that is no longer in your account.', { timeout: 20_000 });
    await expect(p.getByText('Active (0)')).toBeVisible();
    await shot(p, 'b2-mandates-on-hold');

    // Give again: the old limits and the old text, in full, then one confirmation.
    await heldCard(p, 'Customer notes').getByTestId('held-give-again').click();
    await expect(p.getByText('(2 of 10 used)')).toBeVisible({ timeout: 20_000 });
    await expect(p.getByTestId('old-limits-unread')).toHaveCount(0);
    await shot(p, 'b3-give-again-limits');
    await p.getByRole('button', { name: /^Next/ }).click();
    await expect(p.getByLabel('Intent', { exact: true })).toHaveValue(REQ.intent);
    await expect(p.getByTestId('old-intent-unread')).toHaveCount(0);
    await p.getByRole('button', { name: 'Continue to Review' }).click();
    await giveReady(p);
    await expect(p.getByText(REQ.intent)).toBeVisible();
    await shot(p, 'b4-give-again-sign');
    // Give again starts at "Review Each Action"; the person chooses Automatic again. The page then asks the gateway what that would give.
    const prepared = p.waitForResponse((r) => r.url().endsWith('/api/mandate/prepare') && r.status() === 200);
    await p.getByText('Automatic', { exact: true }).first().click();
    await prepared;
    await p.waitForTimeout(500);
    expect((await call(A, 'GET', '/api/mandate/held-back')).json.held, 'nothing changes before the person confirms').toHaveLength(1);
    await confirmGive(p);
    await shot(p, 'b5-given');

    const now = (await db.query(`select authorization_id, mandate_version, op, key_id, "grant" as g from mandate_grants where user_id = $1 and op <> 'revoke' order by stored_at`, [anna.userId])).rows;
    expect(now).toHaveLength(2);
    regiven = now[1].authorization_id;
    expect([now[1].op, now[1].mandate_version, now[1].key_id, now[1].g.replaces], 'a NEW grant by this computer that names the old one').toEqual(['grant', 1, computerKey, old]);
    expect(now[1].g.mandate_id).not.toBe(now[0].g.mandate_id);
    expect(now[1].g.bounds_hash, 'the same limits').toBe(now[0].g.bounds_hash);
    expect(await ended(old), 'the old one is ended: no duplicate').toBe(true);
    expect((await grantsOf(anna, old)).some((g) => g.op === 'revoke' && g.key_id === computerKey), 'with this computer\'s signature').toBe(true);

    // It works again, and what was used today stays used.
    await live(agent);
    expect(await usedToday(agent), 'the count is not reset').toBe('2');
    await until('nothing waits any more', async () => ((await call(A, 'GET', '/api/mandate/held-back')).json.held.length === 0 ? true : undefined), 30_000, 1_000);
    // The old one never comes back: it cannot be given again or ended a second time.
    const again = await call(A, 'POST', '/api/mandate/prepare', { ...req, replaces: old });
    expect(again.json.blocked?.code, JSON.stringify(again)).toBe('mandate_revoked');

    fromComputer = await give(A, { ...REQ, title: 'Meeting notes' });
  } finally {
    await agent.close().catch(() => undefined);
    await cx.close();
    await phone.close();
  }
});

test('a) recovery with the master code on a new computer: one code and one link, the old mandates wait on hold, given again or ended', async ({ browser }) => {
  test.setTimeout(600_000);
  // A new computer as the person has it: an empty data folder, no account key, the start page.
  const C = await gateway('c');
  const cx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const p = await cx.newPage();
  let agent: Client | undefined;
  try {
    await p.goto(`${C.url}/login#claim=${CLAIM}`);
    await p.getByTestId('start-recover').click();
    await p.locator('input[type=password]').nth(0).fill(PASSWORD);
    await p.locator('input[type=password]').nth(1).fill(PASSWORD);
    await p.getByRole('button', { name: 'Set password' }).click();
    // Before the person confirms: what stops.
    await expect(p.getByTestId('recover-mandates-stop')).toContainText('they all stop');
    await shot(p, 'a1-master-code');
    await p.locator('#recover-code').fill(code);
    if (MODE === 'password') await p.locator('#recover-password').fill(PASSWORD);
    const mails = () => [...readFileSync(process.env.HAP_E2E_PHONE_MAIL_LOG!, 'utf8').matchAll(/https?:\/\/\S+\/recover\/link\?token=[A-Za-z0-9_-]+/g)].map((m) => m[0]);
    const before = mails().length;
    const popup = cx.waitForEvent('page');
    await p.getByRole('button', { name: 'Continue', exact: true }).click();
    const as = await popup;
    const link = await until('the email', async () => mails()[before], 20_000);
    await expect(p.getByText('Office computer')).toBeVisible();
    await shot(p, 'a2-waiting');
    const mail = await cx.newPage();
    await mail.goto(link.replace(/^https?:\/\/[^/]+/, stack.asUrl));
    await mail.getByRole('button', { name: 'Continue' }).click();
    await expect(mail.getByText('Go back to the Suveren Gateway page in this browser')).toBeVisible();
    await mail.close();
    await as.reload();
    await expect(as.getByText('Your mandates stay')).toHaveCount(0);
    await as.getByRole('button', { name: 'Recover your account' }).click();
    await expect(p.getByTestId('recover-next')).toBeVisible({ timeout: 60_000 });
    await expect(p.getByTestId('recover-next')).toContainText('give again the ones you still want');
    expect(mails().length - before, 'one email link for the whole way').toBe(1);
    await shot(p, 'a3-done');
    await as.close().catch(() => undefined);
    await session(C, await fetch(`${C.url}/auth/unlock`, { method: 'POST', headers: { 'content-type': 'application/json', origin: C.url }, body: JSON.stringify({ password: PASSWORD }) }));
    expect((await call(C, 'GET', '/auth/platform/capabilities')).json.checkWith, 'the new computer can give mandates at once').toBe(MODE);
    await records(C);

    // The old computer is out.
    const oldAgent = await ai(A);
    await call(A, 'POST', '/resync-gates');
    expect((await write(oldAgent, 'from the old computer')).isError, 'the removed computer is refused').toBe(true);
    await oldAgent.close();

    // The AI on the new computer hears the fact, not "no mandate".
    agent = await ai(C);
    await call(C, 'POST', '/resync-gates');
    await expectOnHoldForAi(agent, C);

    // Both old mandates wait, from the server's list; none is shown as active.
    await p.getByTestId('recover-next-button').click();
    await expect(p.getByTestId('held-card')).toHaveCount(2, { timeout: 30_000 });
    for (const t of ['Customer notes', 'Meeting notes']) await expect(heldCard(p, t).getByTestId('held-step')).toContainText('This computer never saw this mandate itself. It shows what');
    await expect(p.getByText('Active (0)')).toBeVisible();
    await shot(p, 'a4-mandates-on-hold');
    await go(p, '/');
    await expect(p.getByTestId('col-mandates')).toBeVisible({ timeout: 20_000 });
    await expect(p.getByText(/more mandates? in force/)).toHaveCount(0);
    await shot(p, 'a5-dashboard');

    // One is not wanted any more: End works.
    await go(p, '/mandates');
    await heldCard(p, 'Meeting notes').getByTestId('held-end').click();
    await p.getByRole('button', { name: /^End the mandate for/ }).click();
    await expect(p.getByText(/^Ended\./)).toBeVisible({ timeout: 20_000 });
    expect(await ended(fromComputer)).toBe(true);
    await p.getByRole('button', { name: 'Close' }).first().click();
    await expect(heldCard(p, 'Meeting notes')).toHaveCount(0, { timeout: 20_000 });

    // The other is given again: the old limits are filled in, the text was locked for the old computer.
    await heldCard(p, 'Customer notes').getByTestId('held-give-again').click();
    await expect(p.getByText('(2 of 10 used)')).toBeVisible({ timeout: 20_000 });
    await p.getByRole('button', { name: /^Next/ }).click();
    await expect(p.getByTestId('old-intent-unread')).toBeVisible();
    await shot(p, 'a6-text-to-write-again');
    await p.getByLabel('Intent', { exact: true }).fill('Keep the notes of customer calls, again.');
    await p.getByRole('button', { name: 'Continue to Review' }).click();
    await giveReady(p);
    await shot(p, 'a7-sign');
    await confirmGive(p);
    const rows = (await db.query(`select authorization_id, key_id, mandate_version, "grant" as g from mandate_grants where user_id = $1 and op <> 'revoke' order by stored_at`, [anna.userId])).rows;
    const last = rows.at(-1)!;
    expect([last.mandate_version, last.g.replaces]).toEqual([1, regiven]);
    expect(await activeKeys(anna), 'signed by the new computer, the only device').toEqual([last.key_id]);
    expect(await ended(regiven)).toBe(true);
    await live(agent);
    expect(await usedToday(agent), 'the count is not reset by the recovery').toBe('2');
    // This mandate asks first (the give page's own choice): a write becomes a request, and no second mandate covers it.
    const list = (await tool(agent, 'list-authorizations', { domain: 'records' })).text;
    expect(list.match(/Mandate id: authz_/g), 'one mandate, no duplicate').toHaveLength(1);
  } finally {
    await agent?.close().catch(() => undefined);
    await cx.close();
  }
});

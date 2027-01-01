/**
 * The start page of a new computer, from an empty data folder, as a person meets it: no account key, no session made by the test.
 *
 *   1. the first computer: Connect, unlock password, master code, dashboard; here after the person pressed the wrong button first
 *      (Connect at once is gateway-start-setup.spec.ts);
 *   2. a second computer, added from the phone: "Add this computer from my phone" on the start page, unlock password, the QR, the codes;
 *   3. a new computer when the others are gone: Connect is refused (the account already has a device) and names two ways; "Use your master
 *      code" is a button there; unlock password, the code, one email link, dashboard; the other devices are out.
 *
 * Until this fix (also in gateway 0.58.0) 2 and 3 were dead ends: the page named both ways and offered neither.
 *
 * Real: the gateways (built from the checkout, each with its own empty data folder), the Authority Server with its Connect and recovery
 * pages, the phone app in a browser with a virtual authenticator, the browser. Taken from the mail log: the sign-in code and the link.
 * On Linux the check is the unlock password; with HAP_E2E_HELPER_APP the debug unlock helper does Touch ID in software.
 * Not covered: a real Touch ID sensor, Windows Hello, a real phone.
 */
import { test, expect, type Page, type Browser, type BrowserContext } from '@playwright/test';
import type pg from 'pg';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ProcessManager } from '../../src/helpers/process-manager';
import { GW_DIR, newSecret, startControlPlane, startMcpServer, type StackOptions } from '../../src/helpers/gateway-stack';
import { e2ePort } from '../../src/helpers/ports';
import { connectDb, qrMatrix, stackFromEnv, until, type PhoneStack } from '../../src/helpers/phone-app';
import { newAccount, confirmOnAs, type Account } from './connect-flow';

const helper = process.env.HAP_E2E_HELPER_APP;
const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
const NO_TOUCH_ID_HERE = process.platform !== 'darwin' || process.arch !== 'arm64';
// A gateway from before the fix has no such buttons (a compatibility run against a released gateway).
const HAS_OTHER_WAYS = readFileSync(join(GW_DIR, 'apps', 'ui', 'src', 'components', 'device', 'StartScreens.tsx'), 'utf8').includes('start-recover');
test.skip(!!unavailable, `chain gateway not available: ${unavailable}`);
test.skip(!helper && !NO_TOUCH_ID_HERE, 'a check key is needed: the password check key (Linux CI) or the debug unlock helper (HAP_E2E_HELPER_APP)');
test.skip(({ browserName }) => browserName !== 'chromium', 'only Chromium has a virtual authenticator');
test.use({ launchOptions: { args: ['--disable-blink-features=AutomationControlled', '--use-mock-keychain', '--password-store=basic'] }, actionTimeout: 30_000 });
test.describe.configure({ mode: 'serial' });

const PASSWORD = 'correct horse battery staple 42';
const CLAIM = 'E2E-CLAIM-0001';
let port = Number(process.env.HAP_E2E_START_WAYS_BASE_PORT ?? e2ePort(19760));
let stack: PhoneStack;
let db: pg.Client;
const pm = new ProcessManager();
const dirs: string[] = [];
test.beforeAll(async () => { if (unavailable) return; stack = stackFromEnv(); db = await connectDb(stack); });
test.afterAll(async () => { await db?.end().catch(() => undefined); await pm.killAll(); for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

/** A screenshot at the page's own width, and one at a phone's width. */
async function shot(p: Page, name: string): Promise<void> {
  const dir = process.env.HAP_E2E_SHOTS_DIR;
  const save = async (n: string) => { const path = dir ? join(dir, `${n}.png`) : test.info().outputPath(`${n}.png`); await p.screenshot({ path, fullPage: true }); await test.info().attach(n, { path, contentType: 'image/png' }); };
  await save(name);
  const size = p.viewportSize();
  if (size && size.width > 400) { await p.setViewportSize({ width: 375, height: 812 }); await p.waitForTimeout(300); await save(`${name}-375`); await p.setViewportSize(size); }
}

interface Gw { name: string; url: string; headers: Record<string, string> }
/** A new computer: an empty data folder, nobody signed in. */
async function newComputer(name: string): Promise<Gw> {
  const dataDir = mkdtempSync(join(tmpdir(), `hap-e2e-start-${name}-`));
  dirs.push(dataDir);
  const ports = { cp: port++, mcp: port++ };
  const so: StackOptions = {
    dataDir, ports, secret: newSecret(), asUrl: stack.asUrl,
    extraEnv: {
      SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_APP_ORIGIN: stack.appUrl, SUVEREN_DEVICE_KEYS: 'on', SUVEREN_FIRST_START_CLAIM: CLAIM,
      ...(helper ? { SUVEREN_HELPER_APP: helper, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' } : {}),
    },
  };
  await startControlPlane(pm, so, `${name}-cp`);
  await startMcpServer(pm, so, `${name}-mcp`);
  return { name, url: `http://localhost:${ports.cp}`, headers: {} };
}
/** A second page session of the same person on that computer, to read what the page shows (the QR's text). */
async function session(g: Gw): Promise<void> {
  const res = await fetch(`${g.url}/auth/unlock`, { method: 'POST', headers: { 'content-type': 'application/json', origin: g.url }, body: JSON.stringify({ password: PASSWORD }) });
  const b = (await res.json()) as { sessionToken?: string };
  expect(res.status, JSON.stringify(b)).toBe(200);
  const cookie = /suveren_page_session=([^;]+)/.exec(res.headers.get('set-cookie') ?? '')?.[1];
  g.headers = { 'content-type': 'application/json', origin: g.url, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': b.sessionToken! };
}
async function call(g: Gw, method: 'GET' | 'POST', path: string, body?: unknown): Promise<{ status: number; json: any }> {
  const res = await fetch(`${g.url}${path}`, { method, headers: g.headers, body: body === undefined ? undefined : JSON.stringify(body) });
  return { status: res.status, json: await res.json().catch(() => null) };
}
/** Does the first computer confirm with the unlock password? Asked of it, not guessed (a Mac without Touch ID does too). */
let byPassword = false;
const withCheck = <T extends object>(b: T): T & { password?: string } => (byPassword ? { ...b, password: PASSWORD } : b);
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

/** The start page of a new computer, in a browser that has never been there. */
async function startPage(browser: Browser, g: Gw): Promise<{ cx: BrowserContext; p: Page }> {
  const cx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const p = await cx.newPage();
  await p.goto(`${g.url}/login#claim=${CLAIM}`); // the address `suveren-gateway open` builds
  await expect(p.getByRole('heading', { name: 'Connect to your Suveren account' })).toBeVisible({ timeout: 20_000 });
  return { cx, p };
}
async function setPassword(p: Page): Promise<void> {
  await expect(p.getByRole('heading', { name: 'Set an unlock password' })).toBeVisible({ timeout: 30_000 });
  await p.locator('input[type=password]').nth(0).fill(PASSWORD);
  await p.locator('input[type=password]').nth(1).fill(PASSWORD);
  await p.getByRole('button', { name: 'Set password' }).click();
}
/** This computer confirms with the unlock password (Linux), or the person chooses it on a Mac without Touch ID: typed once more. */
async function typePasswordIfAsked(p: Page, next: ReturnType<Page['locator']>): Promise<void> {
  const field = p.locator('#setup-password');
  const choice = p.getByTestId('setup-password-choice');
  await expect(field.or(choice).or(next).first()).toBeVisible({ timeout: 60_000 });
  if (await choice.isVisible()) await choice.click();
  if (await field.isVisible()) { await field.fill(PASSWORD); await p.getByTestId('setup-begin-password').click(); }
}
const devices = async (a: Account) => (await db.query(`select label, kind from devices where user_id = $1 and removed_seq is null order by added_seq`, [a.userId])).rows as Array<{ label: string; kind: string }>;
const mails = () => [...readFileSync(process.env.HAP_E2E_PHONE_MAIL_LOG!, 'utf8').matchAll(/https?:\/\/\S+\/recover\/link\?token=[A-Za-z0-9_-]+/g)].map((m) => m[0]);

let anna: Account;
let code = '';
let first: Gw;

test('1. the first computer, also after the wrong button: Connect, unlock password, master code, dashboard', async ({ browser }) => {
  test.setTimeout(240_000);
  anna = await newAccount(stack, 'Anna Start');
  first = await newComputer('first');
  const { cx, p } = await startPage(browser, first);
  await shot(p, 's1-start');
  if (HAS_OTHER_WAYS) {
    // A new person who pressed the wrong button: Back before the password leads to the start page, Back after it to the choice with Connect.
    await p.getByTestId('start-add').click();
    await p.getByTestId('start-way-back').click();
    await p.getByTestId('start-add').click();
    await setPassword(p);
    await expect(p.getByRole('heading', { name: 'Add this computer' })).toBeVisible({ timeout: 60_000 });
    await p.getByRole('button', { name: 'Back', exact: true }).click();
    await p.getByRole('button', { name: 'Connect', exact: true }).click();
    await typePasswordIfAsked(p, p.getByRole('heading', { name: 'Connect this computer to your Suveren account' }));
    const popup = cx.waitForEvent('page');
    await p.getByRole('button', { name: 'Connect', exact: true }).click();
    await confirmOnAs(await popup, anna.email);
  } else {
    const popup = cx.waitForEvent('page');
    await p.getByRole('button', { name: 'Connect', exact: true }).click();
    await confirmOnAs(await popup, anna.email);
    await setPassword(p);
  }
  const codeBox = p.locator('.recovery-code');
  if (!HAS_OTHER_WAYS) await typePasswordIfAsked(p, codeBox);
  await expect(codeBox).toBeVisible({ timeout: 60_000 });
  code = (await codeBox.innerText()).trim();
  await p.getByRole('checkbox').check();
  await p.getByRole('button', { name: 'Continue', exact: true }).click();
  await expect(p.getByText(`Connected as ${anna.name} (${anna.email}). You are signed in.`)).toBeVisible({ timeout: 60_000 });
  await p.getByRole('button', { name: 'Continue', exact: true }).click();
  await expect(p.locator('.page-title').first()).toBeVisible({ timeout: 30_000 });
  expect(await devices(anna)).toHaveLength(1);
  await cx.close();
});

test('2. a second computer, added from the phone', async ({ browser }) => {
  test.skip(!HAS_OTHER_WAYS, 'this gateway\'s start page does not offer it');
  test.setTimeout(300_000);
  await session(first);
  byPassword = (await call(first, 'GET', '/auth/platform/capabilities')).json.checkWith === 'password';
  const phone = await phonePage(browser);
  await pairPhone(first, phone.page);
  const second = await newComputer('second');
  const { cx, p } = await startPage(browser, second);
  await p.getByTestId('start-add').click();
  await expect(p.getByText('Connected to'), 'nothing was connected').toHaveCount(0);
  await setPassword(p);
  await expect(p.getByRole('heading', { name: 'Add this computer' })).toBeVisible({ timeout: 60_000 });
  await p.locator('button.btn-primary').first().click(); // shows the code
  await session(second);
  const qr = await until('the QR', async () => (await call(second, 'GET', '/auth/device/pairing/status')).json?.view?.qr as string | undefined, 30_000);
  await shot(p, 's2-qr');
  const ph = phone.page;
  await ph.goto(stack.appUrl);
  await ph.getByRole('button', { name: /^Open with / }).click();
  await ph.getByRole('tab', { name: 'Devices', exact: true }).click();
  await ph.evaluate((m) => { (window as any).__qr = m; }, qrMatrix(qr));
  await ph.getByRole('button', { name: 'Add a computer' }).click();
  await ph.getByRole('button', { name: 'Scan the code' }).click({ timeout: 8_000 }).catch(() => undefined);
  await until('the page asks whose account it is', async () => ((await call(second, 'GET', '/auth/device/pairing/status')).json?.view?.step === 'review' ? true : undefined), 60_000);
  await p.waitForTimeout(2_500);
  await shot(p, 's2-review');
  const pw = p.locator('input[type=password]');
  if (await pw.first().isVisible().catch(() => false)) await pw.first().fill(PASSWORD);
  await p.locator('button.btn-primary').first().click(); // "yes, this is my account"
  const shown = await until('the code to compare', async () => (await call(second, 'GET', '/auth/device/pairing/status')).json?.view?.code as string | undefined, 60_000);
  await expect(p.getByText(shown).first()).toBeVisible({ timeout: 15_000 });
  await ph.getByRole('button', { name: shown }).first().click();
  await until('two computers and a phone', async () => ((await devices(anna)).length === 3 ? true : undefined), 60_000);
  await p.waitForTimeout(3_000);
  const go = p.getByRole('button', { name: /^Continue/ });
  if (await go.first().isVisible().catch(() => false)) await go.first().click();
  await expect(p.locator('.page-title').first()).toBeVisible({ timeout: 30_000 });
  await shot(p, 's2-dashboard');
  await cx.close();
  await phone.close();
});

test('3. a new computer when the others are gone: Connect is refused and names the master code, which is a button there', async ({ browser }) => {
  test.skip(!HAS_OTHER_WAYS, 'this gateway\'s start page does not offer it');
  test.setTimeout(300_000);
  const third = await newComputer('third');
  const { cx, p } = await startPage(browser, third);
  const popup = cx.waitForEvent('page');
  await p.getByRole('button', { name: 'Connect', exact: true }).click();
  // The Authority Server signs the person in and refuses: this account already has a device.
  await confirmOnAs(await popup, anna.email);
  await expect(p.getByText('This account already has a device.')).toBeVisible({ timeout: 30_000 });
  await shot(p, 's3-refused');
  await p.getByTestId('start-recover').click();
  await setPassword(p);
  await expect(p.getByRole('heading', { name: 'Use your master code' })).toBeVisible({ timeout: 30_000 });
  await shot(p, 's3-master-code');
  await p.locator('#recover-code').fill(code);
  const again = p.locator('#recover-password');
  if (await again.isVisible().catch(() => false)) await again.fill(PASSWORD);
  const before = mails().length;
  const asPage = cx.waitForEvent('page');
  await p.getByRole('button', { name: 'Continue', exact: true }).click();
  const as = await asPage;
  const link = await until('the email', async () => mails()[before], 20_000);
  const mail = await cx.newPage();
  await mail.goto(link.replace(/^https?:\/\/[^/]+/, stack.asUrl));
  await mail.getByRole('button', { name: 'Continue' }).click();
  await expect(mail.getByText('Go back to the Suveren Gateway page in this browser')).toBeVisible();
  await mail.close();
  await as.reload();
  await as.getByRole('button', { name: 'Recover your account' }).click();
  await until('this computer is the only device', async () => ((await devices(anna)).length === 1 ? true : undefined), 60_000);
  // The gateway's last screen (from 0.59: it says the mandates stopped), then the app.
  const next = p.getByTestId('recover-next-button').or(p.getByRole('button', { name: 'Continue', exact: true }));
  await expect(p.getByText('Done. This computer is set up and signed in.')).toBeVisible({ timeout: 60_000 });
  await next.first().click();
  await expect(p.locator('.page-title').first()).toBeVisible({ timeout: 30_000 });
  await shot(p, 's3-in');
  await cx.close();
});

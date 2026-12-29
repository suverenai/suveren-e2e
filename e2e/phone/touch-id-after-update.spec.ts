/**
 * After the update to gateway 0.59 (security review 1b, gateway #370): a touch opens the page only in a browser that signed
 * in there with the password before. Right after the update no browser is known. This journey is the person who only
 * ever used Touch ID (and perhaps forgot the password): can they still get into their own page, and does a stranger
 * still get nothing?
 *
 * Real: the Authority Server, a gateway of its own (control plane + MCP server, built), the unlock helper's DEBUG build
 * with its software backend (DESIGN.md section 9; never shipped), the gateway page in a real browser, and the opener the
 * gateway's own CLI writes for `suveren-gateway open` (bundle/lib/claim-fragment.mjs, the function `open` calls).
 * Seams: the set-up runs through the gateway's API, as on a gateway set up before 0.59 (so no browser is known); the
 * update is a restart with the browser list removed (a 0.58 data folder has none); `open` itself is not run, because it
 * launches the computer's default browser: the test opens the address it would hand over.
 *
 *   U1 after the update a fresh browser gets no Touch ID button, and a touch is refused before any prompt
 *   U2 the address from `suveren-gateway open`: the Touch ID button; one touch opens the page, no password typed
 *   U3 that browser is known from then on: after a sign-out, Touch ID again without an opener
 *   U4 the opener is used up: another browser with the same address gets no button and no session
 */
import { test, expect, type Page } from '@playwright/test';
import type pg from 'pg';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { ProcessManager } from '../../src/helpers/process-manager';
import { GW_DIR, newSecret, startControlPlane, startMcpServer, type StackOptions } from '../../src/helpers/gateway-stack';
import { connectDb, enrolmentCode, newPerson, stackFromEnv, type PhoneStack, type Person } from '../../src/helpers/phone-app';

const helper = process.env.HAP_E2E_HELPER_APP;
const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
test.skip(!helper, 'Touch ID journeys need the debug unlock helper (HAP_E2E_HELPER_APP): the macOS CI job');
test.skip(!!unavailable, `chain gateway not available: ${unavailable}`);
test.skip(({ browserName }) => browserName !== 'chromium', 'the gateway page is the same in every browser');
test.use({ launchOptions: { args: ['--disable-blink-features=AutomationControlled'] } });

const PASSWORD = 'correct horse battery staple 42';
// Ports not used by any lane on the machine map nor by the rest of the phone suite (19940-19963).
const PORTS = { cp: Number(process.env.HAP_E2E_UPDATE_GW_CP_PORT ?? 19964), mcp: Number(process.env.HAP_E2E_UPDATE_GW_MCP_PORT ?? 19965) };
const TOUCH = 'Unlock with Touch ID';

let stack: PhoneStack;
let db: pg.Client;
const pm = new ProcessManager();
let dir: string | undefined;
let o: StackOptions;
let gw: string;

async function startGateway(tag: string): Promise<void> {
  await startControlPlane(pm, o, `upd-cp-${tag}`);
  await startMcpServer(pm, o, `upd-mcp-${tag}`);
}

test.beforeAll(async () => {
  if (!helper || unavailable) return;
  stack = stackFromEnv();
  db = await connectDb(stack);
  dir = mkdtempSync(join(tmpdir(), 'hap-e2e-touch-update-'));
  o = {
    dataDir: dir, ports: PORTS, secret: newSecret(), asUrl: stack.asUrl,
    extraEnv: { SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_HELPER_APP: helper, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' },
  };
  await startGateway('1');
  gw = `http://localhost:${PORTS.cp}`;
});
test.afterAll(async () => {
  await pm.killAll();
  await db?.end().catch(() => undefined);
  if (dir) rmSync(dir, { recursive: true, force: true });
});

async function signInAndSetPassword(p: Person): Promise<Record<string, string>> {
  const login = await fetch(`${gw}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': p.apiKey }, body: '{}' });
  expect(login.status, await login.clone().text()).toBe(200);
  const set = await fetch(`${gw}/auth/password/set`, { method: 'POST', headers: { 'content-type': 'application/json', origin: gw, 'x-api-key': p.apiKey }, body: JSON.stringify({ password: PASSWORD }) });
  const body = (await set.json()) as { sessionToken?: string };
  expect(set.status, JSON.stringify(body)).toBe(200);
  const cookie = /suveren_page_session=([^;]+)/.exec(set.headers.get('set-cookie') ?? '')?.[1];
  expect(cookie).toBeTruthy();
  return { 'content-type': 'application/json', origin: gw, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': body.sessionToken! };
}

/**
 * What `suveren-gateway open` hands to the browser, built by the gateway's own CLI libraries as openUi() does: the
 * first-start opener while a set-up code waits, else the opener for one touch; never on the command line itself but in
 * a hand-off page in the owner-only data folder (bundle/lib/handoff.mjs), whose path is all that is passed on.
 * Returns that page's file address and the gateway address it goes on to.
 */
async function addressFromOpen(): Promise<{ handed: string; target: string }> {
  const lib = (name: string) => pathToFileURL(join(GW_DIR, 'bundle', 'lib', name)).href;
  const m = (await import(lib('claim-fragment.mjs'))) as { openerFragment: (d: string) => string; touchOpenerFragment?: (d: string) => string };
  const fragment = m.openerFragment(dir!) || (m.touchOpenerFragment?.(dir!) ?? '');
  const target = `${gw}/${fragment}`;
  if (!fragment || !existsSync(join(GW_DIR, 'bundle', 'lib', 'handoff.mjs'))) return { handed: target, target };
  const h = (await import(lib('handoff.mjs'))) as { handoffUrl: (d: string, t: string, ttl: number) => string | null };
  return { handed: h.handoffUrl(dir!, target, 120_000) ?? gw, target };
}

/** What the page's own touch call answers in this browser, without the page's key (any program can send this). */
const bareTouch = (page: Page) => page.evaluate(async () => {
  const r = await fetch('/auth/unlock/platform', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  return { status: r.status, body: await r.json().catch(() => ({})) as { code?: string; sessionToken?: string } };
});

/** The unlock form is drawn (DEC-98: complete at its first paint), with or without the Touch ID button. */
async function unlockForm(page: Page, url: string): Promise<{ touchHere: boolean | undefined }> {
  const status = page.waitForResponse((r) => r.url().endsWith('/auth/platform/status'), { timeout: 30_000 });
  await page.goto(url);
  const s = (await (await status).json()) as { unlockEnabled?: boolean; touchHere?: boolean };
  expect(s.unlockEnabled, 'Touch ID unlock is on for this gateway').toBe(true);
  await expect(page.locator('#unlock-password')).toBeVisible({ timeout: 30_000 });
  return { touchHere: s.touchHere };
}

test('after the update: Touch ID still opens the page from `suveren-gateway open`, a stranger still gets nothing', async ({ page, browser }, testInfo) => {
  test.setTimeout(300_000);
  const shot = async (name: string, p: Page = page) => {
    const path = testInfo.outputPath(`${name}.png`);
    await p.screenshot({ path, fullPage: true });
    await testInfo.attach(name, { path, contentType: 'image/png' });
  };

  // Before the update: this computer set up with a check key, Touch ID unlock on (through the API, no browser).
  const p = await newPerson(stack, 'After update');
  const headers = await signInAndSetPassword(p);
  const start = await fetch(`${gw}/auth/device/setup/start`, { method: 'POST', headers, body: JSON.stringify({ label: 'Office Mac', checkKey: true }) });
  const sb = (await start.json()) as { setupId: string };
  expect(start.status, JSON.stringify(sb)).toBe(200);
  const fin = await fetch(`${gw}/auth/device/setup/finish`, { method: 'POST', headers, body: JSON.stringify({ setupId: sb.setupId, enrolmentCode: await enrolmentCode(stack, db, p) }) });
  expect(fin.status, await fin.clone().text()).toBe(200);
  const en = await fetch(`${gw}/auth/platform/enable`, { method: 'POST', headers, body: JSON.stringify({ password: PASSWORD }) });
  expect(en.status, await en.clone().text()).toBe(200);

  // The update: a restart on data that knows no browser (a 0.58 data folder has no browser list).
  await pm.killAll();
  rmSync(join(dir!, 'touch-browsers.json'), { force: true });
  await startGateway('2');
  expect(existsSync(join(dir!, 'touch-browsers.json'))).toBe(false);
  const health = (await (await fetch(`${gw}/health`)).json()) as { vaultUnlocked?: boolean };
  expect(health.vaultUnlocked, 'after the restart the gateway is locked').toBe(false);

  // U1: the person's browser, as it opens the page after the update (a bookmark): no Touch ID, the password form.
  const u1 = await unlockForm(page, gw);
  expect(u1.touchHere, 'no browser is known after the update').toBe(false);
  await expect(page.getByRole('button', { name: TOUCH })).toHaveCount(0);
  await shot('u1-after-update-bookmark');
  // Any program on this computer (also another OS user's): refused before a prompt, no session.
  const stranger = await bareTouch(page);
  expect(stranger.status).toBe(403);
  expect(stranger.body.code).toBe('touch_not_here');
  expect(stranger.body.sessionToken).toBeUndefined();
  // No other door without the password: the master-code recovery needs a page session too.
  const recover = await page.evaluate(async () => (await fetch('/auth/device/recover/start', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).status);
  expect(recover, 'the master-code recovery needs a page session').toBe(401);

  // U2: the person runs `suveren-gateway open` (or clicks the "unlock me" notification): one touch, no password typed.
  const { handed, target: opened } = await addressFromOpen();
  expect(opened, '`suveren-gateway open` carries an opener for one touch on a gateway that is set up').toMatch(/#open=[A-Za-z0-9_-]{16,64}$/);
  expect(handed, 'the opener never goes on a command line: a hand-off page carries it').toMatch(/^file:\/\//);
  expect(handed).not.toContain('#open=');
  const u2 = await unlockForm(page, handed);
  expect(u2.touchHere).toBe(false);
  await expect(page.getByRole('button', { name: TOUCH }), 'the address from `open` offers Touch ID in a browser not known yet').toBeVisible({ timeout: 10_000 });
  await expect(page, 'the opener is taken out of the address bar').not.toHaveURL(/#open=/);
  await shot('u2-from-open');
  await page.getByRole('button', { name: TOUCH }).click();
  await expect(page.locator('.page-title').first(), 'one touch opens the page').toBeVisible({ timeout: 60_000 });
  await shot('u2b-in-with-touch');
  const touchCookie = (await page.context().cookies(`${gw}/auth/`)).filter((c) => c.name === `suveren_touch_${PORTS.cp}`);
  expect(touchCookie, 'the browser is known from now on').toHaveLength(1);

  // U3: sign-out, then the bookmark again: Touch ID, without an opener.
  await page.evaluate(() => fetch('/auth/logout', { method: 'POST' }));
  const u3 = await unlockForm(page, gw);
  expect(u3.touchHere).toBe(true);
  await page.getByRole('button', { name: TOUCH }).click();
  await expect(page.locator('.page-title').first()).toBeVisible({ timeout: 60_000 });
  await shot('u3-known-browser');

  // U4: the address was used once. Another browser with the same address (one that read it) gets nothing.
  const other = await browser.newContext();
  try {
    const page2 = await other.newPage();
    const u4 = await unlockForm(page2, opened);
    expect(u4.touchHere).toBe(false);
    await expect(page2.getByRole('button', { name: TOUCH })).toBeVisible({ timeout: 10_000 }); // the page cannot know it is used up
    const replay = await page2.evaluate(async (opener) => {
      const r = await fetch('/auth/unlock/platform', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ opener }) });
      return { status: r.status, body: await r.json().catch(() => ({})) as { code?: string; sessionToken?: string } };
    }, /#open=(.+)$/.exec(opened)![1]);
    expect(replay.status).toBe(403);
    expect(replay.body.code).toBe('touch_not_here');
    expect(replay.body.sessionToken).toBeUndefined();
    // And in the page: the touch is refused, the button goes, the password form stays.
    await page2.getByRole('button', { name: TOUCH }).click();
    await expect(page2.getByRole('button', { name: TOUCH })).toHaveCount(0, { timeout: 10_000 });
    await expect(page2.locator('#unlock-password')).toBeVisible();
    await expect(page2.locator('.page-title')).toHaveCount(0);
    await shot('u4-used-opener-other-browser', page2);
  } finally {
    await other.close();
  }
});

/**
 * The gateway page gives a mandate only under a profile version this gateway ships, and a refused Extend says why.
 *
 * Two faults met by gateways up to 0.58 when a new version of an area (here the newest `delegation`, the Setup mandate) is on the
 * Authority Server:
 *   1. a gateway that does not ship it yet offered it, and the mandate was revoked right after the person's touch;
 *   2. a gateway that does ship it moved a mandate to it on Extend; in a team whose admin had not enabled it yet, nobody could extend, and
 *      the page said "The mandate was not ended. Nothing changed. Try again.", the words of a failed End. Now the mandate is extended on
 *      its own version while the newer one waits, when the newer ones only add permission; otherwise the page says what the admin does.
 *
 * Real: the Authority Server (device keys on, every version of the local hap-profiles checkout), the gateway built from source, first
 * with the newest `delegation` versions left out of its own profiles (an older gateway), then the same data folder with all of them (the same
 * gateway after an update), the unlock helper's DEBUG build doing the Touch ID check in software, the page in a real browser.
 *
 * Runs in touchid.yml (its filter `touch-id` matches this file's name).
 */
import { test, expect, type Page } from '@playwright/test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type pg from 'pg';
import { ProcessManager } from '../../src/helpers/process-manager';
import { e2ePort } from '../../src/helpers/ports';
import { newSecret, startControlPlane, startMcpServer, PROFILES_DIR, type StackOptions } from '../../src/helpers/gateway-stack';
import { changeProfileCopy, profilesDirWithout } from '../../src/helpers/local-profiles';
import { loadProfile, newestProfileId } from '../../src/helpers/profiles';
import { connectDb, enrolmentCode, http, newPerson, show, until, stackFromEnv, type PhoneStack } from '../../src/helpers/phone-app';
import { typeTitle } from '../../src/helpers/give-page';

const helper = process.env.HAP_E2E_HELPER_APP;
const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
test.skip(!helper, 'Touch ID journeys need the debug unlock helper (HAP_E2E_HELPER_APP): the macOS CI job');
test.skip(!!unavailable, `chain gateway not available: ${unavailable}`);
test.skip(({ browserName }) => browserName !== 'chromium', 'the gateway page is the same in every browser');
test.use({ actionTimeout: 30_000, launchOptions: { args: ['--disable-blink-features=AutomationControlled', '--use-mock-keychain', '--password-store=basic'] } });

const PASSWORD = 'correct horse battery staple 42';
// Its own gateway: one gateway holds one person's device chain.
const PORTS = { cp: Number(process.env.HAP_E2E_SHIPPED_GW_CP_PORT ?? e2ePort(19746)), mcp: Number(process.env.HAP_E2E_SHIPPED_GW_MCP_PORT ?? e2ePort(19747)) };
const gw = `http://localhost:${PORTS.cp}`;
const NEWER = newestProfileId('delegation', PROFILES_DIR);
/** The same version on the server and in the gateway, one word different. */
const DIFFERS = newestProfileId('records', PROFILES_DIR);
const versionOf = (id: string) => id.split('@')[1];

let stack: PhoneStack;
let db: pg.Client;
const folders: string[] = [];
let options: StackOptions;
const pm = new ProcessManager();

async function startGateway(profilesDir: string): Promise<void> {
  const o = { ...options, extraEnv: { ...options.extraEnv, SUVEREN_PROFILES_DIR: profilesDir } };
  await startControlPlane(pm, o, 'shipped-cp');
  await startMcpServer(pm, o, 'shipped-mcp');
}
test.beforeAll(async () => {
  if (!helper || unavailable) return;
  stack = stackFromEnv();
  db = await connectDb(stack);
});
test.afterAll(async () => {
  await pm.killAll();
  await db?.end().catch(() => undefined);
  for (const d of folders) rmSync(d, { recursive: true, force: true });
});

/** An answer for every field the profile declares: its default, else its first allowed value. Read from the profile, so a new field needs no edit here. */
function answersFor(id: string, schema: 'boundsSchema' | 'scopeSchema'): Record<string, string | number> {
  const fields = (loadProfile(id, PROFILES_DIR)[schema] as { fields?: Record<string, { default?: string | number; enum?: string[]; type?: string; valuesFrom?: string; boundType?: { values?: string[] } }> } | undefined)?.fields ?? {};
  return Object.fromEntries(Object.entries(fields).filter(([k]) => k !== 'profile').map(([k, f]) => {
    const v = f.default ?? f.enum?.[0] ?? f.boundType?.values?.[0] ?? (f.valuesFrom === 'profiles' ? 'records' : undefined) ?? (f.type === 'number' ? 1 : undefined);
    if (v === undefined) throw new Error(`${id}: no default and no allowed value for ${k}; give this test an answer for it`);
    return [k, v];
  }));
}
async function unlockOnPage(page: Page): Promise<void> {
  await page.goto(gw);
  await page.getByRole('textbox', { name: 'Password' }).fill(PASSWORD, { timeout: 30_000 });
  await page.getByRole('button', { name: 'Unlock', exact: true }).click();
  await expect(page.locator('.page-title').first()).toBeVisible({ timeout: 30_000 });
}
async function goInPage(page: Page, path: string): Promise<void> {
  await page.evaluate((to) => { window.history.pushState({}, '', to); window.dispatchEvent(new PopStateEvent('popstate')); }, path);
}

/** The signable versions of Setup, newest first, as the checkout has them. */
const VERSIONS = ['0.7', '0.6', '0.5'].map((v) => `${NEWER.split('@')[0]}@${v}`);
// 0.6 → 0.7 only lengthens the maximum duration; 0.5 → 0.6 changes what "areas" means, so 0.5 never stands in.
for (const c of [{ has: VERSIONS[1], standsIn: true }, { has: VERSIONS[2], standsIn: false }]) test(`an older gateway gives Setup under ${versionOf(c.has)}; after its update, Extend ${c.standsIn ? 'stays on it while the newer one waits' : 'says what the team admin must do'}`, async ({ page }, testInfo) => {
  test.skip(NEWER !== VERSIONS[0], `needs delegation@0.7 as the newest in ${PROFILES_DIR}`);
  test.setTimeout(300_000);
  const shot = async (n: string) => { const path = testInfo.outputPath(`${n}.png`); await page.screenshot({ path, fullPage: true }); await testInfo.attach(n, { path, contentType: 'image/png' }); };
  const OLDER = c.has;
  const olderDir = profilesDirWithout(PROFILES_DIR, (id) => VERSIONS.slice(0, VERSIONS.indexOf(c.has)).includes(id));
  changeProfileCopy(olderDir, DIFFERS);
  const dir = mkdtempSync(join(tmpdir(), 'hap-e2e-shipped-'));
  folders.push(dir, olderDir);
  options = {
    dataDir: dir, ports: PORTS, secret: newSecret(), asUrl: stack.asUrl,
    extraEnv: { SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_HELPER_APP: helper!, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' },
  };
  await pm.killAll();
  await startGateway(olderDir);
  expect(newestProfileId('delegation', olderDir)).toBe(OLDER);

  // A team account whose admin enabled the older version only (as the Configure form saves it: everyone may give, no approvers).
  const p = await newPerson(stack, 'Shipped versions');
  const teamName = `Muster ${Date.now()}`;
  const made = await http(stack.asUrl, 'POST', '/api/groups', { apiKey: p.apiKey, body: { name: teamName } });
  expect(made.status, show(made)).toBeLessThan(300);
  const groupId = made.json.group.id as string;
  const enable = async (id: string) => {
    const put = await http(stack.asUrl, 'PUT', `/api/groups/${groupId}/profile-config/${encodeURIComponent(id)}`, { apiKey: p.apiKey, body: { approvers: [], grantors: 'all' } });
    expect(put.status, show(put)).toBe(200);
  };
  await enable(OLDER);
  await enable(DIFFERS);

  // The computer: signed in, password set, its device chain with a check key made by the debug helper.
  const login = await fetch(`${gw}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': p.apiKey }, body: '{}' });
  expect(login.status, await login.clone().text()).toBe(200);
  const set = await fetch(`${gw}/auth/password/set`, { method: 'POST', headers: { 'content-type': 'application/json', origin: gw, 'x-api-key': p.apiKey }, body: JSON.stringify({ password: PASSWORD }) });
  const sb = (await set.json()) as { sessionToken?: string };
  expect(set.status, JSON.stringify(sb)).toBe(200);
  const cookie = /suveren_page_session=([^;]+)/.exec(set.headers.get('set-cookie') ?? '')?.[1];
  const headers = { 'content-type': 'application/json', origin: gw, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': sb.sessionToken! };
  const start = await fetch(`${gw}/auth/device/setup/start`, { method: 'POST', headers, body: JSON.stringify({ label: 'Office Mac', checkKey: true }) });
  const started = (await start.json()) as { setupId: string };
  expect(start.status, JSON.stringify(started)).toBe(200);
  const fin = await fetch(`${gw}/auth/device/setup/finish`, { method: 'POST', headers, body: JSON.stringify({ setupId: started.setupId, enrolmentCode: await enrolmentCode(stack, db, p) }) });
  expect(fin.status, await fin.clone().text()).toBe(200);
  await unlockOnPage(page);

  // A version whose copies differ is refused when the give is prepared, that is before any touch.
  const differs = await fetch(`${gw}/api/mandate/prepare`, { method: 'POST', headers, body: JSON.stringify({ team: groupId, profile: DIFFERS, limits: answersFor(DIFFERS, 'boundsSchema'), scope: answersFor(DIFFERS, 'scopeSchema'), intent: 'x', mode: 'review', ttlSeconds: 3_600, title: 'x', discloseIdentity: false }) });
  expect(await differs.json()).toMatchObject({ code: 'profile_differs' });

  // 1. The picker: the Setup card is offered, under the version this gateway ships.
  await goInPage(page, '/mandates?new=1');
  const setup = page.locator('.profile-grid .card').filter({ has: page.getByRole('heading', { name: 'Setup' }) });
  await expect(setup).toHaveCount(1, { timeout: 30_000 });
  await shot('s1-picker');
  await setup.getByRole('button', { name: 'Give a mandate' }).click();
  await expect.poll(() => page.evaluate(() => (JSON.parse(sessionStorage.getItem('agentAuth') ?? '{}') as { profileId?: string }).profileId)).toBe(OLDER);

  // The limits page's answers, then the give page and the touch.
  await page.evaluate((gate) => { sessionStorage.setItem('agentGate', JSON.stringify(gate)); }, {
    bounds: { profile: OLDER, ...answersFor(OLDER, 'boundsSchema') }, context: answersFor(OLDER, 'scopeSchema'),
    gateContent: { intent: 'The AI prepares the mandates its work needs. I decide.' }, ttlConfig: { default: 3_600, max: 86_400 },
  });
  await goInPage(page, '/mandates/new/sign');
  await typeTitle(page, 'Setup');
  await page.locator('button', { hasText: /^1 hour$/ }).click();
  await expect(page.getByTestId('give-touch-button')).toBeEnabled({ timeout: 30_000 });
  await page.getByTestId('give-touch-button').click();
  await expect(page.getByTestId('give-touch-given')).toBeVisible({ timeout: 60_000 });

  const mine = async () => {
    const r = await http(stack.asUrl, 'GET', '/api/mandates/mine?status=active', { apiKey: p.apiKey });
    return (r.json.mandates ?? []) as Array<{ authorization_id: string; profileId: string }>;
  };
  // It is not revoked right after the signature: still the one active mandate a few seconds later, and listed on the page.
  await page.waitForTimeout(4_000);
  expect((await mine()).map((m) => m.profileId)).toEqual([OLDER]);
  await goInPage(page, '/mandates');
  await expect(page.getByTestId('mandate-card')).toHaveCount(1, { timeout: 30_000 });
  await expect(page.getByTestId('mandate-upgrade-hint'), 'no hint at a version this gateway could not give').toHaveCount(0);
  await shot('s2-given');

  // 2. The gateway is updated: it ships the newer version now. The team's admin has not enabled it.
  await pm.stopProcess('shipped-mcp');
  await pm.stopProcess('shipped-cp');
  await startGateway(PROFILES_DIR);
  await unlockOnPage(page);
  await goInPage(page, '/mandates');
  const card = page.getByTestId('mandate-card').first();
  await expect(card).toBeVisible({ timeout: 30_000 });
  const openExtend = async () => {
    const head = card.locator('button.ob-head');
    if ((await head.getAttribute('aria-expanded')) !== 'true') await head.click();
    await card.getByRole('button', { name: 'Extend', exact: true }).click();
  };
  const pickDay = async (d = '7d') => {
    const modal = page.locator('.modal');
    await modal.getByRole('button', { name: d }).click();
    await modal.getByRole('button', { name: 'Extend', exact: true }).click();
  };
  const touch = async () => {
    await page.getByRole('dialog').getByRole('button', { name: /with Touch ID$/ }).click();
    await expect(page.getByTestId('change-done')).toBeVisible({ timeout: 60_000 });
    await page.getByRole('dialog').getByRole('button', { name: 'Close' }).click();
  };
  if (c.standsIn) {
    await openExtend();
    await expect(page.getByTestId('newer-waits')).toHaveText(`Setup ${versionOf(NEWER)} is available. An admin of "${teamName}" has to enable it first.`, { timeout: 30_000 });
    await expect(page.locator('.modal').getByRole('button', { name: '30d' })).toBeVisible();
    await expect(page.locator('.modal').getByRole('button', { name: '1y' }), 'only what this version allows').toHaveCount(0);
    await shot('s3-extend-waits');
    await pickDay();
    await expect(page.getByTestId('extend-mandate'), 'only the end moves').toBeVisible({ timeout: 30_000 });
    await expect(page.getByTestId('change-version')).toHaveCount(0);
    await touch();
    await page.waitForTimeout(4_000);
    expect((await mine()).map((m) => m.profileId), 'extended on its own version').toEqual([OLDER]);
  } else {
    await openExtend();
    await expect(page.locator('.modal').getByRole('alert')).toHaveText(`Setup ${versionOf(NEWER)} is not enabled in "${teamName}". Ask an admin of "${teamName}" to enable Setup ${versionOf(NEWER)} and name who may give its mandates.`, { timeout: 30_000 });
    await expect(page.locator('.modal').getByRole('button', { name: 'Extend', exact: true })).toBeDisabled();
    await shot('s3-extend-refused');
    await page.locator('.modal').getByRole('button', { name: 'Cancel' }).click();
    expect((await mine()).map((m) => m.profileId), 'the mandate is as it was').toEqual([OLDER]);
  }

  // 3. The admin enables it, and the same Extend goes through: the mandate moves to the version this gateway ships now, and stays.
  await enable(NEWER);
  await openExtend();
  await expect(page.getByTestId('newer-waits')).toHaveCount(0);
  await pickDay('1y');
  await expect(page.getByTestId('change-version')).toContainText(versionOf(NEWER), { timeout: 30_000 });
  await touch();
  await until('the extended mandate is the active one', async () => { const m = await mine(); return m.length === 1 && m[0].profileId === NEWER ? true : undefined; }, 30_000);
  await page.waitForTimeout(4_000);
  expect((await mine()).map((m) => m.profileId)).toEqual([NEWER]);
});

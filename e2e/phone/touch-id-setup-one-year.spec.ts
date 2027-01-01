/**
 * Setup for 1 year: what the person chooses on the give page is what is signed, and a longer duration is refused out loud.
 *
 * The owner's walkthrough of gateway 0.59 (2026-12-30, step 11): on the give page of a team account he pressed "1 year", the
 * page read "365 days (until …)", he gave it with Touch ID, and the AI saw 423,353 minutes left (294 days), not 525,600. On
 * the live gateway the same had happened before: 365 days chosen, 30 days signed, without a word. This journey is that case.
 *
 * Real: the Authority Server (device keys on, the local hap-profiles checkout, which must hold delegation@0.7 with a 1-year
 * maximum), the gateway (built from source, the unlock helper's DEBUG build doing the Touch ID check in software), the gateway
 * page in a real browser, the AI as an MCP client of the gateway. Read from the Authority Server's database: the signed
 * mandate's issued_at and expires_at.
 *
 * The cause (traced 2026-12-30): the gateway, the Authority Server and the profile sign exactly the duration the page sends
 * (planHash binds it). The page's Custom field was an <input type="number">: the up and down arrows, pressed to scroll the
 * page while the field has the focus, step it a day per press. The owner typed 400, the page said "372 days is too long"
 * (28 presses). The 294 days signed are, as far as the records show, the same stepping (372 − 78); the field is now a plain text field for digits.
 *
 * What it asserts, for a team account (as the owner's):
 *   0. no arrow or letter key changes the duration: the custom number (400 stays 400) nor the unit (two buttons, no <select>);
 *   0b. the give button names the duration that will be signed: "Give for 1 day / 8 hours / 1 hour / 30 days / 1 year with
 *       Touch ID", and today's words before one is chosen;
 *   0c. from the press until the give finishes the whole form is locked (the request to sign is held, as a slow touch would
 *       hold it); after a refusal it is unlocked with the form unchanged;
 *   1. "1 year" reads "365 days" on the page, and giving it signs a mandate of 365 days (expires_at − issued_at);
 *   2. the AI, through list-authorizations, sees at least 525,500 minutes remaining;
 *   3. 400 days typed is refused on the page (Give stays off), and the same request sent to the gateway directly is refused
 *      with `duration_too_long` at prepare and at sign: nothing is signed, never a shorter mandate.
 *
 * Runs in touchid.yml (its filter `touch-id` matches this file's name).
 */
import { test, expect, type Page } from '@playwright/test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import type pg from 'pg';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ProcessManager } from '../../src/helpers/process-manager';
import { e2ePort } from '../../src/helpers/ports';
import { newSecret, startControlPlane, startMcpServer, type StackOptions } from '../../src/helpers/gateway-stack';
import { connectDb, enrolmentCode, http, newPerson, show, until, stackFromEnv, type PhoneStack, type Person } from '../../src/helpers/phone-app';
import { typeTitle } from '../../src/helpers/give-page';

const helper = process.env.HAP_E2E_HELPER_APP;
const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
test.skip(!helper, 'Touch ID journeys need the debug unlock helper (HAP_E2E_HELPER_APP): the macOS CI job');
test.skip(!!unavailable, `chain gateway not available: ${unavailable}`);
test.skip(({ browserName }) => browserName !== 'chromium', 'the gateway page is the same in every browser');
test.use({ launchOptions: { args: ['--disable-blink-features=AutomationControlled'] } });

const PROFILES_DIR = process.env.HAP_E2E_PROFILES_DIR ?? join(import.meta.dirname, '..', '..', '..', 'hap-profiles');
// Until delegation@0.7 (1-year maximum) is on hap-profiles main, this journey runs only against a checkout that has it.
const DELEGATION_FILE = join(PROFILES_DIR, 'delegation', '0.7.profile.json');
const yearMax = existsSync(DELEGATION_FILE) ? (JSON.parse(readFileSync(DELEGATION_FILE, 'utf8')) as { ttl?: { max?: number } }).ttl?.max : undefined;
if (yearMax !== 365 * 86_400) console.error(`[setup-one-year] SKIPPED: ${DELEGATION_FILE} does not hold delegation@0.7 with a 1-year maximum`);
test.skip(yearMax !== 365 * 86_400, `needs delegation@0.7 with a 1-year maximum in ${PROFILES_DIR}`);
const PASSWORD = 'correct horse battery staple 42';
// Its own gateway (one gateway holds one person's device chain; the suite's shared one is touch-id.spec.ts's). Ports outside
// every lane of the machine map and the rest of the phone suite.
const PORTS = { cp: Number(process.env.HAP_E2E_YEAR_GW_CP_PORT ?? e2ePort(19744)), mcp: Number(process.env.HAP_E2E_YEAR_GW_MCP_PORT ?? e2ePort(19745)) };
const MCP_URL = `http://localhost:${PORTS.mcp}`;
const YEAR = 365 * 86_400;
const DELEGATION = 'github.com/humanagencyprotocol/hap-profiles/delegation@0.7';

let stack: PhoneStack;
let db: pg.Client;
let gw: string;
const pm = new ProcessManager();
let dir: string | undefined;
test.beforeAll(async () => {
  if (!helper || unavailable) return;
  stack = stackFromEnv();
  db = await connectDb(stack);
  dir = mkdtempSync(join(tmpdir(), 'hap-e2e-setup-year-'));
  const o: StackOptions = {
    dataDir: dir, ports: PORTS, secret: newSecret(), asUrl: stack.asUrl,
    extraEnv: { SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_HELPER_APP: helper, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' },
  };
  await startControlPlane(pm, o, 'year-cp');
  await startMcpServer(pm, o, 'year-mcp');
  gw = `http://localhost:${PORTS.cp}`;
});
test.afterAll(async () => {
  await pm.killAll();
  await db?.end().catch(() => undefined);
  if (dir) rmSync(dir, { recursive: true, force: true });
});

async function goInPage(page: Page, path: string): Promise<void> {
  await page.evaluate((to) => { window.history.pushState({}, '', to); window.dispatchEvent(new PopStateEvent('popstate')); }, path);
}

async function callTool(agent: Client, name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const r = await agent.callTool({ name, arguments: args }, undefined, { timeout: 120_000 });
  const content = (r.content ?? []) as Array<{ type: string; text?: string }>;
  return { text: content.map((x) => x.text ?? '').join('\n'), isError: r.isError === true };
}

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

/** A person on the shared chain gateway: signed in, a check key made by the debug helper, Touch ID unlock on, the page unlocked. */
async function personOnPage(page: Page, name: string, team: boolean): Promise<{ p: Person; headers: Record<string, string>; group: { id: string; name?: string; isPersonal?: boolean } }> {
  const p = await newPerson(stack, name);
  if (team) {
    const made = await http(stack.asUrl, 'POST', '/api/groups', { apiKey: p.apiKey, body: { name: `Muster ${Date.now()}` } });
    expect(made.status, show(made)).toBeLessThan(300);
    // Setup is enabled for the team, everyone may give its mandates (the admin's Configure form saves the same).
    const put = await http(stack.asUrl, 'PUT', `/api/groups/${made.json.group.id}/profile-config/${encodeURIComponent(DELEGATION)}`, { apiKey: p.apiKey, body: { approvers: [], grantors: 'all' } });
    expect(put.status, show(put)).toBe(200);
  }
  const headers = await signInAndSetPassword(p);
  const start = await fetch(`${gw}/auth/device/setup/start`, { method: 'POST', headers, body: JSON.stringify({ label: 'Office Mac', checkKey: true }) });
  const sb = (await start.json()) as { setupId: string };
  expect(start.status, JSON.stringify(sb)).toBe(200);
  const fin = await fetch(`${gw}/auth/device/setup/finish`, { method: 'POST', headers, body: JSON.stringify({ setupId: sb.setupId, enrolmentCode: await enrolmentCode(stack, db, p) }) });
  expect(fin.status, await fin.clone().text()).toBe(200);
  const en = await fetch(`${gw}/auth/platform/enable`, { method: 'POST', headers, body: JSON.stringify({ password: PASSWORD }) });
  expect(en.status, await en.clone().text()).toBe(200);
  await page.goto(gw);
  // Since 0.59 Touch ID is offered only in a browser where the password was typed once: this browser types it.
  await page.getByRole('textbox', { name: 'Password' }).fill(PASSWORD, { timeout: 30_000 });
  await page.getByRole('button', { name: 'Unlock', exact: true }).click();
  await expect(page.locator('.page-title').first()).toBeVisible({ timeout: 30_000 });
  const groups = await (await fetch(`${gw}/api/groups`, { headers })).json() as { groups?: Array<{ id: string; name?: string; isPersonal?: boolean }> };
  const group = (groups.groups ?? []).find((g) => (team ? !g.isPersonal : g.isPersonal));
  expect(group, JSON.stringify(groups)).toBeTruthy();
  return { p, headers, group: group! };
}

// One gateway holds one person's device chain: the team account, as the owner's. The Personal workspace takes the same path.
for (const team of [true]) {
  test(`Setup for 1 year (${team ? 'team' : 'Personal'}): 365 days chosen is 365 days signed; 400 days is refused out loud`, async ({ page }, testInfo) => {
    test.setTimeout(300_000);
    const shot = async (n: string) => { const path = testInfo.outputPath(`${n}.png`); await page.screenshot({ path, fullPage: true }); await testInfo.attach(n, { path, contentType: 'image/png' }); };
    const { headers, group } = await personOnPage(page, team ? 'Year team' : 'Year personal', team);

    const bounds = { profile: DELEGATION, read_access: 'unlimited', brief_daily_max: 5, mandate_daily_max: 30 };
    const scope = { allowed_profiles: 'sales', allowed_modes: 'review' };
    const intent = 'The AI prepares the mandates its work needs. I decide.';
    // What the wizard leaves for the give page (GateWizardPage: ttlConfig is the profile's ttl as the wizard read it).
    await page.evaluate(({ auth, gate }) => {
      sessionStorage.setItem('agentAuth', JSON.stringify(auth));
      sessionStorage.setItem('agentGate', JSON.stringify(gate));
    }, {
      auth: { profileId: DELEGATION, groupId: group.id, groupName: group.name ?? null, domain: team ? 'member' : 'owner', isPersonal: !team },
      gate: { bounds, context: scope, gateContent: { intent }, ttlConfig: { default: 86_400, max: YEAR } },
    });
    await goInPage(page, '/mandates/new/sign');
    await typeTitle(page, 'Setup');
    await expect(page.getByTestId('duration-longest')).toHaveText('Longest possible: 1 year.', { timeout: 30_000 });

    const giveTouch = page.getByTestId('give-touch-button');
    const custom = page.getByLabel('Custom duration', { exact: true });
    const unitDays = page.getByTestId('duration-unit-days');
    const unitHours = page.getByTestId('duration-unit-hours');
    // No duration chosen yet: today's words on the button.
    await expect(giveTouch).toHaveText('Give this mandate with Touch ID');

    // The unit is two buttons (no <select>): Tab reaches them, Enter presses one, and no arrow or letter key changes the unit.
    await expect(page.getByTestId('duration-field').locator('select')).toHaveCount(0);
    await unitHours.focus();
    await page.keyboard.press('Tab');
    await expect(unitDays, 'Tab reaches the second unit button').toBeFocused();
    await page.keyboard.press('Enter');
    await expect(unitDays, 'Enter presses it').toHaveAttribute('aria-pressed', 'true');
    for (const key of ['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'h', 'd', 'Home', 'End']) await page.keyboard.press(key);
    await expect(unitDays, 'no key changes the unit').toHaveAttribute('aria-pressed', 'true');
    await expect(unitHours).toHaveAttribute('aria-pressed', 'false');

    // 400 days typed: refused on the page, Give stays off.
    await custom.fill('400');
    await expect(page.getByTestId('duration-too-long')).toHaveText('400 days is too long. This mandate can last at most 1 year. Choose 1 year or less.');
    await expect(giveTouch).toBeDisabled();
    await shot('y1-400-days');

    // The arrow keys people use to scroll the page do not change the duration (owner 2026-12-30: he typed 400 and the page
    // said "372 days is too long": 28 presses of the down arrow had stepped the custom field down, a day per press). Letters
    // typed in the field are not taken either.
    for (let i = 0; i < 28; i++) await page.keyboard.press('ArrowDown');
    for (const key of ['ArrowUp', 'PageDown', 'h', 'd', 'e', '-', '.']) await page.keyboard.press(key);
    await expect(custom, 'no arrow or letter key changes the custom duration').toHaveValue('400');
    await expect(page.getByTestId('duration-too-long')).toHaveText('400 days is too long. This mandate can last at most 1 year. Choose 1 year or less.');

    // The button names the duration that will be signed, for every kind of duration (owner decision 2026-12-30).
    const labels: Array<[string, () => Promise<void>]> = [
      ['Give for 1 day with Touch ID', async () => { await custom.fill('1'); await unitDays.click(); }],
      ['Give for 8 hours with Touch ID', async () => { await custom.fill('8'); await unitHours.click(); }],
      ['Give for 1 hour with Touch ID', async () => { await page.locator('button', { hasText: /^1 hour$/ }).click(); }],
      ['Give for 30 days with Touch ID', async () => { await page.locator('button', { hasText: /^30 days$/ }).click(); }],
      ['Give for 1 year with Touch ID', async () => { await page.locator('button', { hasText: /^1 year$/ }).click(); }],
    ];
    for (const [label, choose] of labels) {
      await choose();
      await expect(giveTouch, `the button after choosing: ${label}`).toHaveText(label, { timeout: 30_000 });
    }
    await expect(page.getByTestId('give-end')).toContainText('365 days (until ');
    // Back in the empty custom field, the arrows still change nothing: 1 year stays chosen.
    await custom.focus();
    for (let i = 0; i < 5; i++) await page.keyboard.press('ArrowUp');
    await expect(custom).toHaveValue('');
    await expect(page.getByTestId('give-end')).toContainText('365 days (until ');
    await expect(giveTouch).toHaveText('Give for 1 year with Touch ID');
    await expect(giveTouch).toBeEnabled({ timeout: 30_000 });
    await shot('y2-1-year');

    // What the page sends to the gateway, read off the wire.
    const sent: number[] = [];
    page.on('request', (r) => { if (r.url().endsWith('/api/mandate/sign')) { try { sent.push(JSON.parse(r.postData() ?? '{}').ttlSeconds); } catch { /* not JSON */ } } });
    const form = page.getByTestId('give-form');
    const lockedNow = async (why: string) => {
      await expect(form, why).toHaveAttribute('data-locked', 'true');
      await expect(page.locator('.wizard-cancel'), `${why}: Cancel is off`).toBeDisabled();
      await expect(page.getByRole('button', { name: 'Intent (done)' }), `${why}: the steps are off`).toBeDisabled();
      // both "edit in step N" links (Intent and Limits; their numbers follow the step circles of the gateway build under test)
      const editLinks = page.getByRole('button', { name: /^edit in step \d$/ });
      await expect(editLinks, `${why}: both edit links are there`).toHaveCount(2);
      for (const l of [custom, unitDays, unitHours, editLinks.nth(0), editLinks.nth(1), page.locator('button', { hasText: /^30 days$/ }), page.locator('button', { hasText: /^1 year$/ }), page.locator('.field-editable input').first()]) {
        await expect(l, `${why}: every field is off`).toBeDisabled();
      }
    };

    // 1st press, the touch held, then refused: the form is locked while it runs, and unlocked as it was afterwards.
    let release!: () => void;
    const held = new Promise<void>((r) => { release = r; });
    await page.route('**/api/mandate/sign', async (route) => {
      await held;
      await route.fulfill({ status: 422, contentType: 'application/json', body: JSON.stringify({ error: 'mandate_refused', code: 'grant_refused', grantCode: 'check_failed', message: 'The check on this computer was not given.' }) });
    }, { times: 1 });
    await giveTouch.click();
    await expect(page.getByTestId('give-touch-busy')).toBeVisible({ timeout: 10_000 });
    await lockedNow('during the touch');
    await page.locator('button', { hasText: /^30 days$/ }).click({ force: true }).catch(() => undefined);
    await custom.fill('8', { force: true }).catch(() => undefined);
    await shot('y3-locked-during-touch');
    release();
    await expect(form, 'unlocked after a refusal').toHaveAttribute('data-locked', 'false', { timeout: 30_000 });
    await expect(custom).toBeEnabled();
    await expect(custom, 'the form is as it was').toHaveValue('');
    await expect(page.getByTestId('give-end')).toContainText('365 days (until ');
    await expect(giveTouch).toHaveText('Give for 1 year with Touch ID', { timeout: 30_000 });
    await shot('y4-unlocked-after-refusal');

    // 2nd press, held a moment, then let through: locked while it runs, then given for 1 year.
    let release2!: () => void;
    const held2 = new Promise<void>((r) => { release2 = r; });
    await page.route('**/api/mandate/sign', async (route) => { await held2; await route.continue(); }, { times: 1 });
    await giveTouch.click();
    await lockedNow('during the second touch');
    release2();
    await expect(page.getByTestId('give-touch-given')).toBeVisible({ timeout: 60_000 });
    await shot('y5-given');
    expect(sent, 'the page sent the duration it showed, both times').toEqual([YEAR, YEAR]);

    // The signed mandate: expires_at − issued_at is 365 days.
    const row = await until('the Setup mandate is stored', async () => {
      const r = await db.query(
        `select a.blob from authorization_attestations a join authorizations z on z.authorization_id = a.authorization_id
          where z.profile_id = $1 and z.group_id = $2 order by a.published_at desc limit 1`, [DELEGATION, group.id]);
      return r.rows[0]?.blob as string | undefined;
    }, 60_000);
    const payload = JSON.parse(Buffer.from(row, 'base64').toString('utf8')).payload as { issued_at: number; expires_at: number };
    expect(payload.expires_at - payload.issued_at, `signed for ${(payload.expires_at - payload.issued_at) / 86_400} days`).toBeGreaterThanOrEqual(YEAR - 120);

    // The AI sees the year.
    const agent = new Client({ name: 'setup-one-year', version: '1.0.0' }, { capabilities: {} });
    await agent.connect(new SSEClientTransport(new URL(`${MCP_URL}/sse`)));
    try {
      const text = await until('the Setup mandate is live for the AI', async () => {
        const t = (await callTool(agent, 'list-authorizations', { domain: 'setup' })).text;
        return /delegation@0\.7[^\n]*min remaining/.test(t) ? t : undefined;
      }, 60_000);
      const minutes = Number(/delegation@0\.7[^\n]*?(\d+) min remaining/.exec(text)![1]);
      expect(minutes, `the AI sees ${minutes} min (${(minutes / 1440).toFixed(1)} days)`).toBeGreaterThanOrEqual(525_500);
    } finally { await agent.close(); }

    // 400 days sent to the gateway directly: refused with the reason at prepare AND at sign (even with the hash of a valid plan),
    // nothing signed.
    const before = await db.query(`select count(*)::int as n from authorizations where profile_id = $1 and group_id = $2`, [DELEGATION, group.id]);
    const base = { team: team ? group.id : 'personal', profile: DELEGATION, limits: bounds, scope, intent, mode: 'review', title: 'Setup again', discloseIdentity: false };
    const tooLong = { ...base, ttlSeconds: 400 * 86_400 };
    const res = await fetch(`${gw}/api/mandate/prepare`, { method: 'POST', headers, body: JSON.stringify(tooLong) });
    const refusal = await res.text();
    expect(res.status, refusal).toBe(422);
    expect(refusal).toMatch(/duration_too_long/);
    const valid = await fetch(`${gw}/api/mandate/prepare`, { method: 'POST', headers, body: JSON.stringify({ ...base, ttlSeconds: YEAR }) });
    const validPlan = (await valid.json()) as { planHash?: string };
    expect(valid.status, JSON.stringify(validPlan)).toBe(200);
    const signed = await fetch(`${gw}/api/mandate/sign`, { method: 'POST', headers, body: JSON.stringify({ ...tooLong, planHash: validPlan.planHash }) });
    const signRefusal = await signed.text();
    expect(signed.status, signRefusal).toBe(422);
    expect(signRefusal).toMatch(/duration_too_long/);
    const after = await db.query(`select count(*)::int as n from authorizations where profile_id = $1 and group_id = $2`, [DELEGATION, group.id]);
    expect(after.rows[0].n, 'nothing was signed for 400 days').toBe(before.rows[0].n);
  });
}

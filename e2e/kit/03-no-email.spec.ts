/**
 * Kit with a gateway, part 3: a server WITHOUT EMAIL (EMAIL_TRANSPORT=none, the kit's default) and the master code.
 *
 * Whoever uses their master code must be confirmed a second time. With email that is a mailed link; here it is a one-time code
 * of the administrator, handed over in person. This runs it with the installed kit, the installed gateway package, real browsers
 * and the administrator's real dashboard page.
 *
 *   1. a person loses the computer and recovers on a new one: one code is enough, and the new computer can give mandates
 *   2. a new master code
 *   3. a computer without its own check key is allowed to give mandates
 *   4. the administrator's own recovery, with `suveren-as recovery-code` on the server
 *   5. hostile: another person's code, a used code, an entry replaced after the code was made, someone who is no administrator,
 *      too many tries
 * and that no page on the way speaks of an email or a link.
 *
 * Not covered: a finger (the password check, or the helper's debug build with HAP_E2E_HELPER_APP), the phone.
 */
import { test, expect, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { adminPasskeySession } from '../../src/helpers/admin-passkey';
import { KitComputer, TOUCH } from '../../src/helpers/kit-computer';
import { readState } from '../../src/helpers/kit-state';

test.describe.configure({ mode: 'serial' });
test.setTimeout(420_000);

const PASSWORD = 'correct horse battery staple 42';
const st = readState();
const NO_MAIL = /(?<!--)\bemail\b|\bmail\b|\blink\b/i;
/** The server's page says it to people with an older gateway, whose own page speaks of a link (0.58.0 and before). */
const NO_LINK_LINE = 'Your gateway page may tell you to open a link. This server sends none: you need this code instead.';
const kit = (...args: string[]): string => execFileSync('docker', ['compose', 'exec', '-T', ...args], { cwd: st.kitDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
const sqlValue = (q: string): string => kit('db', 'psql', '-U', 'suveren', '-d', 'suveren_as', '-tAc', q).trim();
const words = async (p: Page): Promise<string> => (await p.locator('body').innerText()).replace(/\s+/g, ' ');
const masterCodeOn = async (p: Page): Promise<string> => /SV1-[0-9A-Z-]+/.exec(await p.locator('body').innerText())![0];

let adminCookie: string;
let admin: BrowserContext;
const computers: KitComputer[] = [];
const computer = (name: string): KitComputer => {
  const slot = computers.findIndex((c) => c.lost);
  const c = new KitComputer(name, slot < 0 ? computers.length : slot);
  if (slot < 0) computers.push(c); else computers[slot] = c;
  return c;
};
/** `KITGW_IGNORE_TLS=1`: a run by hand, where the system does not trust the throw-away CA. */
test.beforeAll(async ({ browser }) => {
  expect(kit('as', 'printenv', 'EMAIL_TRANSPORT').trim(), 'the kit was installed without email').toBe('none');
  // 01-team.spec.ts registered the administrator's passkey in another process: removed by the server's own command, as the README says.
  kit('as', 'suveren-as', 'reset-admin-passkey', '--email', st.adminEmail);
  adminCookie = await adminPasskeySession(st.asUrl, st.adminApiKey);
  admin = await newBrowser(browser);
  await admin.addCookies([{ name: 'hap-session', value: adminCookie, url: st.asUrl }]);
});
test.afterAll(async () => { for (const c of computers) await c.stop().catch(() => undefined); });
async function newBrowser(browser: Browser): Promise<BrowserContext> {
  const ctx = await browser.newContext(contextOptions);
  ctx.setDefaultTimeout(60_000);
  return ctx;
}
const contextOptions = { ignoreHTTPSErrors: process.env.KITGW_IGNORE_TLS === '1', viewport: { width: 1100, height: 950 } };

const userIdOf = (email: string): string => sqlValue(`select id from users where email = '${email}'`);
async function asAdmin(path: string, body: unknown, cookie = adminCookie): Promise<{ status: number; json: any }> {
  const r = await fetch(`${st.asUrl}${path}`, { method: 'POST', headers: { cookie: `hap-session=${cookie}`, origin: st.asUrl, 'content-type': 'application/json' }, body: JSON.stringify(body) });
  return { status: r.status, json: await r.json().catch(() => null) };
}
/** Addresses of this run's own, so the test can run again on the same kit. */
const RUN = Date.now().toString(36);
async function addPerson(name: string, isAdmin = false): Promise<string> {
  const email = `${name.toLowerCase()}-${RUN}@company.test`;
  kit('as', 'suveren-as', isAdmin ? 'create-admin' : 'create-user', '--email', email, '--name', name);
  return email;
}

/** Gives this computer's check where the page asks for it: the password, or the debug helper's touch (by itself). */
async function checkIfAsked(page: Page, field: string): Promise<void> {
  if (!TOUCH) await page.locator(field).fill(PASSWORD);
}

/**
 * All the computers of this test have one address, and it starts them within a minute of each other: the server's limits per
 * caller for reading its key (30 a minute) and for Connect would stop it half way. Only those two are cleared; every limit on
 * the one-time code stays as it is.
 */
function computersOfTheirOwnAddress(): void {
  sqlValue("delete from rate_limit_buckets where key like 'challenge:%' or key like 'connect-signin:start:%'");
}

/** The first computer of an account: Connect with the administrator's sign-in code, unlock password, master code. */
async function firstComputer(c: KitComputer, ctx: BrowserContext, email: string): Promise<{ page: Page; master: string }> {
  computersOfTheirOwnAddress();
  await c.startFresh();
  const signin = await asAdmin(`/api/admin/users/${userIdOf(email)}/signin-code`, {});
  expect(signin.status).toBe(201);
  const page = await ctx.newPage();
  await page.goto(c.startPage());
  const popP = ctx.waitForEvent('page');
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  const pop = await popP;
  await pop.getByLabel('Email address').fill(email);
  await pop.getByRole('button', { name: 'Continue' }).click();
  await pop.getByLabel('Sign-in code').fill(signin.json.code);
  await pop.getByRole('button', { name: 'Continue' }).click();
  await pop.getByRole('button', { name: 'Connect', exact: true }).click();
  await pop.waitForURL((u) => u.hostname === '127.0.0.1');
  await pop.close();
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await page.getByLabel('Password again').fill(PASSWORD);
  await page.getByRole('button', { name: 'Set password' }).click();
  if (!TOUCH) { // no Touch ID on this computer (the Linux runner): the unlock password is its check
    await page.locator('#setup-password').fill(PASSWORD, { timeout: 60_000 });
    await page.getByTestId('setup-begin-password').click();
  }
  await expect(page.getByRole('heading', { name: 'Your master code' })).toBeVisible({ timeout: 60_000 });
  const master = await masterCodeOn(page);
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Continue', exact: true }).click();
  await expect(page.getByText(/You are signed in/)).toBeVisible({ timeout: 60_000 });
  // And then it is gone: a lost computer answers nobody.
  await c.lose();
  return { page, master };
}

/** A new computer: unlock password, then "Use your master code" on the start page. Returns the gateway page and the server's page. */
async function startRecovery(c: KitComputer, ctx: BrowserContext, master: string): Promise<{ page: Page; server: Page }> {
  computersOfTheirOwnAddress();
  await c.startFresh();
  const page = await ctx.newPage();
  await page.goto(c.startPage());
  await page.getByTestId('start-recover').click();
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await page.getByLabel('Password again').fill(PASSWORD);
  await page.getByRole('button', { name: 'Set password' }).click();
  await page.locator('#recover-code').fill(master, { timeout: 60_000 });
  await checkIfAsked(page, '#recover-password');
  const pop = ctx.waitForEvent('page');
  await page.getByRole('button', { name: 'Continue', exact: true }).click();
  const server = await pop;
  await server.waitForLoadState();
  return { page, server };
}

/** What every one of these steps shows before the code: the truth, and nothing of an email. */
async function expectAskAdmin(page: Page, server: Page): Promise<void> {
  await expect(server.getByRole('heading', { name: 'Ask your administrator for a code' })).toBeVisible();
  expect(await words(server)).toContain(NO_LINK_LINE);
  expect((await words(server)).replace(NO_LINK_LINE, '')).not.toMatch(NO_MAIL);
  await expect(page.getByText(/asks for a one-time code. Ask the administrator of your server/)).toBeVisible({ timeout: 30_000 });
  expect(await words(page)).not.toMatch(NO_MAIL);
}

/** The administrator's Users page: the person, the change, the time; the button; the code. */
async function codeFromDashboard(person: string, change: RegExp, gateway: Page, shot?: string): Promise<string> {
  const p = await admin.newPage();
  await p.goto(`${st.asUrl}/admin/users`);
  const card = p.getByTestId('waiting-recoveries');
  const row = card.getByRole('row').filter({ hasText: person });
  await expect(row).toContainText(change);
  await expect(row).toContainText(/\d{1,2}:\d{2}/);
  // The administrator compares the number the person reads from their gateway page.
  const number = (await row.getByTestId('recovery-number').textContent())!;
  expect(number).toMatch(/^\d{6}$/);
  await expect(gateway.getByText(number)).toBeVisible();
  await row.getByRole('button', { name: 'Make a code' }).click();
  const shown = card.getByTestId('recovery-admin-code');
  await expect(shown).toHaveText(/^\d{4} \d{4}$/);
  if (shot) await p.screenshot({ path: shot, fullPage: true });
  const code = (await shown.textContent())!;
  await p.close();
  return code;
}

async function typeAndConfirm(server: Page, code: string, button: string): Promise<void> {
  await server.getByLabel(/One-time code/).fill(code);
  await server.getByRole('button', { name: 'Continue' }).click();
  await expect(server.getByRole('button', { name: button })).toBeVisible();
  expect(await words(server)).not.toMatch(NO_MAIL);
  await server.getByRole('button', { name: button }).click();
}
/** The gateway page after a recovery: done, signed in, and its button leads on: to the mandates, or (no check key yet) to that step. */
async function recovered(page: Page, leadsTo = '.page-title'): Promise<void> {
  await expect(page.getByText('This computer is set up and signed in')).toBeVisible({ timeout: 60_000 });
  await page.locator('button.btn-primary').click();
  await expect(page.locator(leadsTo).first()).toBeVisible({ timeout: 60_000 });
}
const chain = (email: string): string => sqlValue(`select string_agg(entry->>'op', ' ' order by seq) from device_chain_entries where user_id = '${userIdOf(email)}'`);
const inApp = (p: Page, path: string): Promise<void> =>
  p.evaluate((to) => { window.history.pushState({}, '', to); window.dispatchEvent(new PopStateEvent('popstate')); }, path);

let ria: { email: string; master: string; page: Page; ctx: BrowserContext };

test('1. a lost computer: the person recovers on a new one with the master code and one code from the administrator; it can give mandates at once', async ({ browser }, info) => {
  const email = await addPerson('Ria');
  const old = await firstComputer(computer('ria-old'), await newBrowser(browser), email);
  const ctx = await newBrowser(browser);
  const { page, server } = await startRecovery(computer('ria-new'), ctx, old.master);
  await expectAskAdmin(page, server);
  await page.screenshot({ path: info.outputPath('gateway-waits.png'), fullPage: true });
  await server.screenshot({ path: info.outputPath('server-asks.png'), fullPage: true });
  const code = await codeFromDashboard(email, /Recover the account on a new computer.*all their mandates stop. The new computer can then give mandates./, page, info.outputPath('dashboard.png'));
  expect(chain(email), 'a code made changes nothing').toBe('genesis');
  await typeAndConfirm(server, code, 'Recover your account');
  await recovered(page);
  expect(chain(email), 'one entry, one code').toBe('genesis reset');
  expect(sqlValue(`select jsonb_typeof(d."check") from devices d where d.user_id = '${userIdOf(email)}' and removed_seq is null`), 'the new computer holds its check key').toBe('object');
  expect(sqlValue(`select string_agg(action || ':' || coalesce(detail,'') || ':' || coalesce(by_email,'command'), ' ' order by id) from server_admin_events where user_email = '${email}'`))
    .toBe(`recovery-code:reset:${st.adminEmail} recovery-code-used:reset:${st.adminEmail}`);
  ria = { email, master: old.master, page, ctx };
  console.log('ok: recovered with one code; chain "genesis reset"; made and used are in the administrator log');
});

test('2. a new master code: confirmed by a code, and then the new one is in force', async () => {
  const { page, ctx, email } = ria;
  await inApp(page, '/device-recovery-code');
  await page.getByRole('button', { name: 'Make a new code' }).click();
  await expect(page.getByTestId('new-recovery-code')).toBeVisible();
  const next = await masterCodeOn(page);
  await page.getByRole('checkbox').check();
  await page.locator('button.btn-primary').click();
  await page.locator('#rotate-old').fill(ria.master);
  await page.locator('#rotate-new').fill(next);
  await checkIfAsked(page, '#rotate-password');
  const pop = ctx.waitForEvent('page');
  await page.locator('button.btn-primary').click();
  const server = await pop;
  await expectAskAdmin(page, server);
  await typeAndConfirm(server, await codeFromDashboard(email, /Replace the master code with a new one/, page), 'Replace your master code');
  await expect.poll(() => chain(email), { timeout: 30_000 }).toBe('genesis reset rotate-root');
  ria.master = next;
  console.log('ok: the master code is replaced');
});

test('3. a computer without its own check key may give mandates after a code', async ({ browser }) => {
  const email = await addPerson('Sol');
  const old = await firstComputer(computer('sol-old'), await newBrowser(browser), email);
  // A recovery by a gateway that makes no check key with it (0.58.0 and older do that): the page's own request without one.
  const ctx = await newBrowser(browser);
  await ctx.route('**/auth/device/recover/start', async (r) => { const { code, label } = r.request().postDataJSON(); await r.continue({ postData: JSON.stringify({ code, label }) }); });
  const { page, server } = await startRecovery(computer('sol-new'), ctx, old.master);
  const first = await codeFromDashboard(email, /Recover the account on a new computer. All their devices so far are removed and all their mandates stop.(?! The new)/, page);
  await typeAndConfirm(server, first, 'Recover your account');
  await expect.poll(() => chain(email), { timeout: 30_000 }).toBe('genesis reset');
  await server.close();
  await recovered(page, '#addcheck-code');
  await page.locator('#addcheck-code').fill(old.master);
  await page.locator('#addcheck-password').fill(PASSWORD);
  const pop = ctx.waitForEvent('page');
  await page.getByTestId('addcheck-submit').click();
  const second = await pop;
  await expectAskAdmin(page, second);
  // The code of the recovery does not carry over: this change needs its own.
  await second.getByLabel(/One-time code/).fill(first);
  await second.getByRole('button', { name: 'Continue' }).click();
  await expect(second.getByText('This is not the code for this request.')).toBeVisible();
  await typeAndConfirm(second, await codeFromDashboard(email, /Let one of their computers give mandates/, page), 'Turn on Touch ID');
  await expect.poll(() => chain(email), { timeout: 30_000 }).toBe('genesis reset set');
  console.log('ok: the check key is on, with a code of its own');
});

test('4. an administrator lost the computer: the command on the server makes the code', async ({ browser }) => {
  const boss = await addPerson('Boss', true);
  const old = await firstComputer(computer('admin-old'), await newBrowser(browser), boss);
  const ctx = await newBrowser(browser);
  const { page, server } = await startRecovery(computer('admin-new'), ctx, old.master);
  await expectAskAdmin(page, server);
  await expect(server.getByText('docker compose exec as suveren-as recovery-code --email')).toBeVisible();
  const out = kit('as', 'suveren-as', 'recovery-code', '--email', boss);
  console.log(out.replace(/(Code:\s+)\d{4} \d{4}/, '$1<hidden>'));
  await typeAndConfirm(server, /Code:\s+(\d{4} \d{4})/.exec(out)![1], 'Recover your account');
  await expect.poll(() => chain(boss), { timeout: 30_000 }).toBe('genesis reset');
  expect(sqlValue(`select string_agg(action || ':' || coalesce(by_email,'command'), ' ' order by id) from server_admin_events where user_email = '${boss}' and action like 'recovery%'`)).toBe('recovery-code:command recovery-code-used:command');
  console.log('ok: the administrator recovered with the command; it is logged as the command');
});

test('5. hostile: no other code, no used code, no code for a replaced entry, nobody but the administrator, five tries', async ({ browser }) => {
  const tess = await addPerson('Tess');
  const tessOld = await firstComputer(computer('tess-old'), await newBrowser(browser), tess);
  const ctx = await newBrowser(browser);
  const mine = await startRecovery(computer('tess-new'), ctx, tessOld.master);
  const refused = async (server: Page, code: string, text: string): Promise<void> => {
    await server.getByLabel(/One-time code/).fill(code);
    await server.getByRole('button', { name: 'Continue' }).click();
    await expect(server.getByText(text)).toBeVisible();
  };
  const WRONG = 'This is not the code for this request.';

  // Ria asks at the same time; her code does not open Tess's recovery.
  const riaCtx = await newBrowser(browser);
  const riaAgain = await startRecovery(computer('ria-third'), riaCtx, ria.master);
  const riaCode = await codeFromDashboard(ria.email, /Recover the account/, riaAgain.page);
  await refused(mine.server, riaCode, WRONG);
  await typeAndConfirm(riaAgain.server, riaCode, 'Recover your account');
  await expect.poll(() => chain(ria.email), { timeout: 30_000 }).toBe('genesis reset rotate-root reset');
  // Used: it works for nobody again.
  await refused(mine.server, riaCode, WRONG);

  // Nobody but the administrator in person makes a code.
  const hash = sqlValue(`select entry_hash from recovery_handoffs where user_id = '${userIdOf(tess)}' and status = 'staged'`);
  const path = `/api/admin/users/${userIdOf(tess)}/recovery-code`;
  expect((await asAdmin(path, { entry_hash: hash }, 'nobody')).status).toBe(401);
  const byKey = await fetch(`${st.asUrl}${path}`, { method: 'POST', headers: { 'x-api-key': st.adminApiKey, origin: st.asUrl, 'content-type': 'application/json' }, body: JSON.stringify({ entry_hash: hash }) });
  expect([401, 403], 'the administrator\'s API key alone').toContain(byKey.status);

  // A thief with the master code replaces the entry after the code was made: the code opens neither, and the old list makes none.
  const made = await asAdmin(path, { entry_hash: hash });
  expect(made.status).toBe(201);
  const thiefCtx = await newBrowser(browser);
  const thief = await startRecovery(computer('thief'), thiefCtx, tessOld.master);
  await refused(thief.server, made.json.code, WRONG);
  expect((await asAdmin(path, { entry_hash: hash })).status, 'a code for the entry that is gone').toBe(409);
  await mine.server.reload();
  await expect(mine.server.getByRole('heading', { name: 'A newer recovery replaced this one' })).toBeVisible();

  // The administrator's page says that the waiting request took another one's place.
  const list = await admin.newPage();
  await list.goto(`${st.asUrl}/admin/users`);
  await expect(list.getByTestId('recovery-again')).toBeVisible();
  await list.close();

  // Guessing: one try is spent above; four more, then even the right code is refused.
  const now = sqlValue(`select entry_hash from recovery_handoffs where user_id = '${userIdOf(tess)}' and status = 'staged'`);
  const right = (await asAdmin(path, { entry_hash: now })).json.code as string;
  const wrong = String((Number(right) + 1) % 100_000_000).padStart(8, '0');
  for (let i = 0; i < 3; i++) await refused(thief.server, wrong, WRONG);
  await refused(thief.server, wrong, 'Nothing changed. Start again, then ask for a new code.');
  expect((await asAdmin(path, { entry_hash: now })).status, 'no new code for it').toBe(409);
  expect(chain(tess), 'nothing changed in the account').toBe('genesis');
  console.log('ok: every hostile case refused; the account is untouched');
});

test('6. no code is in the server\'s log or in its database', async () => {
  const log = execFileSync('docker', ['compose', 'logs', 'as'], { cwd: st.kitDir, encoding: 'utf8', maxBuffer: 64 << 20 });
  expect(log).not.toMatch(/\b\d{4} \d{4}\b.*code|recovery.code.*\b\d{8}\b/i);
  expect(sqlValue(`select count(*) from recovery_admin_codes where code_hash !~ '^[0-9a-f]{64}$'`)).toBe('0');
});

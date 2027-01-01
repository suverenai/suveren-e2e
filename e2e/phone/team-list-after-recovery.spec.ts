/**
 * The team's signed member list after the device that signed it is gone, in the browser, with real gateways and a real Authority Server.
 *
 *   1. the admin recovers with the master code on a new computer: the Team page shows every name, asks for the list code a member reads from
 *      their own Team page, and signs the list again, without the person who left. Nobody else does anything. Before that, a hacked server
 *      shows an OLDER list, and a list with a false member signed by the removed computer with an older date: the member's code matches neither
 *      and nothing is signed;
 *   2. a member recovers: the Team page asks them to compare the admin's identity code once more, and that is all;
 *   3. an admin who got the team by a hand-over recovers: the same card as in 1;
 *   4. the signing computer is removed from the phone, without any recovery: the phone says what follows, and the computer that is left
 *      (it read the list when it signed in) signs it again without a code.
 *
 * The hacked server is the real one with its own database changed: that is what a break-in can do; it cannot sign for anybody.
 * Real: everything else, also the phone app in a browser with a virtual authenticator. On Linux the check is the unlock password; with
 * HAP_E2E_HELPER_APP the debug unlock helper does Touch ID in software. HAP_E2E_OLD_GATEWAY_DIR (an installed @suveren/gateway package, e.g.
 * 0.58.0) adds a member on that gateway, who must accept the list signed again without doing anything.
 * Not covered: a real Touch ID sensor, Windows Hello, a real phone.
 */
import { test, expect, type Page, type Browser } from '@playwright/test';
import type pg from 'pg';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ProcessManager } from '../../src/helpers/process-manager';
import { GW_DIR, newSecret, stackEnv, startControlPlane, startMcpServer, type StackOptions } from '../../src/helpers/gateway-stack';
import { e2ePort } from '../../src/helpers/ports';
import { challengeRoom, connectDb, enrolmentCode, qrMatrix, stackFromEnv, until, type PhoneStack } from '../../src/helpers/phone-app';
import { newAccount, type Account } from './connect-flow';

const helper = process.env.HAP_E2E_HELPER_APP;
const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
const NO_TOUCH_ID_HERE = process.platform !== 'darwin' || process.arch !== 'arm64';
// A gateway from before the fix has no such card (a compatibility run against a released gateway).
const HAS_REPAIR = existsSync(join(GW_DIR, 'packages', 'approval-card', 'src', 'mandate-screens', 'TeamListRepair.tsx'));
const OLD_GATEWAY = process.env.HAP_E2E_OLD_GATEWAY_DIR;
test.skip(!!unavailable, `chain gateway not available: ${unavailable}`);
test.skip(!HAS_REPAIR, 'this gateway cannot sign the team list again after the signing device is gone');
test.skip(!helper && !NO_TOUCH_ID_HERE, 'a check key is needed: the password check key (Linux CI) or the debug unlock helper (HAP_E2E_HELPER_APP)');
test.skip(({ browserName }) => browserName !== 'chromium', 'only Chromium has a virtual authenticator');
test.use({ launchOptions: { args: ['--disable-blink-features=AutomationControlled', '--use-mock-keychain', '--password-store=basic'] }, actionTimeout: 30_000 });
test.describe.configure({ mode: 'serial' });

const PASSWORD = 'correct horse battery staple 42';
const CLAIM = 'E2E-CLAIM-0001';
const PID = 'github.com/humanagencyprotocol/hap-profiles/records@0.6';
const [BASE, SPLIT, NEXT] = (process.env.HAP_E2E_TEAM_LIST_PORTS ?? '').split(',').map(Number);
let port = BASE || e2ePort(19800);
const freed: Array<{ cp: number; mcp: number }> = [];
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

interface Gw { name: string; url: string; so: StackOptions; headers: Record<string, string>; byPassword: boolean }
/** A computer with an empty data folder. `old`: from the installed package instead of this checkout. */
async function computer(name: string, old = false): Promise<Gw> {
  const dataDir = mkdtempSync(join(tmpdir(), `hap-e2e-team-${name}-`));
  dirs.push(dataDir);
  if (SPLIT && port === SPLIT) port = NEXT;
  const ports = freed.pop() ?? { cp: port++, mcp: port++ };
  const so: StackOptions = {
    dataDir, ports, secret: newSecret(), asUrl: stack.asUrl,
    extraEnv: {
      SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_APP_ORIGIN: stack.appUrl, SUVEREN_DEVICE_KEYS: 'on', SUVEREN_FIRST_START_CLAIM: CLAIM,
      ...(helper ? { SUVEREN_HELPER_APP: helper, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' } : {}),
    },
  };
  if (old) {
    for (const [half, file, p] of [['cp', 'dist/control-plane/index.mjs', ports.cp], ['mcp', 'dist/mcp-server/http.mjs', ports.mcp]] as const) {
      await pm.startManaged(`${name}-${half}`, process.execPath, [file], { cwd: OLD_GATEWAY!, env: stackEnv(so), healthUrl: `http://localhost:${p}/health`, port: p, fd3Secret: so.secret });
    }
  } else { await startControlPlane(pm, so, `${name}-cp`); await startMcpServer(pm, so, `${name}-mcp`); }
  return { name, url: `http://localhost:${ports.cp}`, so, headers: {}, byPassword: false };
}
/** Switched off for good: its ports can be used again. */
async function off(g: Gw): Promise<void> { await pm.stopProcess(`${g.name}-mcp`); await pm.stopProcess(`${g.name}-cp`); freed.push(g.so.ports); }
async function session(g: Gw, res: Response): Promise<void> {
  const b = (await res.json()) as { sessionToken?: string };
  expect(res.status, JSON.stringify(b)).toBe(200);
  const cookie = /suveren_page_session=([^;]+)/.exec(res.headers.get('set-cookie') ?? '')?.[1];
  g.headers = { 'content-type': 'application/json', origin: g.url, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': b.sessionToken! };
  // Before the set-up there is no check yet (`checkWith` null): `newCheckWith` says what a new one would be.
  const caps = (await call(g, 'GET', '/auth/platform/capabilities')).json;
  g.byPassword = (caps?.checkWith ?? caps?.newCheckWith) === 'password';
}
const unlock = async (g: Gw): Promise<void> => session(g, await fetch(`${g.url}/auth/unlock`, { method: 'POST', headers: { 'content-type': 'application/json', origin: g.url }, body: JSON.stringify({ password: PASSWORD }) }));
async function call(g: Gw, method: 'GET' | 'POST', path: string, body?: unknown): Promise<{ status: number; json: any }> {
  const res = await fetch(`${g.url}${path}`, { method, headers: g.headers, body: body === undefined ? undefined : JSON.stringify(body) });
  return { status: res.status, json: await res.json().catch(() => null) };
}
const check = <T extends object>(g: Gw, b: T): T & { password?: string } => (g.byPassword ? { ...b, password: PASSWORD } : b);
async function ok(g: Gw, path: string, body: object = {}): Promise<any> { const r = await call(g, 'POST', path, body); expect(r.status, `${path} ${JSON.stringify(r.json)}`).toBe(200); return r.json; }
/** Account, sign-in, unlock password, master code: as the other team journeys set a computer up. Answers the master code. */
async function setUp(g: Gw, a: Account, label: string): Promise<string> {
  await challengeRoom(db);
  const key = { 'content-type': 'application/json', origin: g.url, 'x-api-key': a.apiKey };
  expect((await fetch(`${g.url}/auth/login`, { method: 'POST', headers: key, body: '{}' })).status).toBe(200);
  await session(g, await fetch(`${g.url}/auth/password/set`, { method: 'POST', headers: key, body: JSON.stringify({ password: PASSWORD }) }));
  const st = await ok(g, '/auth/device/setup/start', check(g, { label, checkKey: true }));
  await ok(g, '/auth/device/setup/finish', { setupId: st.setupId, enrolmentCode: await enrolmentCode(stack, db, a) });
  return st.recoveryCode as string;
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
/** A phone added to the account from this computer. */
async function addPhone(g: Gw, ph: Page): Promise<void> {
  await challengeRoom(db);
  const st = await ok(g, '/auth/device/pairing/admit/start');
  await ph.goto(stack.appUrl); await ph.evaluate((m) => { (window as any).__qr = m; }, qrMatrix(st.view.qr));
  await ph.getByRole('button', { name: 'Scan the code' }).click(); await ph.getByRole('button', { name: 'Add this phone to it' }).click({ timeout: 20_000 });
  await ph.locator('#join-name').fill('My phone'); await ph.getByRole('button', { name: 'Continue' }).click();
  await until('codes', async () => ((await call(g, 'GET', '/auth/device/pairing/status')).json?.view?.step === 'choose' ? true : undefined), 60_000);
  await ok(g, '/auth/device/pairing/admit/choose', check(g, { code: (await ph.getByTestId('compare-code').textContent())!.trim() }));
  await expect(ph.getByText('It is now one of your devices.')).toBeVisible({ timeout: 30_000 });
}
async function phoneDevices(ph: Page): Promise<void> { await challengeRoom(db); await ph.goto(stack.appUrl); await ph.getByRole('button', { name: /^Open with / }).click(); await ph.getByRole('tab', { name: 'Devices', exact: true }).click(); }

// ─── the team ───
interface Team { id: string; invite: string }
async function http(a: Account, method: string, path: string, body?: unknown): Promise<{ status: number; json: any }> {
  const r = await fetch(`${stack.asUrl}${path}`, { method, headers: { 'content-type': 'application/json', 'x-api-key': a.apiKey }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, json: await r.json().catch(() => null) };
}
async function startTeam(admin: Account, A: Gw): Promise<Team> {
  const m = await http(admin, 'POST', '/api/groups', { name: 'Muster Team' });
  expect(m.status, JSON.stringify(m)).toBe(201);
  await call(A, 'POST', '/resync-gates');
  await ok(A, `/api/team-join/admin/${m.json.group.id}/start`, check(A, {}));
  return { id: m.json.group.id, invite: m.json.inviteCode };
}
/** Codes compared both ways, then the admin adds them: the list names them. */
async function join_(t: Team, A: Gw, who: Account, W: Gw): Promise<void> {
  expect((await http(who, 'POST', '/api/groups/join', { inviteCode: t.invite })).status).toBe(202);
  await call(W, 'POST', '/resync-gates');
  const mine = (await call(W, 'GET', `/api/team-join/member/${t.id}`)).json.yourCode; const theirs = (await call(A, 'GET', `/api/team-join/admin/${t.id}`)).json.yourCode;
  await ok(W, `/api/team-join/member/${t.id}/check`, { code: theirs }); await ok(W, `/api/team-join/member/${t.id}/anchor`, check(W, {}));
  await ok(A, `/api/team-join/admin/${t.id}/${who.userId}/check`, { code: mine }); await ok(A, `/api/team-join/admin/${t.id}/${who.userId}/add`, check(A, {}));
  await call(W, 'POST', '/resync-gates');
}
const trust = async (g: Gw): Promise<{ state: string; version?: number; members?: string[]; code?: string }> => { const j = (await call(g, 'GET', '/api/mandate/team-trust?refresh=1')).json; return { state: j.state, ...(j.code ? { code: j.code } : {}), ...(j.version ? { version: j.version, members: j.members.map((m: { name: string }) => m.name).sort() } : {}) }; };
/** Can this person give a mandate of the team that names its approver? 'ok' or the refusal's code. */
const notes = (t: Team) => ({ profile: 'records', limits: { read_access: 'unlimited', write_daily_max: 10, delete_access: 'none', archive_access: 'none' }, scope: {}, intent: 'Keep the notes.', mode: 'automatic', ttlSeconds: 86400, title: 'Team notes', team: t.id });
const gives = async (g: Gw, t: Team): Promise<string> => {
  const r = await call(g, 'POST', '/api/mandate/prepare', notes(t));
  return r.json?.blocked?.code ?? (r.json?.planHash ? 'ok' : JSON.stringify(r.json));
};
interface Row { version: number; list_hash: string; list: any; sigs: any; stored_by: string; stored_at: string }
const rows = async (t: Team): Promise<Row[]> => (await db.query('select version, list_hash, list, sigs, stored_by, stored_at from team_member_lists where team_id = $1 order by version', [t.id])).rows;
// What a hacked server can do with what it holds: keep a list back, or serve one it was given.
const hide = (t: Team, v: number) => db.query('delete from team_member_lists where team_id = $1 and version = $2', [t.id, v]);
const serve = (t: Team, r: Row) => db.query('insert into team_member_lists (team_id, version, list_hash, list, sigs, stored_by, stored_at) values ($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7)', [t.id, r.version, r.list_hash, JSON.stringify(r.list), JSON.stringify(r.sigs), r.stored_by, r.stored_at]);

// ─── the pages ───
/** The master code on an empty computer, as the person does it: start page, unlock password, code, one email link. */
async function recover(browser: Browser, g: Gw, code: string): Promise<void> {
  await challengeRoom(db);
  const cx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  try {
    const p = await cx.newPage();
    await p.goto(`${g.url}/login#claim=${CLAIM}`);
    await p.getByTestId('start-recover').click();
    await p.locator('input[type=password]').nth(0).fill(PASSWORD); await p.locator('input[type=password]').nth(1).fill(PASSWORD);
    await p.getByRole('button', { name: 'Set password' }).click();
    await p.locator('#recover-code').fill(code);
    if (await p.locator('#recover-password').isVisible().catch(() => false)) await p.locator('#recover-password').fill(PASSWORD);
    const mails = () => [...readFileSync(process.env.HAP_E2E_PHONE_MAIL_LOG!, 'utf8').matchAll(/https?:\/\/\S+\/recover\/link\?token=[A-Za-z0-9_-]+/g)].map((m) => m[0]);
    const before = mails().length;
    const popup = cx.waitForEvent('page');
    await p.getByRole('button', { name: 'Continue', exact: true }).click();
    const as = await popup;
    const link = await until('the email', async () => mails()[before], 20_000);
    const mail = await cx.newPage();
    await mail.goto(link.replace(/^https?:\/\/[^/]+/, stack.asUrl));
    await mail.getByRole('button', { name: 'Continue' }).click();
    await expect(mail.getByText('Go back to the Suveren Gateway page in this browser')).toBeVisible();
    await as.reload();
    await as.getByRole('button', { name: 'Recover your account' }).click();
    await expect(p.getByTestId('recover-next')).toBeVisible({ timeout: 60_000 });
  } finally { await cx.close(); }
  await unlock(g);
}
/** This computer can sign for the team: the recovery made its check in the same step. */
const canSign = async (g: Gw): Promise<void> => { const c = (await call(g, 'GET', '/auth/platform/capabilities')).json; expect(c?.checkWith, JSON.stringify(c)).toBeTruthy(); };
async function teamPage(browser: Browser, g: Gw): Promise<Page> {
  const p = await (await browser.newContext({ viewport: { width: 1280, height: 900 } })).newPage();
  await p.goto(`${g.url}/login`); await p.locator('#unlock-password').fill(PASSWORD, { timeout: 30_000 }); await p.locator('#unlock-password').press('Enter');
  await expect(p.locator('.page-title').first()).toBeVisible({ timeout: 30_000 });
  await openTeam(p);
  return p;
}
async function openTeam(p: Page): Promise<void> {
  const go = (to: string) => p.evaluate((t) => { history.pushState({}, '', t); window.dispatchEvent(new PopStateEvent('popstate')); }, to);
  await go('/devices'); await p.waitForTimeout(300); await go('/team');
  await expect(p.getByTestId('team-list-steps')).toBeVisible({ timeout: 30_000 });
}
const listCode = async (p: Page): Promise<string> => { await expect(p.getByTestId('list-code-digits')).toHaveText(/^(\d{4} ){5}\d{4}$/, { timeout: 30_000 }); return (await p.getByTestId('list-code-digits').textContent())!; };
const names = async (p: Page): Promise<string[]> => (await p.getByTestId('repair-member').locator('strong').allTextContents()).sort();
/** Only the one step is on the page: no list of people the gateway has not checked, no invite code. */
async function onlyTheStep(p: Page): Promise<void> {
  await expect(p.getByTestId('row-name')).toHaveCount(0);
  await expect(p.getByTestId('team-invite-code')).toHaveCount(0);
}
async function typeCode(p: Page, code: string): Promise<void> { await p.getByTestId('repair-typed').fill(code); await p.getByTestId('repair-check').click(); }
async function signAgain(p: Page): Promise<void> {
  await expect(p.getByTestId('repair-sign')).toBeVisible({ timeout: 20_000 });
  const pw = p.locator('#team-changes-password'); if (await pw.isVisible().catch(() => false)) await pw.fill(PASSWORD);
  await p.getByTestId('repair-sign').click();
  await expect(p.getByTestId('changes-result')).toHaveText('The list is signed again.', { timeout: 60_000 });
}

/** The member's own step: the admin's identity code, one confirmation, done; nobody is waited for. */
async function confirmAdminAgain(browser: Browser, W: Gw, adminCode: string, shots?: [string, string]): Promise<void> {
  const p = await teamPage(browser, W);
  await expect(p.getByTestId('join-compare')).toContainText('Ask Nora Admin to read you the identity code from their Devices page', { timeout: 40_000 });
  await onlyTheStep(p);
  if (shots) await shot(p, shots[0]);
  await p.getByTestId('join-typed').fill(adminCode);
  await p.getByTestId('join-check').click();
  const pw = p.locator('#join-member-password'); await expect(p.getByTestId('join-sign')).toBeVisible({ timeout: 20_000 }); if (await pw.isVisible().catch(() => false)) await pw.fill(PASSWORD);
  await p.getByTestId('join-sign').click();
  await expect(p.getByText('Done. This computer accepts your team again.')).toBeVisible({ timeout: 60_000 });
  await expect(p.getByText('Waiting for')).toHaveCount(0);
  if (shots) await shot(p, shots[1]);
  await p.context().close();
}

let nora: Account, rita: Account, team: Team;
let N: Gw, R: Gw;
let noraCode = '', ritaCode = '';

test('1. the admin recovers: names, a member\'s list code, signed again; a hacked server\'s older and false lists are not signed', async ({ browser }) => {
  test.setTimeout(900_000);
  nora = await newAccount(stack, 'Nora Admin'); rita = await newAccount(stack, 'Rita Member');
  const ben = await newAccount(stack, 'Ben Left'), mallory = await newAccount(stack, 'Mallory False');
  N = await computer('n'); noraCode = await setUp(N, nora, 'Nora computer');
  const np = await phonePage(browser); await addPhone(N, np.page); await np.close();
  team = await startTeam(nora, N);
  R = await computer('r'); ritaCode = await setUp(R, rita, 'Rita computer'); await join_(team, N, rita, R);
  let V: Gw | null = null;
  if (OLD_GATEWAY) { const vera = await newAccount(stack, 'Vera Old'); V = await computer('v', true); await setUp(V, vera, 'Vera computer'); await join_(team, N, vera, V); await trust(V); }
  const old = V ? ['Vera Old'] : [];
  const B = await computer('b'); await setUp(B, ben, 'Ben computer'); await join_(team, N, ben, B);
  expect((await http(nora, 'PUT', `/api/groups/${team.id}/profile-config/${encodeURIComponent(PID)}`, { approvers: [rita.userId], approvals: 1, grantors: 'all' })).status).toBe(200);

  // Ben leaves; the list still names him.
  await ok(B, `/api/team-leave/${team.id}`); await off(B);
  const stay = ['Nora Admin', 'Rita Member', ...old];
  expect((await rows(team)).at(-1)!.list.members.map((m: { name: string }) => m.name).sort()).toEqual(['Ben Left', ...stay]);
  await trust(R);
  const ritaPage = await teamPage(browser, R);
  const code = await listCode(ritaPage);
  await shot(ritaPage, 't1-member-list-code');

  // What a thief with Nora's computer could sign: it takes Ben off and puts Mallory on the list. Taken out of the server again before anybody reads it.
  const truth = await rows(team);
  await ok(N, `/api/team-changes/${team.id}/remove`, check(N, { did: truth.at(-1)!.list.members.find((m: { name: string }) => m.name === 'Ben Left').did }));
  const M = await computer('m'); await setUp(M, mallory, 'Mallory computer'); await join_(team, N, mallory, M); await off(M);
  const falseRows = (await rows(team)).slice(truth.length);
  expect(falseRows.at(-1)!.list.members.map((m: { name: string }) => m.name)).toContain('Mallory False');
  for (const r of [...falseRows].reverse()) await hide(team, r.version);

  // The Mac is gone. A new computer, the master code.
  await off(N);
  N = await computer('n2');
  await recover(browser, N, noraCode); await canSign(N);
  expect(await gives(N, team), 'nothing is honoured from the list before it is signed again').toBe('team_list_unavailable');
  const p = await teamPage(browser, N);
  await expect(p.getByTestId('list-repair')).toBeVisible({ timeout: 30_000 });
  expect(await names(p)).toEqual(stay);
  await expect(p.getByTestId('repair-off')).toHaveText('Ben Left left the team and is taken off.');
  await expect(p.getByTestId('repair-sign'), 'no way to sign before the code matched').toHaveCount(0);
  await expect(p.getByText('Compare identity codes with your admin')).toHaveCount(0);
  await onlyTheStep(p);
  await expect(p.getByText('Mallory False'), 'the server\'s unchecked word is not shown').toHaveCount(0);
  await expect(p.getByText('Sign first')).toHaveCount(0);
  await shot(p, 't2-admin-checks');
  await p.getByTestId('repair-no-code').locator('summary').click();
  await shot(p, 't2b-they-see-no-code');
  await p.setViewportSize({ width: 375, height: 812 });
  const [card, button] = [(await p.locator('article.su-card').first().boundingBox())!, (await p.getByTestId('team-manage').boundingBox())!];
  expect(button.x + button.width, 'the button stays inside the card').toBeLessThanOrEqual(card.x + card.width - 8);
  await p.setViewportSize({ width: 1280, height: 900 });

  // A hacked server shows an older list (without Ben), then the false one.
  const head = truth.at(-1)!;
  await hide(team, head.version); await openTeam(p);
  await expect(p.getByTestId('repair-off')).toHaveCount(0, { timeout: 20_000 });
  await typeCode(p, code); await expect(p.getByTestId('repair-wrong')).toContainText('This code does not match.');
  await expect(p.getByTestId('repair-sign')).toHaveCount(0);
  await serve(team, head); for (const r of falseRows) await serve(team, r);
  await openTeam(p); await expect(p.getByTestId('repair-member').filter({ hasText: 'Mallory False' })).toBeVisible({ timeout: 20_000 });
  await typeCode(p, code); await expect(p.getByTestId('repair-wrong')).toContainText('This code does not match.');
  await expect(p.getByTestId('repair-sign')).toHaveCount(0);
  await expect(p.getByText('Sign first'), 'nothing speaks of signing after a wrong code').toHaveCount(0);
  await onlyTheStep(p);
  await shot(p, 't3-wrong-code');
  for (const r of [...falseRows].reverse()) await hide(team, r.version);
  expect((await rows(team)).length, 'nothing was signed').toBe(truth.length);

  // The true list again, and Rita's code.
  await openTeam(p); await expect(p.getByTestId('repair-off')).toBeVisible({ timeout: 20_000 });
  await typeCode(p, code.replace(/ /g, '')); await expect(p.getByTestId('repair-matched')).toBeVisible({ timeout: 20_000 });
  await shot(p, 't4-code-matches');
  await signAgain(p);
  await expect(p.getByTestId('changes-result')).toBeInViewport();
  await expect(p.getByTestId('team-invite-code'), 'everything else is back').toBeVisible({ timeout: 20_000 });
  await shot(p, 't5-signed');
  const now = (await rows(team)).at(-1)!;
  const keys = (await db.query('select key_id from devices where user_id = $1 and removed_seq is null', [nora.userId])).rows.map((r) => r.key_id);
  expect([now.version, now.list.prev, now.list.members.map((m: { name: string }) => m.name).sort()]).toEqual([head.version + 1, head.list_hash, stay]);
  expect(keys, 'signed by the new computer').toContain(now.list.key_id);

  // Rita did nothing; her gateway accepts it. The admin works again.
  expect(await trust(R)).toEqual({ state: 'verified', version: now.version, members: stay });
  expect(await trust(N)).toEqual({ state: 'verified', version: now.version, members: stay });
  expect(await gives(N, team)).toBe('ok');
  await openTeam(ritaPage); await expect(ritaPage.getByTestId('list-code-digits')).not.toHaveText(code, { timeout: 30_000 });
  expect(await listCode(ritaPage), 'both see the same code').toBe(await listCode(p));
  if (V) { expect(await trust(V), 'the released gateway too').toEqual({ state: 'verified', version: now.version, members: stay }); await off(V); }
  await p.context().close(); await ritaPage.context().close();
});

test('2. a member recovers: compares the admin\'s identity code once more, nobody else does anything', async ({ browser }) => {
  test.setTimeout(600_000);
  await off(R);
  R = await computer('r2');
  await recover(browser, R, ritaCode); await canSign(R);
  expect((await trust(R)).code).toBe('team_anchor_invalid');
  const code = (await call(N, 'GET', `/api/team-join/admin/${team.id}`)).json.yourCode;
  await confirmAdminAgain(browser, R, code, ['t6-member-compares-again', 't7-member-done']);
  expect((await trust(R)).state).toBe('verified');
  expect((await trust(N)).state).toBe('verified');
  // And a second time: what they signed the first time was never used for adding anybody, and its device is gone now too.
  await off(R);
  R = await computer('r2b');
  await recover(browser, R, ritaCode); await canSign(R);
  await confirmAdminAgain(browser, R, code);
  expect((await trust(R)).state).toBe('verified');
});

test('3. an admin who got the team by a hand-over recovers: the same card, signed again, never "a new admin"', async ({ browser }) => {
  test.setTimeout(900_000);
  const np = await phonePage(browser); await addPhone(N, np.page); const rp = await phonePage(browser); await addPhone(R, rp.page); await np.close(); await rp.close();
  const did = (await rows(team)).at(-1)!.list.members.find((m: { name: string }) => m.name === 'Rita Member').did;
  await ok(N, `/api/team-changes/${team.id}/handover`, { did }); await ok(R, `/api/team-changes/${team.id}/handover/build`, check(R, {})); await ok(N, `/api/team-changes/${team.id}/handover/sign`, check(N, {}));
  await trust(R);
  // Nora is a member now: she compares Rita's code once.
  await ok(N, `/api/team-join/member/${team.id}/check`, { code: (await call(R, 'GET', `/api/team-join/admin/${team.id}`)).json.yourCode }); await ok(N, `/api/team-join/member/${team.id}/anchor`, check(N, {}));
  expect((await trust(N)).state).toBe('verified');
  await off(R);
  R = await computer('r3');
  await recover(browser, R, ritaCode); await canSign(R);
  const p = await teamPage(browser, R); const np2 = await teamPage(browser, N);
  await expect(p.getByTestId('list-repair')).toBeVisible({ timeout: 30_000 });
  await expect(p.getByText('Your team has a new admin')).toHaveCount(0);
  await typeCode(p, await listCode(np2));
  await signAgain(p);
  const v = (await rows(team)).at(-1)!.version;
  expect(await trust(R)).toMatchObject({ state: 'verified', version: v });
  expect(await trust(N)).toMatchObject({ state: 'verified', version: v });
  await p.context().close(); await np2.context().close(); await off(N); await off(R);
});

test('4. the signing computer is removed from the phone, no recovery: the phone says it before, the computer that is left signs the list again without a code', async ({ browser }) => {
  test.setTimeout(900_000);
  const uma = await newAccount(stack, 'Uma Admin'), rob = await newAccount(stack, 'Rob Member');
  const U = await computer('u'); await setUp(U, uma, 'Old computer'); const ph = await phonePage(browser); await addPhone(U, ph.page);
  const t = await startTeam(uma, U); const B = await computer('rob'); await setUp(B, rob, 'Rob computer'); await join_(t, U, rob, B); await trust(B);
  // Uma has a mandate in the team: that is how her phone knows the team.
  expect((await http(uma, 'PUT', `/api/groups/${t.id}/profile-config/${encodeURIComponent(PID)}`, { approvers: [], grantors: 'all' })).status).toBe(200);
  await ok(U, '/api/mandate/sign', check(U, { ...notes(t), planHash: (await ok(U, '/api/mandate/prepare', notes(t))).planHash }));
  // the new computer, added from the phone
  const W = await computer('w'); const key = { 'content-type': 'application/json', origin: W.url, 'x-api-key': uma.apiKey };
  expect((await fetch(`${W.url}/auth/login`, { method: 'POST', headers: key, body: '{}' })).status).toBe(200);
  await session(W, await fetch(`${W.url}/auth/password/set`, { method: 'POST', headers: key, body: JSON.stringify({ password: PASSWORD }) }));
  const j = await ok(W, '/auth/device/pairing/join/start');
  await phoneDevices(ph.page); await ph.page.evaluate((m) => { (window as any).__qr = m; }, qrMatrix(j.view.qr));
  await ph.page.getByRole('button', { name: 'Add a computer' }).click(); await ph.page.getByRole('button', { name: 'Scan the code' }).click({ timeout: 8_000 }).catch(() => undefined);
  const view = async () => (await call(W, 'GET', '/auth/device/pairing/status')).json?.view;
  await until('the phone was read', async () => { const s = await view(); return s && s.step !== 'qr' && s.step !== 'waiting' ? s : undefined; }, 60_000);
  await ok(W, '/auth/device/pairing/join/confirm', check(W, { label: 'New computer' }));
  const cmp = await until('the code', async () => (await view())?.code as string | undefined, 60_000);
  await ph.page.getByRole('button', { name: cmp }).first().click();
  await until('joined', async () => ((await view())?.step === 'done' ? true : undefined), 60_000);
  // The new computer read the list when it signed in, without anybody opening its Team page.
  await new Promise((r) => setTimeout(r, 3_000));
  await phoneDevices(ph.page); await ph.page.getByTestId('device-row').filter({ hasText: 'Old computer' }).getByTestId('device-remove').click();
  await expect(ph.page.getByTestId('remove-signed-team')).toContainText('Old computer signed your team\'s member list.', { timeout: 20_000 });
  await shot(ph.page, 't8-phone-before-removal');
  await ph.page.getByTestId('remove-confirm').click();
  await until('the old computer is out', async () => ((await db.query('select 1 from devices where user_id = $1 and removed_seq is null', [uma.userId])).rowCount === 2 ? true : undefined), 30_000);
  const p = await teamPage(browser, W);
  await expect(p.getByTestId('changes-resign')).toBeVisible({ timeout: 30_000 });
  await expect(p.getByTestId('list-repair'), 'it remembers the list: nobody has to read a code').toHaveCount(0);
  await shot(p, 't9-signed-again-without-a-code');
  const pw = p.locator('#team-changes-password'); if (await pw.isVisible().catch(() => false)) await pw.fill(PASSWORD);
  await p.getByTestId('changes-resign-button').click();
  await expect(p.getByTestId('changes-result')).toHaveText('The list is signed again.', { timeout: 60_000 });
  expect((await trust(W)).state).toBe('verified');
  expect((await trust(B)).state).toBe('verified');
  await p.context().close(); await ph.close();
});

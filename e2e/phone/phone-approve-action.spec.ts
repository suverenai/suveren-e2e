/**
 * An ORDINARY action (not a mandate) approved and rejected in the PHONE APP, end to end, against the real stack.
 *
 * Until now the phone app's approvals were tested for mandates only (give and change, phone-app.spec.ts) and the gateway page's
 * card for actions (touch-id.spec.ts). Here the person decides an AI's action on the phone.
 *
 * Real: the Authority Server of the phone suite; a gateway of its own (control plane + MCP server, switch on, its own data folder)
 * whose set-up made a check key; the records connector (its own database is the oracle for "the action ran"); the AI as an MCP
 * client of the gateway; the phone app in a real browser (Chromium with a virtual authenticator, as phone-app.spec.ts), added to
 * the person's chain THROUGH THE GATEWAY's "Add a phone" (the real pairing: QR, comparison code, the gateway's own check).
 *
 *   setup   the person gives a Records mandate in REVIEW mode (every write waits for the person) on the gateway; the phone is
 *           added from the gateway; the phone opens with a touch.
 *   approve the AI writes a note: it waits (nothing in the connector's database, no ticket); the phone shows it and approves it
 *           with a touch; the note is written ONCE and the Authority Server issued exactly one ticket for it.
 *   reject  the AI writes another note: the phone shows it and rejects it; the note is never written, no ticket is issued, the
 *           Authority Server holds the proposal as rejected; and a later wait changes nothing.
 *
 *   both    an AI's mandate is on the phone; the person edits it on the computer and gives it there: the phone's card goes, one mandate
 *           is in force, the edited one. An AI's change of it is on the phone and given on the computer: it comes into force too
 *           (the Authority Server already held the phone's copy of that version, and the gateway used to stop after the touch).
 *
 * The check key is the password check key on a computer without Touch ID (the Linux CI), or the Touch ID key of the unlock helper's
 * DEBUG build where HAP_E2E_HELPER_APP names it (as touch-id.spec.ts: software backend, no prompt).
 *
 * Not covered: the push notice that wakes the phone (phone-notifications.test.ts covers it at the Authority Server), WebKit (it
 * has no virtual authenticator), and a second approver (a team).
 */
import { test, expect, type Browser, type Page } from '@playwright/test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import type pg from 'pg';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ProcessManager } from '../../src/helpers/process-manager';
import { GW_DIR, RECORDS_INTEGRATION, newSecret, recordTitles, startControlPlane, startMcpServer, type StackOptions } from '../../src/helpers/gateway-stack';
import { GatewayClient } from '../../src/helpers/gateway-client';
import { e2ePort } from '../../src/helpers/ports';
import { challengeRoom, connectDb, enrolmentCode, http, newPerson, qrMatrix, show, stackFromEnv, until, type PhoneStack, type Person } from '../../src/helpers/phone-app';

const helper = process.env.HAP_E2E_HELPER_APP;
const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
const HAS_PASSWORD_CHECK = existsSync(join(GW_DIR, 'apps', 'control-plane', 'src', 'lib', 'password-check.ts'));
const NO_TOUCH_ID_HERE = process.platform !== 'darwin' || process.arch !== 'arm64';
test.skip(!!unavailable, `chain gateway not available: ${unavailable}`);
test.skip(!helper && !(HAS_PASSWORD_CHECK && NO_TOUCH_ID_HERE), 'a check key is needed to give the mandate and to add the phone: the password check key (a computer without Touch ID) or the debug unlock helper (HAP_E2E_HELPER_APP)');
test.skip(({ browserName }) => browserName !== 'chromium', 'the phone needs a virtual authenticator: Chromium');
// The gateway page refuses sign-in in a browser that says it is automated (the gateway is driven through its API here, but the
// phone is a browser too).
test.use({ launchOptions: { args: ['--disable-blink-features=AutomationControlled'] } });
test.describe.configure({ mode: 'serial' });

const PASSWORD = 'correct horse battery staple 42';
const PORTS = { cp: e2ePort(19680), mcp: e2ePort(19681) };

let stack: PhoneStack;
let db: pg.Client;
const pm = new ProcessManager();
const dirs: string[] = [];

test.beforeAll(async () => {
  if (unavailable) return;
  stack = stackFromEnv();
  db = await connectDb(stack);
});
// The phone opens the app, and the app makes the server prove its key: start each case with room in the server's
// challenge budget, which every browser and gateway of the phone suite shares (challengeRoom says why).
test.beforeEach(async () => {
  if (unavailable) return;
  const waited = await challengeRoom(db);
  if (waited) test.info().setTimeout(test.info().timeout + waited);
});
test.afterAll(async () => {
  await db?.end().catch(() => undefined);
  await pm.killAll();
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

interface Res { status: number; json: any }
interface Gw { url: string; mcpUrl: string; stack: StackOptions; headers: Record<string, string> }

/** A request of the gateway page (page session; the body is the page's own). */
async function page_(gw: Gw, method: 'GET' | 'POST', path: string, body?: unknown): Promise<Res> {
  const res = await fetch(`${gw.url}${path}`, { method, headers: gw.headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let json: any = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  return { status: res.status, json };
}
const showRes = (r: Res): string => `${r.status} ${JSON.stringify(r.json)}`;
/** The password goes where the page sends it (in the body) on a computer whose check key is the password; a Touch ID computer needs none. */
const withPassword = <T extends object>(body: T): T & { password?: string } => (helper ? body : { ...body, password: PASSWORD });

async function newGateway(p: Person): Promise<Gw> {
  const dataDir = mkdtempSync(join(tmpdir(), 'hap-e2e-phone-action-'));
  dirs.push(dataDir);
  const o: StackOptions = {
    dataDir, ports: PORTS, secret: newSecret(), asUrl: stack.asUrl,
    extraEnv: {
      SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_APP_ORIGIN: stack.appUrl,
      ...(helper ? { SUVEREN_HELPER_APP: helper, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' } : {}),
    },
  };
  await startControlPlane(pm, o, 'phone-action-cp');
  await startMcpServer(pm, o, 'phone-action-mcp');
  const url = `http://localhost:${PORTS.cp}`;
  const login = await fetch(`${url}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': p.apiKey }, body: '{}' });
  expect(login.status, await login.clone().text()).toBe(200);
  const set = await fetch(`${url}/auth/password/set`, { method: 'POST', headers: { 'content-type': 'application/json', origin: url, 'x-api-key': p.apiKey }, body: JSON.stringify({ password: PASSWORD }) });
  const body = (await set.json()) as { sessionToken?: string };
  expect(set.status, JSON.stringify(body)).toBe(200);
  const cookie = /suveren_page_session=([^;]+)/.exec(set.headers.get('set-cookie') ?? '')?.[1];
  expect(cookie, 'no page-session cookie').toBeTruthy();
  const headers = { 'content-type': 'application/json', origin: url, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': body.sessionToken! };
  return { url, mcpUrl: `http://localhost:${PORTS.mcp}`, stack: o, headers };
}

async function setUp(gw: Gw, p: Person): Promise<void> {
  const start = await page_(gw, 'POST', '/auth/device/setup/start', withPassword({ label: 'Office computer', checkKey: true }));
  expect(start.status, showRes(start)).toBe(200);
  const fin = await page_(gw, 'POST', '/auth/device/setup/finish', { setupId: start.json.setupId, enrolmentCode: await enrolmentCode(stack, db, p) });
  expect(fin.status, showRes(fin)).toBe(200);
  expect(fin.json.signedIn, showRes(fin)).toBe(true);
  if (helper) {
    // The Touch ID unlock, as touch-id.spec.ts turns it on.
    const en = await page_(gw, 'POST', '/auth/platform/enable', { password: PASSWORD });
    expect(en.status, showRes(en)).toBe(200);
  }
}

/** The Records mandate, REVIEW mode: prepare, then sign (as the give page does). */
async function giveRecordsMandate(gw: Gw): Promise<string> {
  const request = {
    profile: 'records', limits: { read_access: 'unlimited', write_daily_max: 5, delete_access: 'none', archive_access: 'none' }, scope: {},
    intent: 'Keep the notes of customer calls.', mode: 'review', ttlSeconds: 3600, title: 'Notes (every write waits)', team: 'personal',
  };
  const prepared = await page_(gw, 'POST', '/api/mandate/prepare', request);
  expect(prepared.status, showRes(prepared)).toBe(200);
  expect(prepared.json.blocked, showRes(prepared)).toBeFalsy();
  const signed = await page_(gw, 'POST', '/api/mandate/sign', withPassword({ ...request, planHash: prepared.json.planHash }));
  expect(signed.status, showRes(signed)).toBe(200);
  return signed.json.authorizationId as string;
}

// ─── The phone (as phone-app.spec.ts: a browser context with a virtual authenticator and a camera that shows a QR) ──

function cameraSeam(): void {
  const w = window as unknown as { __qr: boolean[][] | null };
  w.__qr = null;
  if (!navigator.mediaDevices) return;
  navigator.mediaDevices.getUserMedia = async () => {
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d')!;
    const px = 6;
    const quiet = 4;
    const draw = () => {
      const m = w.__qr;
      const n = m ? m.length : 21;
      canvas.width = canvas.height = (n + quiet * 2) * px;
      ctx.fillStyle = '#fff';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      if (m) {
        ctx.fillStyle = '#000';
        m.forEach((row, r) => row.forEach((dark, c) => { if (dark) ctx.fillRect((c + quiet) * px, (r + quiet) * px, px, px); }));
      }
    };
    draw();
    setInterval(draw, 100);
    return canvas.captureStream(10);
  };
}

async function phonePage(browser: Browser): Promise<{ page: Page; close: () => Promise<void> }> {
  const context = await browser.newContext({ serviceWorkers: 'block', viewport: { width: 390, height: 844 }, ignoreHTTPSErrors: true });
  await context.addInitScript(cameraSeam);
  const pg = await context.newPage();
  const cdp = await context.newCDPSession(pg);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  return { page: pg, close: () => context.close() };
}

/** The real phone app scans the gateway's QR and joins the chain; the gateway taps the matching code. */
async function addPhoneFromGateway(gw: Gw, phone: Page): Promise<void> {
  const started = await page_(gw, 'POST', '/auth/device/pairing/admit/start');
  expect(started.status, showRes(started)).toBe(200);
  expect(started.json.view).toMatchObject({ flow: 'admit', step: 'qr' });
  await phone.goto(stack.appUrl);
  await expect(phone.getByRole('heading', { name: 'Add this phone to your account' })).toBeVisible({ timeout: 20_000 });
  await phone.evaluate((m) => { (window as unknown as { __qr: boolean[][] }).__qr = m; }, qrMatrix(started.json.view.qr as string));
  await phone.getByRole('button', { name: 'Scan the code' }).click();
  await phone.getByRole('button', { name: 'Add this phone to it' }).click({ timeout: 20_000 });
  await phone.locator('#join-name').fill('My phone');
  await phone.getByRole('button', { name: 'Continue' }).click();
  const choose = await until('the gateway offers the codes', async () => {
    const s = await page_(gw, 'GET', '/auth/device/pairing/status');
    return s.json?.view?.step === 'choose' ? s.json.view as { codes: string[] } : undefined;
  }, 60_000, 500);
  const code = (await phone.getByTestId('compare-code').textContent({ timeout: 20_000 }))?.trim() ?? '';
  expect(choose.codes, `the phone's code ${code} is among the gateway's`).toContain(code);
  const ok = await page_(gw, 'POST', '/auth/device/pairing/admit/choose', withPassword({ code }));
  expect(ok.status, showRes(ok)).toBe(200);
  await expect(phone.getByText('It is now one of your devices.')).toBeVisible({ timeout: 30_000 });
}

// ─── The AI ───────────────────────────────────────────────────────────────────────

async function callTool(agent: Client, name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const r = await agent.callTool({ name, arguments: args }, undefined, { timeout: 120_000 });
  const content = (r.content ?? []) as Array<{ type: string; text?: string }>;
  return { text: content.map((x) => x.text ?? '').join('\n'), isError: r.isError === true };
}

/** The page closes the AI's request once the person gave the mandate themselves (apps/ui lib/use-give.ts closeReplacedProposal). */
async function closeAsReplaced(gw: Gw, proposalId: string): Promise<void> {
  const r = await page_(gw, 'POST', `/device-decision/${encodeURIComponent(proposalId)}/resolve`, { action: 'reject', domain: 'owner', outcome: 'replaced' });
  expect(r.status, showRes(r)).toBeLessThan(300);
}

async function ticketsOf(authorizationId: string): Promise<number> {
  return (await db.query(`select count(*)::int as n from receipts where authorization_id = $1`, [authorizationId])).rows[0].n as number;
}

test('an ordinary action is approved on the phone and runs once; another is rejected on the phone and never runs', async ({ browser }, info) => {
  test.setTimeout(480_000);
  const shot = async (page: Page, name: string) => {
    const path = info.outputPath(`${name}.png`);
    await page.screenshot({ path, fullPage: true });
    await info.attach(name, { path, contentType: 'image/png' });
  };
  const p = await newPerson(stack, 'Phone action');
  const gw = await newGateway(p);
  await setUp(gw, p);
  const authorizationId = await giveRecordsMandate(gw);
  const mcp = new GatewayClient(gw.mcpUrl, gw.stack.secret);
  await mcp.addIntegration(RECORDS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]);
  await mcp.waitForIntegration('records');

  const phone = await phonePage(browser);
  const agent = new Client({ name: 'phone-action-agent', version: '1.0.0' }, { capabilities: {} });
  await agent.connect(new SSEClientTransport(new URL(`${gw.mcpUrl}/sse`)));
  try {
    await addPhoneFromGateway(gw, phone.page);
    await until('the Records mandate is live for the AI', async () => (/records@/.test((await callTool(agent, 'list-authorizations', {})).text) ? true : undefined), 90_000);

    // The AI writes a note: review mode, so it waits for the person. Nothing ran, no ticket.
    const wrote = await callTool(agent, 'records__create_record', { title: 'Approved on the phone', content: 'Call back on Monday.', type: 'note' });
    expect(wrote.isError, wrote.text).toBe(false);
    const proposalId = /Proposal ID: (\S+?)\./.exec(wrote.text)?.[1];
    expect(proposalId, wrote.text).toBeTruthy();
    expect(await recordTitles(gw.stack.dataDir)).not.toContain('Approved on the phone');
    expect(await ticketsOf(authorizationId)).toBe(0);

    // The phone: open with a touch; the waiting action.
    await phone.page.goto(stack.appUrl);
    await phone.page.getByRole('button', { name: 'Open with your screen lock' }).click();
    await shot(phone.page, 'p1-phone-opened');
    const card = phone.page.locator(`[data-testid="approval-card"][data-proposal-id="${proposalId}"]`).filter({ visible: true });
    await expect(card).toBeVisible({ timeout: 60_000 });
    // What the phone shows is what will run: the connector's own arguments, in words.
    await expect(card.getByTestId('sealed-values').getByText('Approved on the phone')).toBeVisible({ timeout: 30_000 });
    // The same headline as on the gateway's card: the action, then the AI's words on their own labelled line.
    await expect(card.getByTestId('approval-summary')).toHaveText('New record');
    await expect(card.getByTestId('approval-ai-text')).toHaveText('Written by the AI: note · Approved on the phone');
    await expect(card.getByText('Call back on Monday.')).toBeVisible();
    await expect(card.getByTestId('btn-approve')).toBeEnabled({ timeout: 30_000 });
    await shot(phone.page, 'p2-phone-card');
    await card.getByTestId('btn-approve').click();
    await shot(phone.page, 'p3-phone-approved');

    await until('the note is written', async () => ((await recordTitles(gw.stack.dataDir)).includes('Approved on the phone') ? true : undefined), 90_000);
    // Once: one note with that title, one ticket for the mandate, however long it is left.
    await new Promise((r) => setTimeout(r, 6_000));
    expect((await recordTitles(gw.stack.dataDir)).filter((t) => t === 'Approved on the phone'), 'the note is written exactly once').toHaveLength(1);
    expect(await ticketsOf(authorizationId), 'one ticket from the Authority Server for that write').toBe(1);

    // ── Rejected on the phone ────────────────────────────────────────────────────────────────────────────────────────
    const second = await callTool(agent, 'records__create_record', { title: 'Rejected on the phone', content: 'Send the price list.', type: 'note' });
    expect(second.isError, second.text).toBe(false);
    const secondId = /Proposal ID: (\S+?)\./.exec(second.text)?.[1];
    expect(secondId, second.text).toBeTruthy();
    expect(secondId).not.toBe(proposalId);
    const card2 = phone.page.locator(`[data-testid="approval-card"][data-proposal-id="${secondId}"]`).filter({ visible: true });
    await expect(card2).toBeVisible({ timeout: 90_000 });
    await expect(card2.getByTestId('sealed-values').getByText('Rejected on the phone')).toBeVisible({ timeout: 30_000 });
    await expect(card2.getByTestId('btn-reject')).toBeEnabled({ timeout: 30_000 });
    await shot(phone.page, 'p4-phone-card-to-reject');
    await card2.getByTestId('btn-reject').click();
    await shot(phone.page, 'p5-phone-rejected');

    // The Authority Server holds it as rejected, and nothing ever runs: not now, not after the gateway had every chance to.
    await until('the Authority Server holds the proposal as rejected', async () => {
      const r = await http(stack.asUrl, 'GET', `/api/proposals/${encodeURIComponent(secondId!)}`, { apiKey: p.apiKey });
      return r.json?.proposal?.status === 'rejected' ? true : undefined;
    }, 60_000);
    await new Promise((r) => setTimeout(r, 8_000));
    const titles = await recordTitles(gw.stack.dataDir);
    expect(titles, 'the rejected note was never written').not.toContain('Rejected on the phone');
    expect(titles.filter((t) => t === 'Approved on the phone'), 'the approved note is still there once').toHaveLength(1);
    expect(await ticketsOf(authorizationId), 'no ticket for the rejected action: still the one for the approved one').toBe(1);
    const again = await http(stack.asUrl, 'GET', `/api/proposals/${encodeURIComponent(secondId!)}`, { apiKey: p.apiKey });
    expect(again.json?.proposal?.status, show(again)).toBe('rejected');

    // ── The same AI mandate on the phone and on the computer ─────────────────────────────────────────────────────────
    const dir = join(process.env.HAP_E2E_PROFILES_DIR ?? join(import.meta.dirname, '..', '..', '..', 'hap-profiles'), 'delegation');
    const setup = { profile: 'delegation', limits: { read_access: 'unlimited', brief_daily_max: 5, mandate_daily_max: 30 }, scope: { allowed_profiles: 'records', allowed_modes: 'review' }, intent: 'The AI prepares mandates.', mode: 'review', ttlSeconds: 3600, title: 'Setup', team: 'personal' };
    expect(existsSync(dir)).toBe(true);
    const give = async (request: Record<string, unknown>, fromProposal?: string) => {
      const prepared = await page_(gw, 'POST', '/api/mandate/prepare', { ...request, ...(fromProposal ? { fromProposal } : {}) });
      expect(prepared.status, showRes(prepared)).toBe(200);
      return page_(gw, 'POST', '/api/mandate/sign', withPassword({ ...request, planHash: prepared.json.planHash, ...(fromProposal ? { fromProposal } : {}) }));
    };
    const s = await give(setup);
    expect(s.status, showRes(s)).toBe(200);
    await until('the Setup mandate is live for the AI', async () => (/delegation@/.test((await callTool(agent, 'list-authorizations', {})).text) ? true : undefined), 90_000);
    const wide = { read_access: 'unlimited', write_daily_max: 40, delete_access: 'none', archive_access: 'allowed' };
    const asked = await callTool(agent, 'setup__create_mandate', { profile: 'records', limits: wide, intent: 'Keep the notes of the visits.', mode: 'review', duration_hours: 1, title: 'Visits' });
    const askedId = /Proposal ID: (\S+?)\./.exec(asked.text)?.[1];
    expect(askedId, asked.text).toBeTruthy();
    const giveCard = phone.page.getByTestId('give-card');
    await expect(giveCard).toBeVisible({ timeout: 90_000 });
    await expect(giveCard.getByText('40', { exact: true })).toBeVisible();
    await shot(phone.page, 'b1-phone-holds-the-ai-version');
    const narrow = { profile: 'records', limits: { ...wide, write_daily_max: 2 }, scope: {}, intent: 'Keep the notes of the visits.', mode: 'review', ttlSeconds: 3600, title: 'Visits, two a day', team: 'personal' };
    const here = await give(narrow, askedId);
    expect(here.status, showRes(here)).toBe(200);
    // What the page does once it is given: it closes the AI's request.
    await closeAsReplaced(gw, askedId!);
    await expect(giveCard, 'the phone no longer offers the AI\'s version').toHaveCount(0, { timeout: 90_000 });
    await shot(phone.page, 'b2-phone-after-the-computer-gave');
    const issued = async () => (await db.query(`select count(*)::int as n from mandate_issuances i join mandate_grants g on g.mandate_id = i.mandate_id and g.mandate_version = i.mandate_version where g.user_id = $1`, [p.userId])).rows[0].n as number;
    expect(await issued(), 'Notes, Setup and the edited one; the AI\'s version is no mandate').toBe(3);

    // An AI's change of that mandate: offered to the phone, given on the computer.
    const mandateId = here.json.authorizationId as string;
    await until('the AI sees the edited mandate', async () => ((await callTool(agent, 'list-authorizations', { domain: 'records' })).text.includes(mandateId) ? true : undefined), 90_000);
    const change = await callTool(agent, 'setup__change_mandate', { mandate_id: mandateId, limits: { write_daily_max: 9 } });
    const changeId = /Proposal ID: (\S+?)\./.exec(change.text)?.[1];
    expect(changeId, change.text).toBeTruthy();
    await expect(giveCard, 'the change is on the phone').toBeVisible({ timeout: 90_000 });
    const changes = { limits: { write_daily_max: 9 } };
    const preview = await page_(gw, 'GET', `/api/mandate/change-preview?authorizationId=${mandateId}&changes=${encodeURIComponent(JSON.stringify(changes))}`);
    expect(preview.status, showRes(preview)).toBe(200);
    const changed = await page_(gw, 'POST', '/api/mandate/change', withPassword({ authorizationId: mandateId, changes, sealedDiff: preview.json.diff, fromProposal: changeId }));
    expect(changed.status, showRes(changed)).toBe(200);
    await until('the changed limit is in force for the AI', async () => (/write_daily_max: 9/.test((await callTool(agent, 'list-authorizations', { domain: 'records' })).text) ? true : undefined), 90_000);
    expect(await issued()).toBe(4);
  } finally {
    await agent.close().catch(() => undefined);
    await phone.close();
  }
});

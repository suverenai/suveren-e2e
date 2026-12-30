/**
 * The password check key (owner decision 2026-11-30), against the REAL stack: on a computer without Touch ID (the Linux CI runner,
 * a Mac without the gateway's helper) the gateway's check key is a software P-256 key in its vault, and a grant is signed only when
 * the gateway page's own request carries the unlock password. Each case starts a fresh gateway of its own (control plane + MCP
 * server built from the checkout, switch on, its own data folder) against the phone suite's real Authority Server.
 *
 * Cases
 *   1. Set-up with the password check: no password or a wrong one starts nothing; with it, the genesis names a `platform` check
 *      key, the real Authority Server stores the chain and the gateway signs in with it; hap-core verifies the stored chain.
 *   2. Give a mandate with the password: none -> check_password_required, a wrong one -> wrong_password, nothing stored; the right
 *      one -> the Authority Server stores a grant whose check verifies against the chain's key and issues the mandate; then a
 *      gated tool call through the gateway's MCP endpoint gets a ticket and the connector writes.
 *   3. The AI asks for a mandate through MCP (setup__create_mandate, also with the password among its arguments, also through the
 *      MCP server's own /internal route, also after an approval at the Authority Server): no grant, no mandate.
 *   4. A real phone app (Chromium, virtual authenticator) is added from the gateway: the gateway's tap is refused without the
 *      password and with a wrong one, the pairing stays at the codes, and goes through with the right one.
 *   5. In a real browser: the give page shows a password field where Touch ID would ask; a wrong password keeps the step, the
 *      right one gives the mandate.
 *   6. The limiter: after the free wrong attempts even the right password is refused (too_many_attempts) until the wait is over.
 *
 * Assertions are on codes, statuses and stored state, never on the (placeholder) wording. Seams, the same as the other gateway
 * journeys of this suite: the account-key sign-in and set-up run through the gateway's API (the set-up screens have their own
 * journey, gateway-start-setup.spec.ts); the enrolment code comes from a dashboard session row (src/helpers/phone-app.ts); the
 * phone's camera is a canvas showing the gateway's QR (as phone-app.spec.ts).
 *
 * Not covered here: dashboard-passkey approval, recovery rotate/add-check and team-list signatures with the password (no journey
 * of this suite reaches them yet; the gateway's own route tests cover them against a stand-in Authority Server).
 */
import { test, expect, type Browser, type Page } from '@playwright/test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import type pg from 'pg';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { grantHash, verifyChain, verifyCheck, type ChainEntry, type CheckKey, type MandateGrant } from '@humanagencyp/hap-core/device-keys';
import { ProcessManager } from '../../src/helpers/process-manager';
import { GW_DIR, PROFILES_DIR, RECORDS_INTEGRATION, newSecret, recordTitles, startControlPlane, startMcpServer, type StackOptions } from '../../src/helpers/gateway-stack';
import { GatewayClient } from '../../src/helpers/gateway-client';
import { typeTitle } from '../../src/helpers/give-page';
import { connectDb, enrolmentCode, http, newPerson, qrMatrix, show, stackFromEnv, until, type PhoneStack, type Person } from '../../src/helpers/phone-app';

const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
// The feature is on gateway branch fix/small-code-fixes and in no release yet, so there is no version for gatewayHas() to name.
// Once it ships, replace this with gatewayHas('password check key', '<that release>', ...) so a missing feature fails instead of skipping.
const HAS_PASSWORD_CHECK = existsSync(join(GW_DIR, 'apps', 'control-plane', 'src', 'lib', 'password-check.ts'));
// The gateway makes the password key only where this computer has no Touch ID by stable facts: not macOS, or not Apple silicon
// (platform-checks.ts noTouchHere). On an Apple silicon Mac it refuses instead, by design, so these cases cannot run there.
const NO_TOUCH_ID_HERE = process.platform !== 'darwin' || process.arch !== 'arm64';
test.skip(!!unavailable, `chain gateway not available: ${unavailable}`);
test.skip(!HAS_PASSWORD_CHECK, 'the gateway under test has no password check key (apps/control-plane/src/lib/password-check.ts)');
test.skip(!NO_TOUCH_ID_HERE, 'an Apple silicon Mac never gets the password check key (gateway rule); these cases run on Linux CI');
// A helper (the macOS Touch ID job) makes a Touch ID key instead: these cases are for computers without one.
test.skip(!!process.env.HAP_E2E_HELPER_APP, 'the Touch ID job starts the unlock helper: its gateways get a Touch ID key, not the password key');
test.skip(({ browserName }) => browserName !== 'chromium', 'the gateway page is the same in every browser; Chromium has the virtual authenticator');
// The gateway page refuses sign-in in a browser that says it is automated.
test.use({ launchOptions: { args: ['--disable-blink-features=AutomationControlled'] } });

const PASSWORD = 'correct horse battery staple 42';
const WRONG = 'not the unlock password 42';
// Ports of the fresh gateways this file starts: outside the machine's lanes, the phone suite's 19940-19946 and the set-up
// journey's 19950+ (HAP_E2E_PWCHECK_GW_BASE_PORT moves them).
const BASE_PORT = Number(process.env.HAP_E2E_PWCHECK_GW_BASE_PORT ?? 19970);

let stack: PhoneStack;
let db: pg.Client;
const pm = new ProcessManager();
const dirs: string[] = [];
let nextPort = BASE_PORT;

test.beforeAll(async () => {
  if (unavailable || !HAS_PASSWORD_CHECK || !NO_TOUCH_ID_HERE) return;
  stack = stackFromEnv();
  db = await connectDb(stack);
});
test.afterAll(async () => {
  await db?.end().catch(() => undefined);
  await pm.killAll();
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

// ─── A gateway of its own ─────────────────────────────────────────────────────────

interface Gw { name: string; url: string; mcpUrl: string; stack: StackOptions; headers: Record<string, string> }

/** A fresh gateway (a gateway is claimed by the first person who sets it up), signed in with the account key, the password set. */
async function gatewayFor(p: Person, name: string): Promise<Gw> {
  const dataDir = mkdtempSync(join(tmpdir(), `hap-e2e-pwcheck-${name}-`));
  dirs.push(dataDir);
  const ports = { cp: nextPort++, mcp: nextPort++ };
  const o: StackOptions = {
    dataDir, ports, secret: newSecret(), asUrl: stack.asUrl,
    extraEnv: { SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_APP_ORIGIN: stack.appUrl },
  };
  await startControlPlane(pm, o, `${name}-cp`);
  await startMcpServer(pm, o, `${name}-mcp`);
  const url = `http://localhost:${ports.cp}`;
  const login = await fetch(`${url}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': p.apiKey }, body: '{}' });
  expect(login.status, await login.clone().text()).toBe(200);
  const set = await fetch(`${url}/auth/password/set`, { method: 'POST', headers: { 'content-type': 'application/json', origin: url, 'x-api-key': p.apiKey }, body: JSON.stringify({ password: PASSWORD }) });
  const body = (await set.json()) as { sessionToken?: string };
  expect(set.status, JSON.stringify(body)).toBe(200);
  const cookie = /suveren_page_session=([^;]+)/.exec(set.headers.get('set-cookie') ?? '')?.[1];
  expect(cookie, 'no page-session cookie').toBeTruthy();
  const headers = { 'content-type': 'application/json', origin: url, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': body.sessionToken! };
  return { name, url, mcpUrl: `http://localhost:${ports.mcp}`, stack: o, headers };
}

interface Res { status: number; json: any }

/** The newest version of a profile on disk (what the gateway and the Authority Server load). */
function newestProfileId(area: string): string {
  const dir = join(PROFILES_DIR, area);
  const versions = readdirSync(dir).filter((f) => f.endsWith('.profile.json')).map((f) => f.replace('.profile.json', ''));
  versions.sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  return JSON.parse(readFileSync(join(dir, `${versions.at(-1)!}.profile.json`), 'utf8')).id as string;
}

/** A request of the gateway page (page session; the body is the page's own). */
async function page(gw: Gw, method: 'GET' | 'POST', path: string, body?: unknown): Promise<Res> {
  const res = await fetch(`${gw.url}${path}`, { method, headers: gw.headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let json: any = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  return { status: res.status, json };
}
const showRes = (r: Res): string => `${r.status} ${JSON.stringify(r.json)}`;

/** The gateway's own set-up with the password check key: start (with the password), finish with an enrolment code. */
async function setUp(gw: Gw, p: Person): Promise<{ rootDid: string; keyId: string; recoveryCode: string }> {
  const start = await page(gw, 'POST', '/auth/device/setup/start', { label: 'Linux office PC', checkKey: true, password: PASSWORD });
  expect(start.status, showRes(start)).toBe(200);
  const fin = await page(gw, 'POST', '/auth/device/setup/finish', { setupId: start.json.setupId, enrolmentCode: await enrolmentCode(stack, db, p) });
  expect(fin.status, showRes(fin)).toBe(200);
  expect(fin.json.signedIn, showRes(fin)).toBe(true);
  return { rootDid: start.json.rootDid, keyId: start.json.deviceKeyId, recoveryCode: start.json.recoveryCode };
}

// ─── What the Authority Server holds (its throwaway database) ─────────────────────

async function chainEntries(userId: string): Promise<ChainEntry[]> {
  const r = await db.query(`select entry from device_chain_entries where user_id = $1 order by seq`, [userId]);
  return r.rows.map((x: { entry: ChainEntry }) => x.entry);
}
async function grantsOf(userId: string): Promise<Array<{ mandate_id: string; op: string; key_id: string; grant: MandateGrant; check: unknown; authorization_id: string }>> {
  return (await db.query(`select mandate_id, op, key_id, "grant", "check", authorization_id from mandate_grants where user_id = $1 order by stored_at`, [userId])).rows;
}
async function issuedOf(userId: string): Promise<Array<{ mandate_id: string; authorization_id: string }>> {
  return (await db.query(`select mandate_id, authorization_id from mandate_issuances where user_id = $1`, [userId])).rows;
}
async function ticketsOf(authorizationId: string): Promise<number> {
  return (await db.query(`select count(*)::int as n from receipts where authorization_id = $1`, [authorizationId])).rows[0].n as number;
}

// ─── Gives on the page (POST /api/mandate/prepare, then /sign with the plan hash, as the give page does) ──

const RECORDS_LIMITS = { read_access: 'unlimited', write_daily_max: 5, delete_access: 'none', archive_access: 'none' };
const recordsGive = (title: string) => ({
  profile: 'records', limits: RECORDS_LIMITS, scope: {}, intent: 'Keep the notes of customer calls.', mode: 'automatic', ttlSeconds: 3600, title, team: 'personal',
});
const setupGive = () => ({
  profile: 'delegation', limits: { read_access: 'unlimited', brief_daily_max: 5, mandate_daily_max: 30 },
  scope: { allowed_profiles: 'records', allowed_modes: 'review' }, intent: 'The AI prepares the mandates its work needs.',
  mode: 'review', ttlSeconds: 3600, title: 'Setup', team: 'personal',
});

/** Prepare, then sign. `password` goes in the sign request's body only, as the page sends it. */
async function give(gw: Gw, request: Record<string, unknown>, password?: string): Promise<Res> {
  const prepared = await page(gw, 'POST', '/api/mandate/prepare', request);
  expect(prepared.status, showRes(prepared)).toBe(200);
  expect(prepared.json.blocked, showRes(prepared)).toBeFalsy();
  return page(gw, 'POST', '/api/mandate/sign', { ...request, planHash: prepared.json.planHash, ...(password !== undefined ? { password } : {}) });
}

/** A give refused by the password check: nothing reaches the Authority Server's grant or mandate store. */
async function expectRefusedGive(r: Res, grantCode: string, p: Person, before: { grants: number; issued: number }): Promise<void> {
  expect(r.status, showRes(r)).toBe(422);
  expect(r.json.code, showRes(r)).toBe('grant_refused');
  expect(r.json.grantCode, showRes(r)).toBe(grantCode);
  expect(JSON.stringify(r.json), 'the answer never echoes a password').not.toContain(PASSWORD);
  expect(JSON.stringify(r.json)).not.toContain(WRONG);
  expect((await grantsOf(p.userId)).length, 'no grant stored').toBe(before.grants);
  expect((await issuedOf(p.userId)).length, 'no mandate issued').toBe(before.issued);
}

// ─── MCP (the AI's side) ──────────────────────────────────────────────────────────

async function agentOf(gw: Gw): Promise<Client> {
  const agent = new Client({ name: `pwcheck-${gw.name}`, version: '1.0.0' }, { capabilities: {} });
  await agent.connect(new SSEClientTransport(new URL(`${gw.mcpUrl}/sse`)));
  return agent;
}
async function callTool(agent: Client, name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const r = await agent.callTool({ name, arguments: args }, undefined, { timeout: 120_000 });
  const content = (r.content ?? []) as Array<{ type: string; text?: string }>;
  return { text: content.map((x) => x.text ?? '').join('\n'), isError: r.isError === true };
}

// ═══════════════════════════════════════════════════════════════════════════════════

test('1. set-up with the password check: refused without or with a wrong password; with it the genesis names a platform check key the Authority Server accepts', async () => {
  test.setTimeout(180_000);
  const p = await newPerson(stack, 'Password setup');
  const gw = await gatewayFor(p, 'pw-setup');

  // Before: no check key here, and a new one would be the password key (this computer has no Touch ID).
  const before = await page(gw, 'GET', '/auth/platform/capabilities');
  expect(before.status, showRes(before)).toBe(200);
  expect(before.json, showRes(before)).toMatchObject({ checkKey: false, checkWith: null, newCheckWith: 'password' });

  const none = await page(gw, 'POST', '/auth/device/setup/start', { label: 'Linux office PC', checkKey: true });
  expect(none.status, showRes(none)).toBe(400);
  expect(none.json.code).toBe('check_password_required');
  const wrong = await page(gw, 'POST', '/auth/device/setup/start', { label: 'Linux office PC', checkKey: true, password: WRONG });
  expect(wrong.status, showRes(wrong)).toBe(401);
  expect(wrong.json.code).toBe('wrong_password');
  expect(JSON.stringify(wrong.json)).not.toContain(WRONG);
  const status = await page(gw, 'GET', '/auth/device/status');
  expect(status.json, showRes(status)).toMatchObject({ setUp: false, setupPending: false });
  expect(await chainEntries(p.userId), 'nothing reached the Authority Server').toHaveLength(0);

  const { rootDid, keyId } = await setUp(gw, p);

  // The Authority Server stored the genesis (it checks the device's possession of its check key on the way in) and the
  // gateway signed in with it. hap-core verifies the stored chain from the root DID on, independently of both.
  const entries = await chainEntries(p.userId);
  expect(entries).toHaveLength(1);
  expect(entries[0].op).toBe('genesis');
  const check = entries[0].device?.check as CheckKey | undefined;
  expect(check?.type, JSON.stringify(entries[0].device)).toBe('platform');
  expect(entries[0].device?.key_id).toBe(keyId);
  expect(entries[0].checks.map((c) => c.by), 'the genesis carries the device\'s own check').toEqual([keyId]);
  const state = await verifyChain({ expectedRootDid: rootDid, entries });
  expect(state.devices[keyId]?.check).toEqual(check);
  const row = await db.query(`select "check" from devices where key_id = $1 and user_id = $2`, [keyId, p.userId]);
  expect(row.rows[0]?.check, 'the Authority Server lists the device with its platform check key').toEqual(check);

  const after = await page(gw, 'GET', '/auth/platform/capabilities');
  expect(after.json, showRes(after)).toMatchObject({ checkKey: false, checkWith: 'password' });
});

test('2. give a mandate with the password: refused without it and with a wrong one; with it the grant is stored and verifies, the mandate is issued, and a gated tool call gets a ticket', async () => {
  test.setTimeout(300_000);
  const p = await newPerson(stack, 'Password give');
  const gw = await gatewayFor(p, 'pw-give');
  const { rootDid, keyId } = await setUp(gw, p);
  const zero = { grants: 0, issued: 0 };

  await expectRefusedGive(await give(gw, recordsGive('Notes')), 'check_password_required', p, zero);
  await expectRefusedGive(await give(gw, recordsGive('Notes'), WRONG), 'wrong_password', p, zero);

  const ok = await give(gw, recordsGive('Notes'), PASSWORD);
  expect(ok.status, showRes(ok)).toBe(200);
  const authorizationId = ok.json.authorizationId as string;
  expect(authorizationId).toMatch(/^authz_/);

  // The Authority Server stored ONE grant, by this computer's key, with a check; that check verifies (hap-core) against the
  // platform key the chain names for this device, over exactly this grant. It issued the mandate under that authorization.
  const grants = await grantsOf(p.userId);
  expect(grants).toHaveLength(1);
  expect(grants[0]).toMatchObject({ op: 'grant', key_id: keyId, authorization_id: authorizationId });
  expect(grants[0].check, 'the grant carries the check the password released').toBeTruthy();
  const state = await verifyChain({ expectedRootDid: rootDid, entries: await chainEntries(p.userId) });
  const deviceCheck = state.devices[keyId]!.check!;
  expect(await verifyCheck(deviceCheck, await grantHash(grants[0].grant), grants[0].check)).toBe(true);
  const issued = await issuedOf(p.userId);
  expect(issued).toEqual([{ mandate_id: grants[0].mandate_id, authorization_id: authorizationId }]);
  expect(JSON.stringify(grants[0]), 'the password is in nothing the Authority Server stored').not.toContain(PASSWORD);

  // A gated write through the gateway's MCP endpoint under that mandate (automatic): the ticket is requested pre-flight and
  // the connector writes. The connector's own database is the oracle.
  const mcp = new GatewayClient(gw.mcpUrl, gw.stack.secret);
  await mcp.addIntegration(RECORDS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]);
  await mcp.waitForIntegration('records');
  const agent = await agentOf(gw);
  try {
    await until('the Records mandate is live for the AI', async () => (/records@/.test((await callTool(agent, 'list-authorizations', {})).text) ? true : undefined), 90_000);
    expect(await ticketsOf(authorizationId)).toBe(0);
    const write = await callTool(agent, 'records__create_record', { title: 'Call notes, password give', content: 'Call back on Monday.', type: 'note' });
    expect(write.isError, write.text).toBe(false);
    expect(await recordTitles(gw.stack.dataDir)).toContain('Call notes, password give');
    expect(await ticketsOf(authorizationId), 'one ticket issued by the Authority Server for that write').toBe(1);
  } finally {
    await agent.close().catch(() => undefined);
  }
});

test('3. the same mandate asked for through MCP is never granted without the page step (no grant, no mandate)', async () => {
  test.setTimeout(300_000);
  const p = await newPerson(stack, 'Password MCP');
  const gw = await gatewayFor(p, 'pw-mcp');
  await setUp(gw, p);
  // The Setup mandate the AI needs, given on the page with the password (the positive control: this gateway CAN give).
  const setup = await give(gw, setupGive(), PASSWORD);
  expect(setup.status, showRes(setup)).toBe(200);
  const baseline = { grants: (await grantsOf(p.userId)).length, issued: (await issuedOf(p.userId)).length };
  expect(baseline).toEqual({ grants: 1, issued: 1 });

  const agent = await agentOf(gw);
  try {
    await until('the Setup mandate is live for the AI', async () => (/delegation@/.test((await callTool(agent, 'list-authorizations', {})).text) ? true : undefined), 90_000);
    const args = { profile: 'records', limits: RECORDS_LIMITS, intent: 'Keep the notes of customer calls.', mode: 'review', duration_hours: 24, title: 'Notes' };

    // a) As the AI asks: a proposal for the person, nothing granted.
    const asked = await callTool(agent, 'setup__create_mandate', args);
    const proposalId = /Proposal ID: (\S+?)\./.exec(asked.text)?.[1];
    expect(proposalId, asked.text).toBeTruthy();
    // b) An AI that knows the password puts it among the arguments: still nothing granted (refused or a proposal).
    const withPassword = await callTool(agent, 'setup__create_mandate', { ...args, title: 'Notes 2', password: PASSWORD });
    expect(withPassword.text, 'the tool answer never echoes the password').not.toContain(PASSWORD);
    // c) The MCP server's own route into the control plane, with the password inside the request: refused, the give is the page's.
    const internal = await fetch(`${gw.url}/internal/mandate`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-internal-secret': gw.stack.secret },
      body: JSON.stringify({ request: { ...recordsGive('Notes 3'), password: PASSWORD } }),
    });
    const internalBody = await internal.json().catch(() => ({})) as { code?: string };
    expect(internal.status, JSON.stringify(internalBody)).toBe(403);
    expect(internalBody.code).toBe('give_on_page');
    // d) The person approves the AI's proposal at the Authority Server (not on the page). Whether the Authority Server takes
    //    the approval or refuses it for an account with a chain, the gateway must not grant the mandate.
    const resolved = await http(stack.asUrl, 'POST', `/api/proposals/${encodeURIComponent(proposalId!)}/resolve`, { apiKey: p.apiKey, body: { action: 'commit', domain: 'owner' } });
    test.info().annotations.push({ type: 'as-resolve', description: show(resolved) });
    // Give the gateway time to act on it (it executes approved proposals by itself), then look.
    const deadline = Date.now() + 30_000;
    while (Date.now() < deadline) {
      const r = await callTool(agent, 'check-pending-commitments', { proposal_id: proposalId });
      if (!/pending|awaiting/i.test(r.text)) break;
      await new Promise((res) => setTimeout(res, 2_000));
    }
    await new Promise((res) => setTimeout(res, 5_000));

    expect((await grantsOf(p.userId)).length, 'no grant beyond the Setup mandate').toBe(baseline.grants);
    expect((await issuedOf(p.userId)).length, 'no mandate beyond the Setup mandate').toBe(baseline.issued);
    expect((await callTool(agent, 'list-authorizations', {})).text, 'no Records mandate is live for the AI').not.toMatch(/records@/);
  } finally {
    await agent.close().catch(() => undefined);
  }
});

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

test('4. add a phone from the Linux gateway: the tap is refused without the password and with a wrong one (the pairing waits at the codes), and goes through with it', async ({ browser }) => {
  test.setTimeout(240_000);
  const p = await newPerson(stack, 'Password pairing');
  const gw = await gatewayFor(p, 'pw-pair');
  const { rootDid, keyId } = await setUp(gw, p);

  // The gateway (admitter) shows its QR; the real phone app scans it and joins.
  const started = await page(gw, 'POST', '/auth/device/pairing/admit/start');
  expect(started.status, showRes(started)).toBe(200);
  expect(started.json.view).toMatchObject({ flow: 'admit', step: 'qr' });
  const phone = await phonePage(browser);
  try {
    await phone.page.goto(stack.appUrl);
    await expect(phone.page.getByRole('heading', { name: 'Add this phone to your account' })).toBeVisible({ timeout: 20_000 });
    await phone.page.evaluate((m) => { (window as unknown as { __qr: boolean[][] }).__qr = m; }, qrMatrix(started.json.view.qr as string));
    await phone.page.getByRole('button', { name: 'Scan the code' }).click();
    await phone.page.getByRole('button', { name: 'Add this phone to it' }).click({ timeout: 20_000 });
    await phone.page.locator('#join-name').fill('My phone');
    await phone.page.getByRole('button', { name: 'Continue' }).click();

    // The gateway reaches the codes; the phone shows the right one.
    const choose = await until('the gateway offers the codes', async () => {
      const s = await page(gw, 'GET', '/auth/device/pairing/status');
      return s.json?.view?.step === 'choose' ? s.json.view as { codes: string[] } : undefined;
    }, 60_000, 500);
    const code = (await phone.page.getByTestId('compare-code').textContent({ timeout: 20_000 }))?.trim() ?? '';
    expect(choose.codes, `the phone's code ${code} is among the gateway's`).toContain(code);

    const none = await page(gw, 'POST', '/auth/device/pairing/admit/choose', { code });
    expect(none.status, showRes(none)).toBe(400);
    expect(none.json.code).toBe('check_password_required');
    expect((await page(gw, 'GET', '/auth/device/pairing/status')).json.view.step, 'the pairing waits at the codes').toBe('choose');
    const wrong = await page(gw, 'POST', '/auth/device/pairing/admit/choose', { code, password: WRONG });
    expect(wrong.status, showRes(wrong)).toBe(401);
    expect(wrong.json.code).toBe('wrong_password');
    expect((await page(gw, 'GET', '/auth/device/pairing/status')).json.view.step, 'the pairing waits at the codes').toBe('choose');
    expect(await chainEntries(p.userId), 'the phone is not added').toHaveLength(1);

    const ok = await page(gw, 'POST', '/auth/device/pairing/admit/choose', { code, password: PASSWORD });
    expect(ok.status, showRes(ok)).toBe(200);
    expect(ok.json.view, showRes(ok)).toMatchObject({ flow: 'admit', step: 'done' });
    await expect(phone.page.getByText('It is now one of your devices.')).toBeVisible({ timeout: 30_000 });

    // The add entry carries the gateway's password check (verified by hap-core against the genesis key) and the phone's passkey.
    const entries = await chainEntries(p.userId);
    expect(entries).toHaveLength(2);
    expect(entries[1].op).toBe('add');
    expect(entries[1].device?.kind).toBe('approve-app');
    expect(entries[1].checks.map((c) => c.by)).toContain(keyId);
    const state = await verifyChain({ expectedRootDid: rootDid, entries });
    expect(Object.keys(state.devices)).toHaveLength(2);
  } finally {
    await phone.close();
  }
});

test('5. in the browser: the give page asks for the password where Touch ID would ask; a wrong one keeps the step, the right one gives the mandate', async ({ page: browserPage }, info) => {
  test.setTimeout(240_000);
  const shot = async (name: string) => {
    const path = info.outputPath(`${name}.png`);
    await browserPage.screenshot({ path, fullPage: true });
    await info.attach(name, { path, contentType: 'image/png' });
  };
  const p = await newPerson(stack, 'Password page');
  const gw = await gatewayFor(p, 'pw-page');
  await setUp(gw, p);

  await browserPage.goto(gw.url);
  await browserPage.locator('#unlock-password').fill(PASSWORD);
  await browserPage.locator('#unlock-password').press('Enter');
  await expect(browserPage.locator('.page-title').first()).toBeVisible({ timeout: 30_000 });

  // The give page with the wizard's hand-over (the wizard itself is covered by the default browser suite), by an in-app
  // navigation: a reload would lock the page again.
  const groups = await page(gw, 'GET', '/api/groups');
  const personal = ((groups.json?.groups ?? []) as Array<{ id: string; name?: string; isPersonal?: boolean }>).find((g) => g.isPersonal);
  expect(personal, showRes(groups)).toBeTruthy();
  const profileId = newestProfileId('records');
  await browserPage.evaluate(({ auth, gate }) => {
    sessionStorage.setItem('agentAuth', JSON.stringify(auth));
    sessionStorage.setItem('agentGate', JSON.stringify(gate));
  }, {
    auth: { profileId, groupId: personal!.id, groupName: personal!.name ?? null, domain: 'owner', isPersonal: true },
    gate: { bounds: { profile: profileId, ...RECORDS_LIMITS }, context: {}, gateContent: { intent: 'Keep the notes of customer calls.' }, ttlConfig: { max: 86400 } },
  });
  await browserPage.evaluate(() => { window.history.pushState({}, '', '/mandates/new/sign'); window.dispatchEvent(new PopStateEvent('popstate')); });
  await browserPage.waitForURL((u) => u.toString().includes('/mandates/new/sign'), { timeout: 10_000 });
  await typeTitle(browserPage, 'Notes');
  if (await browserPage.getByTestId('duration-needed').isVisible().catch(() => false)) await browserPage.locator('button', { hasText: /^24 hours$/ }).click();

  // Where a Touch ID computer is asked for a touch: a password field and the give button; no touch, no phone.
  const footer = browserPage.getByTestId('give-password');
  const field = browserPage.locator('#give-password');
  const button = browserPage.getByTestId('give-password-button');
  await expect(footer).toBeVisible({ timeout: 30_000 });
  await expect(field).toHaveAttribute('type', 'password');
  await expect(browserPage.getByTestId('give-touch-button')).toHaveCount(0);
  await expect(browserPage.getByTestId('give-touch-note')).toHaveCount(0);
  await expect(browserPage.getByTestId('give-phone-send')).toHaveCount(0);
  await expect(button, 'nothing to give before a password is typed').toBeDisabled();
  // The button names the duration that will be signed (owner decision 2026-12-30).
  await expect(button).toHaveText('Give for 24 hours', { timeout: 30_000 });
  await shot('p1-give-password');

  // A wrong password: the step stays (the field again, empty), a refusal is shown, nothing is granted.
  await field.fill(WRONG);
  await expect(button).toBeEnabled({ timeout: 30_000 });
  await button.click();
  await expect(browserPage.locator('.error-message, [data-testid="give-password-error"]').first()).toBeVisible({ timeout: 30_000 });
  await expect(footer).toBeVisible();
  await expect(field, 'the field is cleared after a try').toHaveValue('');
  await expect(browserPage.getByTestId('give-done')).toHaveCount(0);
  expect(await grantsOf(p.userId)).toHaveLength(0);
  expect(await issuedOf(p.userId)).toHaveLength(0);
  await shot('p2-wrong-password');

  // The right one: the shared result ("Signed"), and the Authority Server issued the mandate.
  await field.fill(PASSWORD);
  await button.click();
  await expect(browserPage.getByTestId('give-done')).toBeVisible({ timeout: 60_000 });
  await expect(browserPage.getByTestId('give-done').getByText('Signed')).toBeVisible();
  await shot('p3-given');
  expect(await grantsOf(p.userId)).toHaveLength(1);
  expect(await issuedOf(p.userId)).toHaveLength(1);
});

test('6. the limiter: after the free wrong attempts even the right password is refused (too_many_attempts) until the wait is over', async () => {
  test.setTimeout(240_000);
  const p = await newPerson(stack, 'Password limiter');
  const gw = await gatewayFor(p, 'pw-limit');
  await setUp(gw, p);
  const zero = { grants: 0, issued: 0 };

  // The gateway's one password limiter allows five wrong passwords in a row (lib/unlock-limiter.ts FREE_ATTEMPTS).
  for (let i = 0; i < 5; i++) await expectRefusedGive(await give(gw, recordsGive('Notes'), `${WRONG} ${i}`), 'wrong_password', p, zero);
  const blocked = await give(gw, recordsGive('Notes'), PASSWORD);
  await expectRefusedGive(blocked, 'too_many_attempts', p, zero);
  const wait = blocked.json.retryAfterSeconds as number;
  expect(typeof wait, showRes(blocked)).toBe('number');
  expect(wait).toBeGreaterThan(0);
  expect(wait, 'the first wait is short (30 s)').toBeLessThanOrEqual(60);
  // After the wait the right password gives the mandate: the refusal was the limiter, not a broken give.
  await new Promise((r) => setTimeout(r, (wait + 2) * 1000));
  const ok = await give(gw, recordsGive('Notes'), PASSWORD);
  expect(ok.status, showRes(ok)).toBe(200);
  expect(await issuedOf(p.userId)).toHaveLength(1);
});

/**
 * Approving an action on the gateway page needs this computer's check (owner decision 2026-12-17, B3 option 1): Touch ID on a Mac
 * with it, the unlock password typed again on a computer whose check key is the password; a computer with nothing to confirm with
 * sends the person to the phone. Reject and "Ask for changes" stay one click. The rule is held by the gateway's control plane, not
 * by the page: anything that can click in the page or call the page's API on this computer (a script, an AI driving the browser, a
 * local process holding the page session) must not be able to approve alone.
 *
 * Against the REAL stack of the phone suite: the Authority Server (device keys on), gateways of their own (control plane + MCP
 * server built from the checkout, switch on, their own data folders), the records connector (its own database is the oracle for
 * "the action ran"), the AI as an MCP client of the gateway.
 *
 * Which check key a computer gets is the gateway's rule (platform-checks.ts): the password check key where there is no Touch ID
 * (the Linux CI), the Touch ID key of the unlock helper's DEBUG build where HAP_E2E_HELPER_APP names it (software backend: it
 * "touches" without a prompt, as touch-id.spec.ts). "Nobody touched" is the same build started with SUVEREN_HELPER_NO_PROMPT=1:
 * every touch fails with interaction_required, which is what a script meets when no person is at the sensor.
 *
 * Cases
 *   1. Through the page's API, by the two-step contract (check, then approve with the proof it gave; see askCheck below):
 *      - no check (no password typed / nobody touches): no proof; approve, resolve-commit and the Authority Server route
 *        through the gateway are all refused (check_required on the gateway's own routes); the proposal still waits, no
 *        decision is on file, no ticket, nothing written
 *      - a wrong unlock password (password computers): no proof (wrong_password), nothing changed
 *      - a proof from before a restart, a proof for another proposal (refused, and burned for its own), a proof older than
 *        60 s: refused (403), nothing changed
 *      - a fresh proof: approved, written once, exactly one ticket; the same proof again: refused, still one ticket; the
 *        Authority Server's stored decision never holds the proof
 *      - Reject and Ask for changes without any check: they go through and nothing runs
 *      - GET /device-decision/approve-way names how this computer approves
 *   2. On the page in a real browser: the card shows how it is approved (the Touch ID button, or the password field); a wrong
 *      password keeps it waiting; with the check it is approved once (one ticket). The page's own approving request, replayed by
 *      a script for a second proposal without the secret, is refused.
 *   3. A computer with nothing set up to confirm with (no check key) and a paired phone: approve-way says `phone`, the check is
 *      refused (no_check_key), the page cannot approve through the API or the card (not even with the unlock password); the phone approves and the action runs once with one ticket.
 *   4. Device keys off: the page's approve is a click as before (documents that nothing changes there).
 *   5. Device keys on, but this person never set them up (no device chain, the default browser suite's gateways): still a click
 *      (owner decision 2026-12-17, (a): the refusal applies only where a device chain exists; such an account can approve at
 *      the Authority Server with its account key anyway).
 *
 * Assertions are on statuses, the contract's codes (check_required, check_invalid, no_check_key, check_password_required,
 * wrong_password) and stored state; the button words are DRAFT (temp/b3-approve-mockup.html) and only "Touch ID" in the button
 * is asserted. The 60-second limit is tested by waiting 62 s (no clock seam reaches the gateway's in-memory proof store).
 *
 * Seams (the same as the other gateway journeys of this suite): the account-key sign-in and set-up run through the gateway's API;
 * the enrolment code comes from a dashboard session row; in case 3 the phone is played by the test (its device key, reading key and
 * passkey, as gateway-give-on-phone.spec.ts): it joins the chain by a root-signed `add` written into the throwaway database, grants
 * the mandate, and signs its approval with hap-core over the proposal's fingerprint (it does not open the content: the phone app's
 * own screens are phone-approve-action.spec.ts).
 *
 * Not covered: a real finger on a real sensor (no CI machine has one); Windows Hello in place of the password; a team approver's
 * `approve` route on a team proposal (the person's own queue is decided with `resolve`; `approve` is sent too, and must not be a
 * way around); the state "nothing set up and no phone" (no mandate can be given there, so no action waits).
 */
import { test, expect, type Page, type Request as PwRequest } from '@playwright/test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import type pg from 'pg';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildDecision, buildEntry, buildGrant, entryHash, objectHash, rootKeyFromRecoveryCode, signEntry, signObject, verifyChain, type ChainEntry } from '@humanagencyp/hap-core/device-keys';
import { decryptProposalContent, type MandatePayload } from '@humanagencyp/hap-core';
import { ProcessManager } from '../../src/helpers/process-manager';
import { GW_DIR, RECORDS_INTEGRATION, RECORDS_PROFILE_ID, grantRecordsMandate, newSecret, recordTitles, startControlPlane, startMcpServer, type StackOptions } from '../../src/helpers/gateway-stack';
import { GatewayClient } from '../../src/helpers/gateway-client';
import { SPClient } from '../../src/helpers/sp-client';
import { e2ePort } from '../../src/helpers/ports';
import { grantMembersOf } from '../../src/helpers/mandate-grant';
import { newPhone, assertion, phoneSigninBody, type Phone } from '../../src/helpers/phone-passkey';
import { newReadKey } from '../../src/helpers/device-chain';
import { b64uEncode, connectDb, enrolmentCode, http, newPerson, nowSec, show, stackFromEnv, until, type PhoneStack, type Person } from '../../src/helpers/phone-app';

const helper = process.env.HAP_E2E_HELPER_APP;
const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
const HAS_PASSWORD_CHECK = existsSync(join(GW_DIR, 'apps', 'control-plane', 'src', 'lib', 'password-check.ts'));
const NO_TOUCH_ID_HERE = process.platform !== 'darwin' || process.arch !== 'arm64';
/** How this computer's check is given: Touch ID (debug helper), the unlock password (no Touch ID here), or neither can run here. */
const MODE: 'touch' | 'password' | null = helper ? 'touch' : HAS_PASSWORD_CHECK && NO_TOUCH_ID_HERE ? 'password' : null;
const NO_MODE = 'a check key is needed: the password check key (a computer without Touch ID: Linux CI) or the debug unlock helper (HAP_E2E_HELPER_APP)';

test.skip(!!unavailable, `chain gateway not available: ${unavailable}`);
test.skip(({ browserName }) => browserName !== 'chromium', 'the gateway page is the same in every browser');
// The gateway page refuses sign-in and approvals in a browser that says it is automated.
test.use({ launchOptions: { args: ['--disable-blink-features=AutomationControlled'] } });
test.describe.configure({ mode: 'serial' });

const PASSWORD = 'correct horse battery staple 42';
const WRONG = 'not the unlock password 42';
// Outside the machine's lanes and the other phone-suite gateways (19680/81, 19940-46, 19950+, 19970+).
const BASE_PORT = e2ePort(19690);

let stack: PhoneStack;
let db: pg.Client;
const pm = new ProcessManager();
const dirs: string[] = [];
let nextPort = BASE_PORT;

test.beforeAll(async () => {
  if (unavailable) return;
  stack = stackFromEnv();
  db = await connectDb(stack);
});
test.afterAll(async () => {
  await db?.end().catch(() => undefined);
  await pm.killAll();
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

// ─── A gateway of its own ─────────────────────────────────────────────────────────

interface Res { status: number; json: any }
interface Gw {
  name: string; url: string; mcpUrl: string; stack: StackOptions; headers: Record<string, string>;
  /** The environment the control plane was started with, without the "nobody touches" switch. */
  baseEnv: Record<string, string>;
}
const showRes = (r: Res): string => `${r.status} ${JSON.stringify(r.json)}`;

function pageHeadersFrom(url: string, setCookie: string | null, token: string | undefined): Record<string, string> {
  const cookie = /suveren_page_session=([^;]+)/.exec(setCookie ?? '')?.[1];
  expect(cookie, 'no page-session cookie').toBeTruthy();
  expect(token, 'no page-session token').toBeTruthy();
  return { 'content-type': 'application/json', origin: url, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': token! };
}

/** A fresh gateway (a gateway is claimed by the first person who sets it up), signed in with the account key, the password set. */
async function newGateway(p: Person, name: string, o: { deviceKeys: boolean; helper: boolean; accountKeyOnly?: boolean }): Promise<Gw> {
  const dataDir = mkdtempSync(join(tmpdir(), `hap-e2e-approve-check-${name}-`));
  dirs.push(dataDir);
  const ports = { cp: nextPort++, mcp: nextPort++ };
  const baseEnv: Record<string, string> = {
    SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_APP_ORIGIN: stack.appUrl,
    ...(o.deviceKeys ? { SUVEREN_DEVICE_KEYS: 'on' } : {}),
    ...(o.helper && helper ? { SUVEREN_HELPER_APP: helper, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' } : {}),
  };
  const so: StackOptions = { dataDir, ports, secret: newSecret(), asUrl: stack.asUrl, extraEnv: baseEnv };
  await startControlPlane(pm, so, `${name}-cp`);
  await startMcpServer(pm, so, `${name}-mcp`);
  const url = `http://localhost:${ports.cp}`;
  const login = await fetch(`${url}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': p.apiKey }, body: '{}' });
  expect(login.status, await login.clone().text()).toBe(200);
  // Device keys off: there is no unlock password and no page session (none of those routes is mounted); the page sends the
  // account key, as the last release before device keys did. `accountKeyOnly`: switch on, but the person never set up device
  // keys (the default browser suite's gateways): the page sends the account key too.
  if (!o.deviceKeys || o.accountKeyOnly) return { name, url, mcpUrl: `http://localhost:${ports.mcp}`, stack: so, headers: { 'content-type': 'application/json', origin: url, 'x-api-key': p.apiKey }, baseEnv };
  const set = await fetch(`${url}/auth/password/set`, { method: 'POST', headers: { 'content-type': 'application/json', origin: url, 'x-api-key': p.apiKey }, body: JSON.stringify({ password: PASSWORD }) });
  const body = (await set.json()) as { sessionToken?: string };
  expect(set.status, JSON.stringify(body)).toBe(200);
  return { name, url, mcpUrl: `http://localhost:${ports.mcp}`, stack: so, headers: pageHeadersFrom(url, set.headers.get('set-cookie'), body.sessionToken), baseEnv };
}

/**
 * Start the control plane again on the same data folder (the MCP server keeps running), with or without "nobody touches"
 * (SUVEREN_HELPER_NO_PROMPT=1: the helper fails every touch). The vault opens with the unlock password; the device key signs in.
 */
async function restartControlPlane(gw: Gw, o: { nobodyTouches: boolean }): Promise<void> {
  await pm.stopProcess(`${gw.name}-cp`, { confirmDownUrl: `${gw.url}/health` });
  gw.stack = { ...gw.stack, extraEnv: { ...gw.baseEnv, ...(o.nobodyTouches ? { SUVEREN_HELPER_NO_PROMPT: '1' } : {}) } };
  await startControlPlane(pm, gw.stack, `${gw.name}-cp`);
  const u = await fetch(`${gw.url}/auth/unlock`, { method: 'POST', headers: { 'content-type': 'application/json', origin: gw.url }, body: JSON.stringify({ password: PASSWORD }) });
  const body = (await u.json().catch(() => ({}))) as { sessionToken?: string };
  expect(u.status, JSON.stringify(body)).toBe(200);
  gw.headers = pageHeadersFrom(gw.url, u.headers.get('set-cookie'), body.sessionToken);
  await until('the device key signed this computer in again', async () => ((await call(gw, 'GET', '/auth/device/status')).json?.signedIn === true ? true : undefined), 60_000, 500);
}

/** A request of the gateway page (page session; the body is the page's own). */
async function call(gw: Gw, method: 'GET' | 'POST', path: string, body?: unknown): Promise<Res> {
  const res = await fetch(`${gw.url}${path}`, { method, headers: gw.headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let json: any = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text.slice(0, 500) }; }
  return { status: res.status, json };
}

/** The password goes in the body where the check key is the password; a Touch ID computer needs none. */
const withCheck = <T extends object>(body: T): T & { password?: string } => (MODE === 'password' ? { ...body, password: PASSWORD } : body);

/** The gateway's own set-up; `checkKey` makes this computer's check key (Touch ID or the password key). */
async function setUp(gw: Gw, p: Person, checkKey: boolean): Promise<{ recoveryCode: string; rootDid: string }> {
  const start = await call(gw, 'POST', '/auth/device/setup/start', checkKey ? withCheck({ label: 'Office computer', checkKey: true }) : { label: 'Office computer', checkKey: false });
  expect(start.status, showRes(start)).toBe(200);
  const fin = await call(gw, 'POST', '/auth/device/setup/finish', { setupId: start.json.setupId, enrolmentCode: await enrolmentCode(stack, db, p) });
  expect(fin.status, showRes(fin)).toBe(200);
  expect(fin.json.signedIn, showRes(fin)).toBe(true);
  const caps = await call(gw, 'GET', '/auth/platform/capabilities');
  if (checkKey) expect(caps.json?.checkKey === true || caps.json?.checkWith === 'password', `a check key was made: ${showRes(caps)}`).toBe(true);
  else expect(caps.json?.checkKey === true || !!caps.json?.checkWith, `no check key here: ${showRes(caps)}`).toBe(false);
  return { recoveryCode: start.json.recoveryCode, rootDid: start.json.rootDid };
}

const RECORDS_REQUEST = {
  profile: 'records', limits: { read_access: 'unlimited', write_daily_max: 20, delete_access: 'none', archive_access: 'none' }, scope: {},
  intent: 'Keep the notes of customer calls.', mode: 'review', ttlSeconds: 3600, title: 'Notes (every write waits)', team: 'personal',
};

/** The Records mandate in REVIEW mode (every write waits for the person): prepare, then sign, as the give page does. */
async function giveRecordsMandate(gw: Gw, opts: { check: boolean }): Promise<string> {
  const prepared = await call(gw, 'POST', '/api/mandate/prepare', RECORDS_REQUEST);
  expect(prepared.status, showRes(prepared)).toBe(200);
  expect(prepared.json.blocked, showRes(prepared)).toBeFalsy();
  const req = { ...RECORDS_REQUEST, planHash: prepared.json.planHash };
  const signed = await call(gw, 'POST', '/api/mandate/sign', opts.check ? withCheck(req) : req);
  expect(signed.status, showRes(signed)).toBe(200);
  return signed.json.authorizationId as string;
}

// ─── The AI ───────────────────────────────────────────────────────────────────────

async function agentOf(gw: Gw): Promise<Client> {
  const mcp = new GatewayClient(gw.mcpUrl, gw.stack.secret);
  await mcp.addIntegration(RECORDS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]);
  await mcp.waitForIntegration('records');
  const agent = new Client({ name: `approve-check-${gw.name}`, version: '1.0.0' }, { capabilities: {} });
  await agent.connect(new SSEClientTransport(new URL(`${gw.mcpUrl}/sse`)));
  await until('the Records mandate is live for the AI', async () => (/records@/.test((await callTool(agent, 'list-authorizations', {})).text) ? true : undefined), 90_000, 1_000);
  return agent;
}
async function callTool(agent: Client, name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const r = await agent.callTool({ name, arguments: args }, undefined, { timeout: 120_000 });
  const content = (r.content ?? []) as Array<{ type: string; text?: string }>;
  return { text: content.map((x) => x.text ?? '').join('\n'), isError: r.isError === true };
}
/** The AI writes a note; in review mode it waits for the person. Returns the proposal id. */
async function aiWrites(agent: Client, title: string): Promise<string> {
  const wrote = await callTool(agent, 'records__create_record', { title, content: 'Call back on Monday.', type: 'note' });
  expect(wrote.isError, wrote.text).toBe(false);
  const id = /Proposal ID: (\S+?)\./.exec(wrote.text)?.[1];
  expect(id, wrote.text).toBeTruthy();
  return id!;
}

// ─── What the Authority Server and the connector hold ────────────────────────────

async function asProposal(p: Person, id: string): Promise<{ status: string; contentHash: string }> {
  const r = await http(stack.asUrl, 'GET', `/api/proposals/${encodeURIComponent(id)}`, { apiKey: p.apiKey });
  expect(r.status, show(r)).toBe(200);
  return { status: r.json.proposal.status as string, contentHash: r.json.proposal.contentHash as string };
}
async function ticketsOf(authorizationId: string): Promise<number> {
  return (await db.query(`select count(*)::int as n from receipts where authorization_id = $1`, [authorizationId])).rows[0].n as number;
}
async function decisionsOn(proposalId: string): Promise<Array<{ key_id: string; decision: { decision: string } }>> {
  return (await db.query(`select key_id, decision from proposal_decisions where proposal_id = $1`, [proposalId])).rows;
}

/** Nothing happened to a waiting proposal: it waits, no decision is on file, no ticket, the note does not exist. */
async function expectUntouched(gw: Gw, p: Person, id: string, title: string, authorizationId: string, tickets: number, why: string): Promise<void> {
  // The gateway executes approved proposals by itself; give it the time it would need before looking.
  await new Promise((r) => setTimeout(r, 4_000));
  expect((await asProposal(p, id)).status, `${why}: the proposal still waits`).toBe('pending');
  expect(await decisionsOn(id), `${why}: no decision on file`).toHaveLength(0);
  expect(await ticketsOf(authorizationId), `${why}: no ticket`).toBe(tickets);
  expect(await recordTitles(gw.stack.dataDir), `${why}: nothing written`).not.toContain(title);
}

/** Approved and ran once: written exactly once, exactly one more ticket. */
async function expectRanOnce(gw: Gw, title: string, authorizationId: string, ticketsBefore: number): Promise<void> {
  await until(`"${title}" is written`, async () => ((await recordTitles(gw.stack.dataDir)).includes(title) ? true : undefined), 90_000, 1_000);
  await new Promise((r) => setTimeout(r, 6_000));
  expect((await recordTitles(gw.stack.dataDir)).filter((t) => t === title), 'written exactly once').toHaveLength(1);
  expect(await ticketsOf(authorizationId), 'exactly one ticket from the Authority Server').toBe(ticketsBefore + 1);
}

/** The bodies the page sends today for the person's own queue (sp-client.ts resolveProposal / approveProposal). */
const commitBody = (contentHash: string) => ({ action: 'commit', domain: 'owner', content_hash: contentHash, proposalContentHash: contentHash });
const approveBody = (contentHash: string) => ({ content_hash: contentHash, proposalContentHash: contentHash });

/** Every way the page's API can be asked to approve, without the person's check. Each must be refused. */
async function tryApproveWithoutCheck(gw: Gw, p: Person, id: string, extra: Record<string, unknown> = {}): Promise<Res[]> {
  const { contentHash } = await asProposal(p, id);
  const e = encodeURIComponent(id);
  const tries = [
    await call(gw, 'POST', `/device-decision/${e}/resolve`, { ...commitBody(contentHash), ...extra }),
    await call(gw, 'POST', `/device-decision/${e}/approve`, { ...approveBody(contentHash), ...extra }),
    // The Authority Server's own route through the gateway's proxy (the path the page takes with device keys off).
    await call(gw, 'POST', `/api/proposals/${e}/resolve`, { ...commitBody(contentHash), ...extra }),
    await call(gw, 'POST', `/api/proposals/${e}/approve`, { ...approveBody(contentHash), ...extra }),
  ];
  for (const r of tries) {
    expect(r.status >= 400 && r.status < 500, `refused with a 4xx, never approved or a server error: ${showRes(r)}`).toBe(true);
    expect(JSON.stringify(r.json), 'an answer never echoes a password').not.toContain(PASSWORD);
  }
  // The gateway's own routes: no proof, no approval (a password in the approve body is no proof either).
  for (const r of tries.slice(0, 2)) {
    expect(r.status, showRes(r)).toBe(403);
    expect(r.json?.code, showRes(r)).toBe('check_required');
  }
  return tries;
}

/**
 * The gateway's two-step approve (B3 wire contract, the builder's report 2026-12-17):
 *   1. POST /device-decision/:id/check { content_hash, password? | withPlatform: true } -> 200 { ok, checkProof, expiresIn: 60 }
 *      (Touch ID: the gateway asks the helper during this call; the password check key: the password typed for THIS check)
 *   2. POST /device-decision/:id/resolve { action: 'commit', ..., checkProof } (or /approve)
 * The proof is opaque, single use (spent even on a refusal), 60 s, bound to the proposal and its fingerprint, held in memory
 * (gone after a lock or a restart) and never sent to the Authority Server.
 */
async function askCheck(gw: Gw, p: Person, id: string, secret: { password?: string } = MODE === 'password' ? { password: PASSWORD } : {}): Promise<Res> {
  const { contentHash } = await asProposal(p, id);
  return call(gw, 'POST', `/device-decision/${encodeURIComponent(id)}/check`, { content_hash: contentHash, ...secret });
}
async function proofFor(gw: Gw, p: Person, id: string): Promise<string> {
  const r = await askCheck(gw, p, id);
  expect(r.status, `the check is given: ${showRes(r)}`).toBe(200);
  expect(typeof r.json?.checkProof === 'string' && r.json.checkProof.length > 0, showRes(r)).toBe(true);
  expect(JSON.stringify(r.json), 'the answer never echoes a password').not.toContain(PASSWORD);
  return r.json.checkProof as string;
}
async function commitWithProof(gw: Gw, p: Person, id: string, checkProof: string): Promise<Res> {
  const { contentHash } = await asProposal(p, id);
  return call(gw, 'POST', `/device-decision/${encodeURIComponent(id)}/resolve`, { ...commitBody(contentHash), checkProof });
}
/** A check that gives no proof: a 4xx with the code, and no `checkProof` in the answer. */
function expectNoProof(r: Res, code?: string): void {
  expect(r.status >= 400 && r.status < 500, `no proof: ${showRes(r)}`).toBe(true);
  expect(r.json?.checkProof, showRes(r)).toBeUndefined();
  if (code) expect(r.json?.code, showRes(r)).toBe(code);
}
/** An approve with a proof that must not count (spent, for another proposal, too old, from before a restart): 403. */
function expectProofRefused(r: Res, why: string): void {
  expect(r.status, `${why}: ${showRes(r)}`).toBe(403);
  expect(['check_invalid', 'check_required'], `${why}: ${showRes(r)}`).toContain(r.json?.code);
}

// ─── The page in a browser ───────────────────────────────────────────────────────

async function goInPage(page: Page, path: string): Promise<void> {
  await page.evaluate((to) => { window.history.pushState({}, '', to); window.dispatchEvent(new PopStateEvent('popstate')); }, path);
}
async function openPage(page: Page, gw: Gw): Promise<void> {
  await page.goto(gw.url);
  await page.locator('#unlock-password').fill(PASSWORD);
  await page.locator('#unlock-password').press('Enter');
  await expect(page.locator('.page-title').first()).toBeVisible({ timeout: 30_000 });
}
/** The card of one proposal, opened from the approvals list (the panel may slide over the list; the hidden copy is skipped). */
async function openCard(page: Page, id: string) {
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
}

interface Captured { method: string; path: string; body: Record<string, unknown> | null }
/** Every POST the page sends to its gateway that names the proposal (in the path or the body): what a script could copy. */
function captureFor(page: Page, gw: Gw, id: string): Captured[] {
  const out: Captured[] = [];
  page.on('request', (r: PwRequest) => {
    if (r.method() !== 'POST' || !r.url().startsWith(gw.url)) return;
    const data = r.postData() ?? '';
    const path = new URL(r.url()).pathname;
    if (!path.includes(id) && !data.includes(id)) return;
    let body: Record<string, unknown> | null = null;
    try { body = data ? JSON.parse(data) as Record<string, unknown> : null; } catch { body = null; }
    out.push({ method: r.method(), path, body });
  });
  return out;
}
/** A captured request made for proposal `from`, re-aimed at proposal `to`, with the person's typed secret removed. */
function reaimed(c: Captured, from: string, to: string): { path: string; body: Record<string, unknown> | null } {
  const swap = (s: string) => s.split(from).join(to).split(encodeURIComponent(from)).join(encodeURIComponent(to));
  const body = c.body ? JSON.parse(swap(JSON.stringify(c.body))) as Record<string, unknown> : null;
  if (body) delete body.password;
  return { path: swap(c.path), body };
}

// ─── The phone, played by the test (as gateway-give-on-phone.spec.ts) ────────────

async function chainEntries(userId: string): Promise<ChainEntry[]> {
  return (await db.query(`select entry from device_chain_entries where user_id = $1 order by seq`, [userId])).rows.map((x: { entry: ChainEntry }) => x.entry);
}
/** The phone joins by a root-signed `add` (seam): root, the phone's own signature, its passkey check over the entry. */
async function admitPhone(p: Person, recoveryCode: string, phone: Phone): Promise<void> {
  const root = await rootKeyFromRecoveryCode(recoveryCode);
  const entries = await chainEntries(p.userId);
  const state = await verifyChain({ expectedRootDid: root.did, entries });
  const e = buildEntry({ root_did: root.did, seq: state.head.seq + 1, prev: state.head.hash, op: 'add', created_at: nowSec(), signer: 'root', device: phone.record });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, 'root', root.privateSeed), await signEntry(e, phone.record.key_id, phone.seed)];
  e.checks = [{ by: phone.record.key_id, check: await assertion(phone, h) }];
  await verifyChain({ expectedRootDid: root.did, entries: [...entries, e] });
  const d = e.device!;
  await db.query(`insert into device_chain_entries (user_id, seq, entry_hash, entry, stored_at) values ($1, $2, $3, $4::jsonb, $5)`, [p.userId, e.seq, h, JSON.stringify(e), nowSec()]);
  await db.query(
    `insert into devices (key_id, user_id, sign_pub, read_pub, kind, label, "check", added_seq, removed_seq) values ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, null)`,
    [d.key_id, p.userId, d.sign_pub, d.read_pub, d.kind, d.label, d.check ? JSON.stringify(d.check) : null, e.seq],
  );
}
async function phoneSession(p: Person, recoveryCode: string, phone: Phone): Promise<{ token: string; head: { seq: number; hash: string }; rootDid: string }> {
  const root = await rootKeyFromRecoveryCode(recoveryCode);
  const state = await verifyChain({ expectedRootDid: root.did, entries: await chainEntries(p.userId) });
  const ch = await http(stack.asUrl, 'POST', '/api/devices/challenge', { body: { key_id: phone.record.key_id } });
  expect(ch.status, show(ch)).toBe(200);
  const s = await http(stack.asUrl, 'POST', '/api/devices/session', { body: await phoneSigninBody(root, phone, state.head, ch.json) });
  expect(s.status, show(s)).toBe(200);
  return { token: s.json.token as string, head: state.head, rootDid: root.did };
}
/** The Records mandate given on the phone (DEC-90): the page sends it, the phone grants exactly what it opened. */
async function giveRecordsOnPhone(gw: Gw, p: Person, recoveryCode: string, phone: Phone, readPriv: Uint8Array): Promise<{ authorizationId: string; mandateId: string }> {
  const prepared = await call(gw, 'POST', '/api/mandate/prepare', RECORDS_REQUEST);
  expect(prepared.status, showRes(prepared)).toBe(200);
  const sent = await call(gw, 'POST', '/api/mandate/give-on-phone', { ...RECORDS_REQUEST, planHash: prepared.json.planHash });
  expect(sent.status, showRes(sent)).toBe(200);
  const { token, head, rootDid } = await phoneSession(p, recoveryCode, phone);
  const row = await until('the give reaches the phone', async () => ((await http(stack.asUrl, 'GET', '/api/mandates/prepared', { token })).json?.prepared ?? [])[0], 60_000);
  const opened = await decryptProposalContent(
    { ciphertext: row.ciphertext, encrypted_keys: { [phone.record.key_id]: row.device_key }, readers: [phone.record.key_id], unreadable: [] },
    phone.record.key_id, readPriv,
  );
  const c = opened.arguments as Record<string, any>;
  const members = grantMembersOf(c.give.payload as MandatePayload, { authorizationId: c.give.place.authorization_id, groupId: c.give.place.group_id, replaces: c.give.place.replaces, chainDids: c.give.place.chain_dids });
  const grant = buildGrant({
    op: 'grant', owner_did: rootDid, key_id: phone.record.key_id, chain_seq: head.seq, chain_head: head.hash,
    mandate_id: c.mandate_id, mandate_version: c.mandate_version, granted_at: nowSec(), nonce: b64uEncode(crypto.getRandomValues(new Uint8Array(16))),
  }, members);
  const stored = await http(stack.asUrl, 'POST', `/api/mandates/${encodeURIComponent(c.mandate_id)}/grants`, {
    token, body: { grant, sig: await signObject(grant, phone.seed), check: await assertion(phone, await objectHash(grant)) },
  });
  expect(stored.status, show(stored)).toBe(201);
  // The page's poll is what requests the mandate once the phone granted it.
  await until('the mandate given on the phone is live', async () => {
    const r = await call(gw, 'GET', `/api/mandate/give-on-phone/${encodeURIComponent(c.mandate_id)}`);
    return r.json?.state === 'done' ? true : undefined;
  }, 60_000, 1_000);
  return { authorizationId: c.give.place.authorization_id as string, mandateId: c.mandate_id as string };
}
/** The phone approves one waiting action: a decision signed with its device key over the proposal's fingerprint. */
async function phoneApproves(p: Person, recoveryCode: string, phone: Phone, proposalId: string, mandateId: string): Promise<Res> {
  const { token, head, rootDid } = await phoneSession(p, recoveryCode, phone);
  const read = await http(stack.asUrl, 'GET', `/api/proposals/${encodeURIComponent(proposalId)}`, { token });
  expect(read.status, show(read)).toBe(200);
  const prop = read.json.proposal as { id: string; tool: string; contentHash: string };
  const actionType = (await db.query(`select action_type from proposals where id = $1`, [proposalId])).rows[0]?.action_type as string;
  expect(actionType, 'the proposal has an action type').toBeTruthy();
  const decision = buildDecision({
    approver_did: rootDid, key_id: phone.record.key_id, chain_seq: head.seq, chain_head: head.hash,
    proposal_id: prop.id, mandate_id: mandateId, action: prop.tool, action_type: actionType, decision: 'commit',
    content_hash: prop.contentHash, proposal_content_hash: prop.contentHash, decided_at: nowSec(), nonce: b64uEncode(crypto.getRandomValues(new Uint8Array(16))),
  });
  const sig = await signObject(decision, phone.seed);
  return http(stack.asUrl, 'POST', `/api/proposals/${encodeURIComponent(proposalId)}/resolve`, {
    token, body: { action: 'commit', domain: 'owner', content_hash: prop.contentHash, proposalContentHash: prop.contentHash, device_decision: { decision, sig } },
  });
}

// ═══════════════════════════════════════════════════════════════════════════════════

test('1. the page\'s API: no check, a wrong password, a spent, foreign, old or pre-restart proof never approves; with a fresh proof it is approved once; Reject and Ask for changes need no check', async () => {
  test.skip(!MODE, NO_MODE);
  test.setTimeout(720_000);
  const p = await newPerson(stack, 'Approve API');
  const gw = await newGateway(p, 'approve-api', { deviceKeys: true, helper: true });
  await setUp(gw, p, true);
  const authorizationId = await giveRecordsMandate(gw, { check: true });
  const agent = await agentOf(gw);
  try {
    const way = await call(gw, 'GET', '/device-decision/approve-way');
    expect(way.status, showRes(way)).toBe(200);
    expect(way.json?.via, showRes(way)).toBe(MODE);

    const one = await aiWrites(agent, 'Note one');
    const two = await aiWrites(agent, 'Note two');
    const three = await aiWrites(agent, 'Note three');
    const four = await aiWrites(agent, 'Note four');
    expect(await ticketsOf(authorizationId)).toBe(0);

    // ── No check. Touch ID: nobody touches (the helper fails every touch). Password: none typed. ──
    if (MODE === 'touch') await restartControlPlane(gw, { nobodyTouches: true });
    await tryApproveWithoutCheck(gw, p, one);
    expectNoProof(await askCheck(gw, p, one, {}), MODE === 'password' ? 'check_password_required' : undefined);
    await expectUntouched(gw, p, one, 'Note one', authorizationId, 0, 'no check');

    // Reject and Ask for changes: one click, no check, no proof, still with nobody touching / no password.
    const h3 = (await asProposal(p, three)).contentHash;
    const rejected = await call(gw, 'POST', `/device-decision/${encodeURIComponent(three)}/resolve`, { action: 'reject', domain: 'owner', outcome: 'rejected', content_hash: h3, proposalContentHash: h3 });
    expect(rejected.status, `Reject needs no check: ${showRes(rejected)}`).toBe(200);
    const h4 = (await asProposal(p, four)).contentHash;
    const change = await call(gw, 'POST', `/device-decision/${encodeURIComponent(four)}/resolve`, { action: 'reject', domain: 'owner', outcome: 'change_needed', note: 'Please use Tuesday.', content_hash: h4, proposalContentHash: h4 });
    expect(change.status, `Ask for changes needs no check: ${showRes(change)}`).toBe(200);
    await new Promise((r) => setTimeout(r, 4_000));
    expect((await asProposal(p, three)).status).toBe('rejected');
    expect((await asProposal(p, four)).status).toBe('rejected');
    const titles = await recordTitles(gw.stack.dataDir);
    expect(titles).not.toContain('Note three');
    expect(titles).not.toContain('Note four');
    expect(await ticketsOf(authorizationId), 'a reject issues no ticket').toBe(0);

    // ── A wrong unlock password (only where the check IS the password): no proof, nothing changed. ──
    if (MODE === 'password') {
      const wrong = await askCheck(gw, p, one, { password: WRONG });
      expectNoProof(wrong, 'wrong_password');
      expect(wrong.status).toBe(401);
      expect(JSON.stringify(wrong.json), 'an answer never echoes a password').not.toContain(WRONG);
      await expectUntouched(gw, p, one, 'Note one', authorizationId, 0, 'wrong password');
    } else {
      test.info().annotations.push({ type: 'not here', description: 'a wrong unlock password: this computer\'s check is Touch ID' });
    }

    // From here the person is at the sensor (Touch ID) or types the password.
    if (MODE === 'touch') await restartControlPlane(gw, { nobodyTouches: false });

    // ── A proof from before a restart counts for nothing (proofs live in memory). ──
    const beforeRestart = await proofFor(gw, p, one);
    await restartControlPlane(gw, { nobodyTouches: false });
    expectProofRefused(await commitWithProof(gw, p, one, beforeRestart), 'a proof from before the restart');
    await expectUntouched(gw, p, one, 'Note one', authorizationId, 0, 'a proof from before the restart');

    // ── A proof for proposal one, presented on proposal two: refused, and it is burned (it no longer works on one either). ──
    const forOne = await proofFor(gw, p, one);
    expectProofRefused(await commitWithProof(gw, p, two, forOne), 'a proof for another proposal');
    await expectUntouched(gw, p, two, 'Note two', authorizationId, 0, 'a proof for another proposal');
    expectProofRefused(await commitWithProof(gw, p, one, forOne), 'a proof burned by its use on another proposal');
    await expectUntouched(gw, p, one, 'Note one', authorizationId, 0, 'a burned proof');

    // ── A proof older than its 60 seconds: refused. ──
    const old = await proofFor(gw, p, one);
    await new Promise((r) => setTimeout(r, 62_000));
    expectProofRefused(await commitWithProof(gw, p, one, old), 'a proof older than 60 s');
    await expectUntouched(gw, p, one, 'Note one', authorizationId, 0, 'an expired proof');

    // ── A fresh proof: approved, written once, exactly one ticket; the decision on file is a commit. ──
    const fresh = await proofFor(gw, p, one);
    const ok = await commitWithProof(gw, p, one, fresh);
    expect(ok.status, showRes(ok)).toBe(200);
    expect(JSON.stringify(ok.json), 'the proof is never passed on').not.toContain(fresh);
    await expectRanOnce(gw, 'Note one', authorizationId, 0);
    expect((await decisionsOn(one)).map((d) => d.decision.decision)).toEqual(['commit']);

    // ── The same proof a second time: refused; still one note, one ticket. ──
    const twice = await commitWithProof(gw, p, one, fresh);
    expect(twice.status >= 400 && twice.status < 500, `a proof used twice: ${showRes(twice)}`).toBe(true);
    expect(await ticketsOf(authorizationId), 'still one ticket').toBe(1);
    await expectUntouched(gw, p, two, 'Note two', authorizationId, 1, 'proposal two after every refused proof');
    expect((await recordTitles(gw.stack.dataDir)).filter((t) => t === 'Note one'), 'the approved note is still there once').toHaveLength(1);
    // The Authority Server never sees a proof.
    const stored = await db.query(`select decision::text as d from proposal_decisions where proposal_id = $1`, [one]);
    expect(stored.rows.map((r: { d: string }) => r.d).join(' ')).not.toContain(fresh);
  } finally {
    await agent.close().catch(() => undefined);
  }
});

test('2. on the page: the card shows how it is approved; without the check it waits; with it, approved once; the page\'s own request replayed for another proposal is refused', async ({ page }, info) => {
  test.skip(!MODE, NO_MODE);
  test.setTimeout(600_000);
  const shot = async (name: string) => {
    const path = info.outputPath(`${name}.png`);
    await page.screenshot({ path, fullPage: true });
    await info.attach(name, { path, contentType: 'image/png' });
  };
  const p = await newPerson(stack, 'Approve page');
  const gw = await newGateway(p, 'approve-page', { deviceKeys: true, helper: true });
  await setUp(gw, p, true);
  const authorizationId = await giveRecordsMandate(gw, { check: true });
  const agent = await agentOf(gw);
  try {
    const first = await aiWrites(agent, 'Approved on the page');
    const second = await aiWrites(agent, 'Never approved by a copy');
    await openPage(page, gw);
    const captured = captureFor(page, gw, first);
    const card = await openCard(page, first);
    // Reject and Ask for changes stay on the card as one click.
    await expect(card.getByTestId('btn-reject')).toBeEnabled({ timeout: 30_000 });
    const approve = card.getByTestId('btn-approve');

    if (MODE === 'touch') {
      // The button says how it is approved (DRAFT words: "Approve with Touch ID"); only "Touch ID" is asserted.
      await expect(approve).toHaveText(/Touch ID/, { timeout: 30_000 });
      await shot('a1-card-touch-id');
      await approve.click();
    } else {
      // The unlock password is typed on the card, as on the give page on such a computer.
      const field = card.locator('input[type="password"]');
      await expect(field, 'the card asks for the unlock password').toBeVisible({ timeout: 30_000 });
      await shot('a1-card-password');
      // Nothing typed: approving cannot happen.
      if (await approve.isEnabled().catch(() => false)) await approve.click();
      await expectUntouched(gw, p, first, 'Approved on the page', authorizationId, 0, 'the card with no password typed');
      // A wrong password: refused, still waiting, the card still there.
      await field.fill(WRONG);
      await approve.click();
      await expect(card).toBeVisible();
      await shot('a2-card-wrong-password');
      await expectUntouched(gw, p, first, 'Approved on the page', authorizationId, 0, 'the card with a wrong password');
      await field.fill(PASSWORD);
      await approve.click();
    }
    await expectRanOnce(gw, 'Approved on the page', authorizationId, 0);
    await shot('a3-approved');

    // A script copies what the page sent and aims it at the second proposal, without the person's secret (and, under Touch ID,
    // with nobody at the sensor). Refused, the second still waits.
    expect(captured.length, 'the page sent its approval for the first proposal').toBeGreaterThan(0);
    if (MODE === 'touch') await restartControlPlane(gw, { nobodyTouches: true });
    // Replayed in the order the page sent them (the page also records what it showed, e.g. /proposal-status/:id/shown-snapshot;
    // that is no decision and may be accepted). Every request that decides or checks must be refused; the outcome is asserted below.
    for (const c of captured) {
      const r = reaimed(c, first, second);
      const res = await call(gw, 'POST', r.path, r.body ?? undefined);
      if (/approve|resolve|decision|check|confirm/i.test(c.path)) {
        expect(res.status < 200 || res.status >= 300, `the page's request ${c.path} replayed for another proposal: ${showRes(res)}`).toBe(true);
      }
    }
    await expectUntouched(gw, p, second, 'Never approved by a copy', authorizationId, 1, 'the page\'s request replayed for another proposal');
  } finally {
    await agent.close().catch(() => undefined);
  }
});

test('3. a computer with nothing to confirm with and a paired phone: the page cannot approve (API or card, not even with the unlock password); the phone approves and it runs once', async ({ page }, info) => {
  test.setTimeout(600_000);
  const shot = async (name: string) => {
    const path = info.outputPath(`${name}.png`);
    await page.screenshot({ path, fullPage: true });
    await info.attach(name, { path, contentType: 'image/png' });
  };
  const p = await newPerson(stack, 'Approve on phone');
  // No helper: this computer gets no check key, whatever it runs on.
  const gw = await newGateway(p, 'approve-phone', { deviceKeys: true, helper: false });
  const { recoveryCode } = await setUp(gw, p, false);
  const phone = await newPhone(stack.appUrl, 'My phone');
  const read = newReadKey();
  phone.record.read_pub = b64uEncode(read.pub);
  await admitPhone(p, recoveryCode, phone);
  const { authorizationId, mandateId } = await giveRecordsOnPhone(gw, p, recoveryCode, phone, read.priv);
  const agent = await agentOf(gw);
  try {
    const id = await aiWrites(agent, 'Approved on the phone');

    // The gateway says how this computer approves: on the phone.
    const way = await call(gw, 'GET', '/device-decision/approve-way');
    expect(way.status, showRes(way)).toBe(200);
    expect(way.json?.via, showRes(way)).toBe('phone');
    // No check can be given here, not even with the unlock password.
    expectNoProof(await askCheck(gw, p, id, {}), 'no_check_key');
    expectNoProof(await askCheck(gw, p, id, { password: PASSWORD }), 'no_check_key');
    // The page's API, as it is today and with the unlock password added: refused, nothing changes.
    await tryApproveWithoutCheck(gw, p, id);
    await tryApproveWithoutCheck(gw, p, id, { password: PASSWORD });
    await expectUntouched(gw, p, id, 'Approved on the phone', authorizationId, 0, 'this computer has nothing to confirm with');

    // The card: Reject stays; whatever the primary button is (DRAFT: "Approve on your phone"), it does not approve here.
    await openPage(page, gw);
    const card = await openCard(page, id);
    await expect(card.getByTestId('btn-reject')).toBeEnabled({ timeout: 30_000 });
    await shot('n1-card-no-check-key');
    const approve = card.getByTestId('btn-approve');
    if (await approve.isVisible().catch(() => false) && await approve.isEnabled().catch(() => false)) {
      await expect(approve, 'the primary button does not offer a plain approve on this computer').not.toHaveText(/^\s*Approve\s*$/);
      await approve.click();
      await shot('n2-after-primary-button');
    }
    await expectUntouched(gw, p, id, 'Approved on the phone', authorizationId, 0, 'the card on a computer with nothing to confirm with');

    // The phone approves: it runs once, one ticket, and the decision on file is the phone's.
    const decided = await phoneApproves(p, recoveryCode, phone, id, mandateId);
    expect(decided.status, show(decided)).toBe(200);
    await expectRanOnce(gw, 'Approved on the phone', authorizationId, 0);
    expect((await decisionsOn(id)).map((d) => d.key_id), 'decided by the phone').toEqual([phone.record.key_id]);
  } finally {
    await agent.close().catch(() => undefined);
  }
});

/** A mandate granted the way the last release before device keys did, an AI write, and the page's one-click approve. */
async function oneClickApprove(name: string, deviceKeys: boolean): Promise<void> {
  const sp = new SPClient(stack.asUrl);
  const reg = await sp.register(name, `approve-one-click-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@test.local`);
  const p: Person = { userId: reg.user.id, apiKey: reg.apiKey, name: name };
  const gw = await newGateway(p, deviceKeys ? 'approve-nochain' : 'approve-off', { deviceKeys, helper: false, accountKeyOnly: deviceKeys });
  // No device chain: a mandate is granted the way the last release before device keys did, at the Authority Server with the
  // account key, its intent handed to the gateway.
  const granted = await grantRecordsMandate(sp, { apiKey: p.apiKey, did: reg.user.did, intent: 'Keep the notes of customer calls.', mode: 'review' });
  const authorizationId = granted.authorizationId;
  await new GatewayClient(gw.mcpUrl, gw.stack.secret).pushGateContent({ authorizationId, boundsHash: granted.boundsHash, contextHash: granted.scopeHash, context: {} }, RECORDS_PROFILE_ID, granted.gateContent);
  const agent = await agentOf(gw);
  try {
    const id = await aiWrites(agent, 'Approved with a click');
    expect(await ticketsOf(authorizationId)).toBe(0);
    // No device chain for this person (so the B3 check does not apply).
    const chain = await db.query(`select root_did from users where id = $1`, [p.userId]);
    expect(chain.rows[0]?.root_did ?? null, 'this person has no device chain').toBeNull();
    // The page's own call without a device chain: the Authority Server's resolve through the gateway, no check, no password.
    const ok = await call(gw, 'POST', `/api/proposals/${encodeURIComponent(id)}/resolve`, commitBody((await asProposal(p, id)).contentHash));
    expect(ok.status, showRes(ok)).toBe(200);
    await expectRanOnce(gw, 'Approved with a click', authorizationId, 0);
  } finally {
    await agent.close().catch(() => undefined);
  }
}

test('4. device keys off: approving on the page is a click, as before (nothing of this changes there)', async () => {
  test.setTimeout(300_000);
  await oneClickApprove('Approve keys off', false);
});

test('5. device keys on, but this person never set them up (no device chain): approving on the page is still a click (owner decision 2026-12-17, (a): such an account can approve at the Authority Server with its account key anyway)', async () => {
  test.setTimeout(300_000);
  await oneClickApprove('Approve no chain', true);
});

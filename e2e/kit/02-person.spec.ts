/**
 * Kit with a gateway, part 2: the person on the company computer, against the kit and the gateway the workflow installed.
 *
 * Real: the gateway (the npm package, started by `suveren-gateway start`, under IT's policy file), the page in a real browser,
 * the Authority Server's Connect page behind the company CA, the person's sign-in with the one-time code `create-user` printed,
 * the unlock password, the recovery code, the device chain on the server, the mandate given with the password check key
 * (Linux has no Touch ID), the records connector the gateway installed, the AI's side over the gateway's MCP address, the
 * tickets the kit's Authority Server signs.
 *
 * What the test plays itself, as the other gateway journeys of this suite do (e2e/phone/password-check.spec.ts):
 *   - the AI: an MCP client of the gateway (what a chat app is);
 *   - the give: the page's own two requests (POST /api/mandate/prepare, then /sign with the plan hash and the password), made
 *     with the page session the browser got at set-up. The give screen's clicks have their own journeys.
 * Not covered: Touch ID, a phone (no push is configured on the kit), a second computer, an email.
 */
import { test, expect, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { encodeDidKey, verifyTicketSignature } from '@humanagencyp/hap-core';
import { KITGW_DIR, readState, type KitState } from '../../src/helpers/kit-state';

test.describe.configure({ mode: 'serial' });

const GW = process.env.KITGW_GATEWAY_URL ?? 'http://localhost:3400';
const MCP = process.env.KITGW_MCP_URL ?? 'http://localhost:3430';
const PASSWORD = 'correct horse battery staple 42';
const st: KitState = readState();
const person = st.person!;

const s = { token: '', cookie: '' };

/**
 * The page's "connected" line, as the gateway build under test words it: read from the gateway checkout the package was packed
 * from (the workflow's `gateway_ref`, main by default: ci/kit-gateway/02-build-gateway.sh), so this spec holds for main, a
 * release and a branch alike and stays exact. No line found: the test fails (never a looser match).
 */
function connectedLine(name: string, email: string): string {
  const src = readFileSync(join(process.env.KITGW_GATEWAY_SRC ?? join(process.cwd(), '..', 'suveren-gateway'), 'apps/ui/src/lib/device-texts.ts'), 'utf8');
  const m = /startConnectedAs: \(name: string, email: string\): string => `([^`]*)`/.exec(src);
  if (!m) throw new Error('startConnectedAs not found in the gateway checkout: the spec cannot know the words of this build');
  return m[1].split('${name}').join(name).split('${email}').join(email);
}

const show = (r: { status: number; json: unknown }): string => `${r.status} ${JSON.stringify(r.json)}`;

async function gwPage(method: 'GET' | 'POST', path: string, body?: unknown): Promise<{ status: number; json: any }> {
  const res = await fetch(`${GW}${path}`, {
    method,
    headers: { 'content-type': 'application/json', origin: GW, cookie: `suveren_page_session=${s.cookie}`, 'x-suveren-session': s.token },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json: any = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  return { status: res.status, json };
}

/** The tickets the Authority Server holds for the person: the page's own request, through the gateway's connection. */
async function myTickets(): Promise<any[]> {
  const r = await gwPage('GET', '/api/tickets/mine');
  expect(r.status, show(r)).toBe(200);
  return (r.json.tickets ?? r.json.receipts ?? r.json) as any[];
}

async function agent(): Promise<Client> {
  const c = new Client({ name: 'kit-gateway-ai', version: '1.0.0' }, { capabilities: {} });
  await c.connect(new SSEClientTransport(new URL(`${MCP}/sse`)));
  return c;
}
async function callTool(c: Client, name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const r = await c.callTool({ name, arguments: args }, undefined, { timeout: 120_000 });
  const content = (r.content ?? []) as Array<{ type: string; text?: string }>;
  return { text: content.map((x) => x.text ?? '').join('\n'), isError: r.isError === true };
}
async function until<T>(what: string, fn: () => Promise<T | undefined | false>, ms = 90_000): Promise<T> {
  const end = Date.now() + ms;
  let last: unknown;
  while (Date.now() < end) {
    try { const v = await fn(); if (v) return v as T; } catch (e) { last = e; }
    await new Promise((r) => setTimeout(r, 1_000));
  }
  throw new Error(`timeout waiting for ${what}${last ? `: ${String(last)}` : ''}`);
}

const kitCompose = (...args: string[]): string => execFileSync('docker', ['compose', ...args], { cwd: st.kitDir, encoding: 'utf8' });

let page: Page;
test.beforeAll(async ({ browser }) => {
  const ctx = await browser.newContext();
  page = await ctx.newPage();
});

test('1. the person opens the gateway page, presses Connect, signs in at the company server with the one-time code, sets the unlock password and keeps the recovery code', async ({}, info) => {
  test.setTimeout(300_000);
  const opener = readFileSync(join(KITGW_DIR, 'open-url'), 'utf8').trim();
  const context = page.context();

  // The gateway's own page, at the address `suveren-gateway open` made.
  await page.goto(opener);
  await page.waitForURL((u) => u.pathname === '/start', { timeout: 30_000 });
  await expect(page.getByRole('heading', { name: 'Connect to your Suveren account' })).toBeVisible();
  console.log('ok: a new gateway starts at "Connect to your Suveren account"');

  const popupP = context.waitForEvent('page');
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  const popup = await popupP;
  await popup.waitForLoadState('domcontentloaded');
  expect(new URL(popup.url()).host, 'Connect opens the COMPANY server, not suveren.ai').toBe(st.asHost);
  console.log(`ok: Connect opened ${new URL(popup.url()).origin} (certificate accepted: signed by the company CA)`);

  // The company server's page: email, then the one-time sign-in code (no email is sent: the kit has no mail server).
  await popup.getByLabel('Email address').fill(person.email);
  await popup.getByRole('button', { name: 'Continue' }).click();
  const codeField = popup.getByLabel('Sign-in code');
  await expect(codeField).toBeVisible({ timeout: 30_000 });
  await codeField.fill(person.code);
  await popup.getByRole('button', { name: 'Continue' }).click();
  await expect(popup.getByText('Connect this computer to your account?')).toBeVisible({ timeout: 30_000 });
  await popup.screenshot({ path: info.outputPath('connect-ask.png') });
  await popup.getByRole('button', { name: 'Connect', exact: true }).click();
  await popup.waitForURL((u) => u.hostname === '127.0.0.1', { timeout: 30_000 });
  await expect(popup.getByText(/You can close this tab/)).toBeVisible({ timeout: 30_000 });
  await popup.close();
  console.log(`ok: signed in as ${person.email} with the one-time code; the company server connected this computer`);

  await expect(page.getByRole('heading', { name: 'Set an unlock password' })).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText(connectedLine(person.name, person.email), { exact: true })).toBeVisible();
  const startPassword = page.waitForResponse((r) => new URL(r.url()).pathname === '/auth/start/password' && r.request().method() === 'POST');
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await page.getByLabel('Password again').fill(PASSWORD);
  await page.getByRole('button', { name: 'Set password' }).click();
  const body = (await (await startPassword).json()) as { sessionToken?: string };
  expect(body.sessionToken, 'the page session token').toBeTruthy();
  s.token = body.sessionToken!;
  s.cookie = (await context.cookies(GW)).find((c) => c.name === 'suveren_page_session')?.value ?? '';
  expect(s.cookie, 'the page session cookie').toBeTruthy();

  // No Touch ID here: set-up asks for the unlock password where a Mac asks for a touch.
  const field = page.locator('#setup-password');
  await expect(field).toBeVisible({ timeout: 60_000 });
  await field.fill(PASSWORD);
  await page.getByTestId('setup-begin-password').click();
  await expect(page.getByRole('heading', { name: 'Your master code' })).toBeVisible({ timeout: 60_000 });
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Continue', exact: true }).click();
  await expect(page.getByText(`Connected as ${person.name} (${person.email}). You are signed in.`)).toBeVisible({ timeout: 60_000 });
  await page.screenshot({ path: info.outputPath('connected.png') });
  console.log('ok: unlock password set, recovery code kept, "Connected as … You are signed in."');
});

test('2. the gateway is bound by IT\'s policy: this team, this server; the device chain is on the company server', async () => {
  const health = await (await fetch(`${GW}/health`)).json() as Record<string, any>;
  expect(health.spUrl, JSON.stringify(health)).toBe(st.asUrl);
  const status = await gwPage('GET', '/auth/device/status');
  expect(status.json, show(status)).toMatchObject({ setUp: true });
  const me = await gwPage('GET', '/api/groups/me');
  expect(me.status, show(me)).toBe(200);
  expect(me.json.group?.id, 'the gateway reads the team the policy names').toBe(st.teamId);
  expect(health.policyLocked, 'IT locked these settings').toEqual(expect.arrayContaining(['asUrl', 'caFile', 'installMethod', 'team', 'appOrigin']));
  // The gateway paired with the server it was told to use: the key it stored is the one install.sh printed the fingerprint of.
  const dataDir = process.env.SUVEREN_DATA_DIR ?? join(homedir(), '.suveren');
  const pairing = JSON.parse(readFileSync(join(dataDir, 'as-pairing.json'), 'utf8')) as { asUrl: string; publicKeyHex: string };
  const fp = createHash('sha256').update(Buffer.from(pairing.publicKeyHex, 'hex')).digest('hex').toUpperCase().match(/.{1,4}/g)!.join(':');
  expect(pairing.asUrl).toBe(st.asUrl);
  expect(fp, 'the key the gateway paired with is the one the kit printed').toBe(st.fingerprint);
  console.log(`ok: gateway answers for ${health.spUrl}, team ${st.teamId}, locked by IT: ${(health.policyLocked as string[]).join(', ')}; paired with key ${fp}`);
});

test('3. the person gives the AI a records mandate (automatic, 1 write a day) with the unlock password', async () => {
  test.setTimeout(240_000);
  const request = {
    profile: 'records',
    limits: { read_access: 'unlimited', write_daily_max: 1, delete_access: 'none', archive_access: 'none' },
    scope: {}, intent: 'Keep the notes of customer calls.', mode: 'automatic', ttlSeconds: 3600, title: 'Notes',
  };
  const prepared = await gwPage('POST', '/api/mandate/prepare', request);
  expect(prepared.status, show(prepared)).toBe(200);
  expect(prepared.json.blocked, show(prepared)).toBeFalsy();
  const signed = await gwPage('POST', '/api/mandate/sign', { ...request, planHash: prepared.json.planHash, password: PASSWORD });
  expect(signed.status, show(signed)).toBe(200);
  expect(signed.json.authorizationId).toMatch(/^authz_/);
  console.log(`ok: mandate ${signed.json.authorizationId} given under the team's records profile (grant signed with the unlock password)`);
});

test('4. the AI reads (no ticket), writes (a ticket is issued and verifies), writes again over the limit (refused); with the server stopped a write is refused', async () => {
  test.setTimeout(420_000);
  const c = await agent();
  try {
    await until('the records mandate is live for the AI', async () => (/records@/.test((await callTool(c, 'list-authorizations', {})).text) ? true : undefined), 120_000);
    await until('the records connector is installed and answers', async () => {
      const r = await callTool(c, 'records__list_records', {});
      return r.isError ? undefined : r;
    }, 180_000);

    // READ: no ticket.
    const before = (await myTickets()).length;
    const read = await callTool(c, 'records__list_records', {});
    expect(read.isError, read.text).toBe(false);
    expect((await myTickets()).length, 'a read carries no ticket').toBe(before);
    console.log(`ok: read answered, no ticket (${before} tickets before and after)`);

    // WRITE: the Authority Server signs one ticket, which verifies.
    const w1 = await callTool(c, 'records__create_record', { title: 'Call notes, kit with gateway', content: 'Call back on Monday.', type: 'note' });
    expect(w1.isError, w1.text).toBe(false);
    const after = await myTickets();
    expect(after.length, 'one ticket for the write').toBe(before + 1);
    // The ticket the gateway archived for that write, checked against the key the SERVER publishes (not the gateway's word).
    const listed = after.find((t) => t.action === 'create_record') ?? after[0];
    const ev = await gwPage('GET', `/api/evidence/receipt/${encodeURIComponent(String(listed.id))}`);
    expect(ev.status, show(ev)).toBe(200);
    const { receipt: ticket, asPublicKey } = ev.json.entry as { receipt: Record<string, unknown>; asPublicKey: string };
    const pub = await (await fetch(`${st.asUrl}/api/as/pubkey`)).json() as { publicKey: string };
    expect(asPublicKey, 'the gateway archived the ticket under the key the server publishes').toBe(pub.publicKey);
    const issuer = encodeDidKey(Buffer.from(pub.publicKey, 'hex'));
    await verifyTicketSignature(ticket as never, { trustedIssuers: [issuer] });
    expect(ticket.issuer).toBe(issuer);
    expect(ticket.actionType).toBe('write');
    const verify = await (await fetch(`${st.asUrl}/api/as/verify-ticket`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ticket }) })).json() as { valid: boolean };
    expect(verify.valid, 'the server itself says the ticket is valid').toBe(true);
    const publicPage = await (await fetch(`${st.asUrl}/t/${encodeURIComponent(String(ticket.id))}`)).text();
    expect(publicPage, 'the public ticket page names the company').toContain('Company Test');
    console.log(`ok: write done; ticket ${ticket.id} (${ticket.action}, ${ticket.actionType}) verifies against the server's published key, the server calls it valid, its public page names the company`);

    // A read after the write: still no ticket.
    expect((await callTool(c, 'records__list_records', {})).text).toContain('Call notes, kit with gateway');
    expect((await myTickets()).length, 'a read after the write carries no ticket either').toBe(before + 1);

    // WRITE OVER THE LIMIT: write_daily_max is 1.
    const w2 = await callTool(c, 'records__create_record', { title: 'Second note, over the limit', content: 'Not allowed.', type: 'note' });
    expect(w2.isError, `the second write must be refused: ${w2.text}`).toBe(true);
    expect((await myTickets()).length, 'no ticket for the refused write').toBe(before + 1);
    const titles = (await callTool(c, 'records__list_records', {})).text;
    expect(titles).toContain('Call notes, kit with gateway');
    expect(titles).not.toContain('Second note, over the limit');
    console.log(`ok: second write refused (${w2.text.slice(0, 160).replace(/\s+/g, ' ')}); nothing written, no ticket`);

    // THE SERVER IS STOPPED: fail closed.
    kitCompose('stop', 'as');
    try {
      const w3 = await callTool(c, 'records__create_record', { title: 'Third note, server down', content: 'Not allowed.', type: 'note' });
      expect(w3.isError, `a write with the Authority Server down must be refused: ${w3.text}`).toBe(true);
      // Refused because the server cannot be reached, not because the daily limit is used up.
      expect(w3.text, 'the refusal names the outage').toMatch(/SP unavailable|cannot be reached/i);
      expect(w3.text, 'and not the limit').not.toMatch(/daily count|write_daily_max/i);
      console.log(`ok: with the Authority Server stopped the write is refused (${w3.text.slice(0, 160).replace(/\s+/g, ' ')})`);
    } finally {
      kitCompose('start', 'as');
    }
    await until('the Authority Server is back', async () => (await fetch(`${st.asUrl}/api/health`)).ok, 60_000);
    const titles2 = (await callTool(c, 'records__list_records', {}).catch(() => ({ text: '' }))).text;
    expect(titles2, 'the write refused while the server was down was not made').not.toContain('Third note, server down');
  } finally {
    await c.close().catch(() => undefined);
  }
});

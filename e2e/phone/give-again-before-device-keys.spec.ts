/**
 * A person's OWN mandate from before their account moved to device keys (gateway 0.59 fix, held-diagnosis 2026-12-28).
 *
 * Such a mandate is a 0.8 mandate the Authority Server signed for the account's identity before the move. The move gives the account a
 * new root identity (its device chain), so the mandate names an identity that is not this chain's, and no device ever granted it. The
 * gateway never honours it (the AI cannot use it). Until 0.58 the page filed it under "Waiting for someone else" ("Waiting for <you>
 * to confirm someone in your team"), with no button: a dead end. From 0.59 the page shows it as "given without your touch" with Give
 * again, and Give again makes a NEW mandate (its own grant, version 1) that names the old one in `replaces`; the old one is revoked.
 *
 * Against the REAL stack of the phone suite: the Authority Server (device keys on), a gateway of its own (control plane + MCP server
 * built from the checkout, switch on, its own data folder), the records connector, the AI as an MCP client of the gateway.
 *
 *   1. The gateway signs in with the account key and gives a Records mandate (no device chain yet): the AS signs a 0.8 mandate that
 *      names the account's identity from before the move.
 *   2. The person sets the unlock password and sets up device keys (a new root identity).
 *   3. The gateway holds that mandate back with the "owner not confirmed" verdict, and says it is the person's own (`ownerIsYou`):
 *      the page files that as "given without your touch" (unit test apps/ui mandate-screens.test.tsx). The AI cannot use it.
 *   4. Give again, as the page does it (prepare, then give with `replaces`, the check given): not blocked; one grant of a NEW mandate,
 *      version 1, naming the old authorization in `replaces`; the old authorization is revoked at the Authority Server; nothing is held
 *      back any more; the AI can use the new mandate.
 *
 * Not covered: the page's own click on Give again (the page sends exactly the prepare and give below; its screen is unit-tested);
 * a give of it on the phone (the same plan, sealed for the phone; gateway-give-on-phone.spec.ts covers the transport).
 */
import { test, expect } from '@playwright/test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import type pg from 'pg';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeMandateBlob } from '@humanagencyp/hap-core';
import { ProcessManager } from '../../src/helpers/process-manager';
import { GW_DIR, RECORDS_INTEGRATION, newSecret, startControlPlane, startMcpServer, type StackOptions } from '../../src/helpers/gateway-stack';
import { GatewayClient } from '../../src/helpers/gateway-client';
import { e2ePort } from '../../src/helpers/ports';
import { connectDb, enrolmentCode, newPerson, stackFromEnv, until, type PhoneStack, type Person } from '../../src/helpers/phone-app';

const helper = process.env.HAP_E2E_HELPER_APP;
const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
const HAS_PASSWORD_CHECK = existsSync(join(GW_DIR, 'apps', 'control-plane', 'src', 'lib', 'password-check.ts'));
const NO_TOUCH_ID_HERE = process.platform !== 'darwin' || process.arch !== 'arm64';
const MODE: 'touch' | 'password' | null = helper ? 'touch' : HAS_PASSWORD_CHECK && NO_TOUCH_ID_HERE ? 'password' : null;

test.skip(!!unavailable, `chain gateway not available: ${unavailable}`);
test.skip(({ browserName }) => browserName !== 'chromium', 'no browser is used; one run is enough');
test.describe.configure({ mode: 'serial' });

const PASSWORD = 'correct horse battery staple 42';
// Outside the machine's lanes and the other phone-suite gateways (19680/81, 19690+, 19940-46, 19950+, 19970+).
const BASE_PORT = e2ePort(19720);

let stack: PhoneStack;
let db: pg.Client;
const pm = new ProcessManager();
const dirs: string[] = [];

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

interface Res { status: number; json: any }
const showRes = (r: Res): string => `${r.status} ${JSON.stringify(r.json)}`;

async function fetchJson(url: string, method: 'GET' | 'POST', headers: Record<string, string>, body?: unknown): Promise<Res> {
  const res = await fetch(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let json: any = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text.slice(0, 500) }; }
  return { status: res.status, json };
}

function pageHeadersFrom(url: string, setCookie: string | null, token: string | undefined): Record<string, string> {
  const cookie = /suveren_page_session=([^;]+)/.exec(setCookie ?? '')?.[1];
  expect(cookie, 'no page-session cookie').toBeTruthy();
  expect(token, 'no page-session token').toBeTruthy();
  return { 'content-type': 'application/json', origin: url, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': token! };
}

const RECORDS_REQUEST = {
  profile: 'records', limits: { read_access: 'unlimited', write_daily_max: 20, delete_access: 'none', archive_access: 'none' }, scope: {},
  intent: 'Keep the notes of customer calls.', mode: 'review', ttlSeconds: 3600, title: 'Notes', team: 'personal',
};

async function callTool(agent: Client, name: string, args: Record<string, unknown>): Promise<string> {
  const r = await agent.callTool({ name, arguments: args }, undefined, { timeout: 120_000 });
  return ((r.content ?? []) as Array<{ type: string; text?: string }>).map((x) => x.text ?? '').join('\n');
}

/** The DIDs the Authority Server's signed mandates for this authorization name as their owner. */
async function ownersOf(p: Person, authorizationId: string): Promise<string[]> {
  const r = await fetchJson(`${stack.asUrl}/api/mandates?authorization_id=${encodeURIComponent(authorizationId)}`, 'GET', { 'x-api-key': p.apiKey });
  expect(r.status, showRes(r)).toBe(200);
  return (r.json.mandates as Array<{ blob: string }>).map((m) => decodeMandateBlob(m.blob).payload.mandate_owners?.[0]?.did ?? '');
}

test('Give again of the person\'s own mandate from before device keys: a new mandate replaces it, the old one is revoked', async () => {
  test.skip(!MODE, 'a check key is needed: the password check key (Linux CI) or the debug unlock helper (HAP_E2E_HELPER_APP)');
  test.setTimeout(600_000);
  const p = await newPerson(stack, 'Before device keys');

  // A gateway with the switch on, signed in with the account key: no device chain yet.
  const dataDir = mkdtempSync(join(tmpdir(), 'hap-e2e-give-again-before-dk-'));
  dirs.push(dataDir);
  const ports = { cp: BASE_PORT, mcp: BASE_PORT + 1 };
  const so: StackOptions = {
    dataDir, ports, secret: newSecret(), asUrl: stack.asUrl,
    extraEnv: {
      SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_APP_ORIGIN: stack.appUrl, SUVEREN_DEVICE_KEYS: 'on',
      ...(MODE === 'touch' && helper ? { SUVEREN_HELPER_APP: helper, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' } : {}),
    },
  };
  await startControlPlane(pm, so, 'before-dk-cp');
  await startMcpServer(pm, so, 'before-dk-mcp');
  const url = `http://localhost:${ports.cp}`;
  const mcpUrl = `http://localhost:${ports.mcp}`;
  const login = await fetch(`${url}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': p.apiKey }, body: '{}' });
  expect(login.status, await login.clone().text()).toBe(200);
  const keyHeaders = { 'content-type': 'application/json', origin: url, 'x-api-key': p.apiKey };

  // 1. The mandate given before the move (the account-key give; no grant, no chain).
  const given = await fetchJson(`${url}/api/mandate/sign`, 'POST', keyHeaders, RECORDS_REQUEST);
  expect(given.status, showRes(given)).toBe(200);
  const oldId = given.json.authorizationId as string;
  expect(oldId).toMatch(/^authz_/);
  const [oldOwner] = await ownersOf(p, oldId);
  expect(oldOwner, 'the AS signed the old mandate for an identity').toMatch(/^did:key:/);

  // 2. The move: unlock password, then device keys with this computer's check key.
  const set = await fetch(`${url}/auth/password/set`, { method: 'POST', headers: keyHeaders, body: JSON.stringify({ password: PASSWORD }) });
  const setBody = (await set.json()) as { sessionToken?: string };
  expect(set.status, JSON.stringify(setBody)).toBe(200);
  const page = pageHeadersFrom(url, set.headers.get('set-cookie'), setBody.sessionToken);
  const call = (method: 'GET' | 'POST', path: string, body?: unknown) => fetchJson(`${url}${path}`, method, page, body);
  const withCheck = <T extends object>(b: T): T & { password?: string } => (MODE === 'password' ? { ...b, password: PASSWORD } : b);
  const start = await call('POST', '/auth/device/setup/start', withCheck({ label: 'Office computer', checkKey: true }));
  expect(start.status, showRes(start)).toBe(200);
  const fin = await call('POST', '/auth/device/setup/finish', { setupId: start.json.setupId, enrolmentCode: await enrolmentCode(stack, db, p) });
  expect(fin.status, showRes(fin)).toBe(200);
  const rootDid = start.json.rootDid as string;
  expect(rootDid, 'the move gives the account a new root identity').not.toBe(oldOwner);

  // 3. The gateway holds it back as "owner not confirmed", and knows it is the person's own (the page shows Give again for that).
  const mcp = new GatewayClient(mcpUrl, so.secret);
  await mcp.addIntegration(RECORDS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]);
  await mcp.waitForIntegration('records');
  const heldOld = await until('the old mandate is held back', async () => {
    await call('POST', '/resync-gates');
    const h = await call('GET', '/api/mandate/held-back');
    return h.status === 200 ? (h.json.held as Array<Record<string, unknown>>).find((x) => x.authorizationId === oldId) : undefined;
  }, 90_000, 1_000);
  expect(['owner_unknown', 'owner_not_this_person'], JSON.stringify(heldOld)).toContain(heldOld.code);
  expect(heldOld.ownerIsYou, JSON.stringify(heldOld)).toBe(true);
  const agent = new Client({ name: 'give-again-before-dk', version: '1.0.0' }, { capabilities: {} });
  await agent.connect(new SSEClientTransport(new URL(`${mcpUrl}/sse`)));
  try {
    expect(await callTool(agent, 'list-authorizations', {}), 'the AI cannot use the old mandate').not.toMatch(/records@/);

    // 4. Give again, as the page sends it (MandatesGatewayActions: the intent kept, the limits set again, `replaces` = the old one).
    const req = { ...RECORDS_REQUEST, replaces: oldId };
    const prepared = await call('POST', '/api/mandate/prepare', req);
    expect(prepared.status, showRes(prepared)).toBe(200);
    expect(prepared.json.blocked ?? null, showRes(prepared)).toBeNull();
    const signed = await call('POST', '/api/mandate/sign', withCheck({ ...req, planHash: prepared.json.planHash }));
    expect(signed.status, showRes(signed)).toBe(200);
    expect(signed.json.revokeError ?? null, showRes(signed)).toBeNull();
    const newId = signed.json.authorizationId as string;
    expect(newId).not.toBe(oldId);

    // The new mandate is this chain's, granted once as version 1 of its own mandate id, and names the old one.
    expect(await ownersOf(p, newId)).toEqual([rootDid]);
    const grants = (await db.query(`select op, mandate_version, authorization_id, "grant" as g from mandate_grants where user_id = $1 order by stored_at`, [p.userId])).rows;
    expect(grants.map((g) => [g.op, g.mandate_version, g.authorization_id])).toEqual([['grant', 1, newId]]);
    expect(grants[0].g.replaces, 'the grant names the mandate it replaces').toBe(oldId);
    // The old one is revoked at the Authority Server, and nothing is held back any more.
    const revoked = await db.query(`select 1 from authorization_revocations where authorization_id = $1`, [oldId]);
    expect(revoked.rowCount, 'the old authorization is revoked').toBe(1);
    await until('nothing is held back', async () => {
      await call('POST', '/resync-gates');
      const h = await call('GET', '/api/mandate/held-back');
      return h.status === 200 && (h.json.held as unknown[]).length === 0 ? true : undefined;
    }, 90_000, 1_000);
    await until('the AI can use the new mandate', async () => (/records@/.test(await callTool(agent, 'list-authorizations', {})) ? true : undefined), 90_000, 1_000);
  } finally {
    await agent.close().catch(() => undefined);
  }
});

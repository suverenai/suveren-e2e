/**
 * A computer that sleeps longer than the gateway's sign-in lasts (one hour), against the REAL stack: Authority Server,
 * control plane, MCP server, the records connector, a device chain and a mandate given on the gateway itself.
 * Field observation 2027-01-01 (gateway 0.58.0): after a night's sleep every tool said the sign-in had ended until a person
 * unlocked the gateway, and the AI was told that mandates were "revoked" that nobody had revoked.
 *
 * Sleep is simulated: both gateway processes are stopped (SIGSTOP), the clock of every process moves on by more than an hour
 * (src/helpers/clock.ts), and they go on (SIGCONT). A relay in front of the Authority Server (src/helpers/sleep-relay.ts) decides
 * when its real answers arrive.
 *
 * Cases
 *   1. No network after the wake: the AI is told the gateway is reconnecting, never that a mandate was revoked; nothing runs.
 *      When the network is back the gateway signs in by itself, a gated call runs, and no mandate is announced as added.
 *   2. The exact order of the field: the old token is dropped, a request sent with it is answered 401 while the new sign-in is
 *      still on its way. The gateway stays unlocked and signs in by itself.
 *   3. A revocation that really happened (at the Authority Server, while the computer slept) IS told as revoked.
 *   4. Logout still locks, and nothing runs while locked.
 *
 * Seams: the enrolment code comes from a dashboard session row (src/helpers/phone-app.ts); on an Apple silicon Mac the control
 * plane is told it has no Touch ID (src/helpers/no-touch-id.cjs). Not covered: a real macOS sleep and its DarkWakes.
 */
import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { ChildProcess } from 'node:child_process';
import { execSync } from 'node:child_process';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import type pg from 'pg';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import { GW_DIR, PROFILES_DIR, RECORDS_DIST, RECORDS_INTEGRATION, ROOT, newSecret, recordTitles, stackEnv, type StackOptions } from '../src/helpers/gateway-stack.js';
import { connectDb, enrolmentCode, newPerson, until, type Person, type PhoneStack } from '../src/helpers/phone-app.js';
import { shiftedClock } from '../src/helpers/clock.js';
import { asRelay, type Relay } from '../src/helpers/sleep-relay.js';
import { e2ePort } from '../src/helpers/ports.js';

const BASE = Number(process.env.HAP_E2E_SIGNIN_SLEEP_BASE_PORT ?? e2ePort(19780));
const [AS_PORT, RELAY_PORT, CP_PORT, MCP_PORT] = [BASE, BASE + 1, BASE + 2, BASE + 3];
const PASSWORD = 'correct horse battery staple 42';
const SLEEP_S = 3700; // longer than the one-hour device session
const available = !!process.env.SUVEREN_DB_URL;

const pm = new ProcessManager();
const clock = shiftedClock();
let offset = 0;
const dataDir = mkdtempSync(join(tmpdir(), 'hap-e2e-sleep-'));
const cpUrl = `http://localhost:${CP_PORT}`;
const o: StackOptions = {
  dataDir, ports: { cp: CP_PORT, mcp: MCP_PORT }, secret: newSecret(), asUrl: `http://localhost:${RELAY_PORT}`,
  extraEnv: { ...clock.env, SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1' },
};
let relay: Relay;
let db: pg.Client;
let person: Person;
let stack: PhoneStack;
let cp: ChildProcess;
let mcp: ChildProcess;
let agent: Client;
let headers: Record<string, string>;
let log = '';
/** Every answer the AI got, in order: the change note comes once, so no answer may be thrown away unread. */
const said: string[] = [];
const authz: Record<string, string> = {};

async function start(name: string, script: string, port: number, extra: Record<string, string> = {}): Promise<ChildProcess> {
  const env = { ...stackEnv(o), ...extra };
  const p = await pm.startManaged(name, process.execPath, [script], { cwd: GW_DIR, env, healthUrl: `http://localhost:${port}/health`, port, fd3Secret: o.secret });
  p.stdout?.on('data', (d: Buffer) => { log += d.toString(); });
  p.stderr?.on('data', (d: Buffer) => { log += d.toString(); });
  return p;
}
async function page(method: 'GET' | 'POST', path: string, body?: unknown): Promise<{ status: number; json: any }> {
  const r = await fetch(`${cpUrl}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  return { status: r.status, json: await r.json().catch(() => null) };
}
async function unlock(): Promise<void> {
  const r = await fetch(`${cpUrl}/auth/unlock`, { method: 'POST', headers: { 'content-type': 'application/json', origin: cpUrl }, body: JSON.stringify({ password: PASSWORD }) });
  const body = await r.json() as { sessionToken?: string };
  expect(r.status, JSON.stringify(body)).toBe(200);
  const cookie = /suveren_page_session=([^;]+)/.exec(r.headers.get('set-cookie') ?? '')?.[1];
  headers = { 'content-type': 'application/json', origin: cpUrl, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': body.sessionToken! };
}
async function tool(name: string, args: Record<string, unknown> = {}): Promise<{ text: string; isError: boolean }> {
  const r = await agent.callTool({ name, arguments: args }, undefined, { timeout: 60_000 });
  const text = ((r.content ?? []) as Array<{ text?: string }>).map((x) => x.text ?? '').join('\n');
  said.push(text);
  return { text, isError: r.isError === true };
}
const health = async () => (await (await fetch(`${cpUrl}/health`)).json()) as { vaultUnlocked: boolean; session?: { lockedReason?: string } };
const signedIn = () => until('the gateway is signed in and the mandates are live', async () => (/records@/.test((await tool('list-authorizations')).text) ? true : undefined), 90_000, 1000);
const SLEEP = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
/** The computer sleeps for more than an hour: the processes stand still, the time goes on. */
async function sleepPastTheToken(whileAsleep?: () => Promise<void>): Promise<void> {
  for (const p of [cp, mcp]) process.kill(p.pid!, 'SIGSTOP');
  offset += SLEEP_S;
  await clock.set(offset);
  await whileAsleep?.();
  for (const p of [cp, mcp]) process.kill(p.pid!, 'SIGCONT');
}
async function give(title: string): Promise<string> {
  const area = join(PROFILES_DIR, 'records');
  expect(readdirSync(area).length).toBeGreaterThan(0);
  const request = {
    profile: 'records', limits: { read_access: 'unlimited', write_daily_max: 20, delete_access: 'none', archive_access: 'none' }, scope: {},
    intent: `Keep notes: ${title}.`, mode: 'automatic', ttlSeconds: 30 * 86_400, title, team: 'personal',
  };
  const prepared = await page('POST', '/api/mandate/prepare', request);
  expect(prepared.status, JSON.stringify(prepared.json)).toBe(200);
  const r = await page('POST', '/api/mandate/sign', { ...request, planHash: prepared.json.planHash, password: PASSWORD });
  expect(r.status, JSON.stringify(r.json)).toBe(200);
  return r.json.authorizationId as string;
}

describe.skipIf(!available)('the gateway after a sleep longer than its sign-in (real AS, real gateway, device keys)', () => {
  beforeAll(async () => {
    pm.buildGateway();
    if (!existsSync(RECORDS_DIST)) execSync('npm run build', { cwd: join(ROOT, 'hap-records-mcp'), stdio: 'pipe', timeout: 120_000 });
    await pm.startSP(AS_PORT, { name: 'as-sleep', env: { ...clock.env, SUVEREN_DEVICE_KEYS: 'on' } });
    relay = await asRelay(RELAY_PORT, `http://localhost:${AS_PORT}`);
    stack = { asUrl: `http://localhost:${AS_PORT}`, appUrl: '', lookalikeUrl: '', dbUrl: pm.asDatabaseUrl()! };
    db = await connectDb(stack);
    person = await newPerson(stack, 'Sleeper');
    const noTouch = `${clock.env.NODE_OPTIONS} --require ${JSON.stringify(join(import.meta.dirname, '..', 'src', 'helpers', 'no-touch-id.cjs'))}`;
    cp = await start('sleep-cp', 'apps/control-plane/dist/index.mjs', CP_PORT, { NODE_OPTIONS: noTouch });
    mcp = await start('sleep-mcp', 'apps/mcp-server/dist/http.mjs', MCP_PORT);
    const login = await fetch(`${cpUrl}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': person.apiKey }, body: '{}' });
    expect(login.status, await login.clone().text()).toBe(200);
    const set = await fetch(`${cpUrl}/auth/password/set`, { method: 'POST', headers: { 'content-type': 'application/json', origin: cpUrl, 'x-api-key': person.apiKey }, body: JSON.stringify({ password: PASSWORD }) });
    const body = await set.json() as { sessionToken?: string };
    expect(set.status, JSON.stringify(body)).toBe(200);
    headers = { 'content-type': 'application/json', origin: cpUrl, cookie: `suveren_page_session=${/suveren_page_session=([^;]+)/.exec(set.headers.get('set-cookie') ?? '')?.[1]}`, 'x-suveren-session': body.sessionToken! };
    const st = await page('POST', '/auth/device/setup/start', { label: 'Sleeping computer', checkKey: true, password: PASSWORD });
    expect(st.status, JSON.stringify(st.json)).toBe(200);
    const fin = await page('POST', '/auth/device/setup/finish', { setupId: st.json.setupId, enrolmentCode: await enrolmentCode(stack, db, person) });
    expect(fin.status, JSON.stringify(fin.json)).toBe(200);
    expect(fin.json.signedIn).toBe(true);
    const internal = new GatewayClient(`http://localhost:${MCP_PORT}`, o.secret);
    await internal.addIntegration(RECORDS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]);
    await internal.waitForIntegration('records');
    authz.keep = await give('Customer calls');
    authz.end = await give('Supplier calls');
    agent = new Client({ name: `sleep-${Date.now()}`, version: '1.0.0' }, { capabilities: {} });
    await agent.connect(new SSEClientTransport(new URL(`http://localhost:${MCP_PORT}/sse`)));
    await signedIn();
    const w = await tool('records__create_record', { title: 'Before the sleep', content: 'x', type: 'note' });
    expect(w.isError, w.text).toBe(false);
  }, 300_000);

  // A case that fails must not leave the next one without a network.
  afterEach(() => { relay.offline = false; relay.hold = undefined; });

  afterAll(async () => {
    for (const p of [cp, mcp]) { try { if (p?.pid) process.kill(p.pid, 'SIGCONT'); } catch { /* gone */ } }
    await agent?.close().catch(() => undefined);
    await db?.end().catch(() => undefined);
    await relay?.close();
    await pm.killAll();
    rmSync(dataDir, { recursive: true, force: true });
    if (process.env.HAP_E2E_KEEP_LOG) (await import('node:fs')).writeFileSync(process.env.HAP_E2E_KEEP_LOG, log);
  }, 60_000);

  it('1. no network after the wake: no mandate is called revoked, nothing runs, and the gateway comes back by itself', async () => {
    const first = said.length;
    await sleepPastTheToken(async () => { relay.offline = true; });
    await until('the old sign-in is dropped', async () => (/TELL THE USER|tell the user/.test((await tool('check-pending-commitments')).text) ? true : undefined), 60_000, 2000);
    await SLEEP(20_000); // the first new sign-in has failed by now
    await tool('list-authorizations');
    await tool('records__create_record', { title: 'While offline', content: 'x', type: 'note' });
    const answers = said.slice(first).join('\n');
    expect(answers).toMatch(/reconnecting by itself/);
    expect(answers).not.toMatch(/no longer accepts|has ended|Connect/);
    expect(answers).not.toMatch(/Mandates changed/);
    expect(await recordTitles(dataDir)).not.toContain('While offline');
    relay.offline = false;
    await signedIn();
    const back = await tool('records__create_record', { title: 'After the outage', content: 'x', type: 'note' });
    expect(back.isError, back.text).toBe(false);
    expect(said.slice(first).join('\n')).not.toMatch(/Mandates changed/);
  }, 400_000);

  it('2. a 401 for the old token while the new sign-in is on its way: the gateway stays unlocked and signs in by itself', async () => {
    if (!(await health()).vaultUnlocked) await unlock();
    await signedIn();
    const from = log.length;
    const first = said.length;
    let challenge!: () => void;
    const challenged = new Promise<void>((r) => { challenge = r; });
    let released = 0;
    relay.hold = (r) => {
      if (r.path === '/api/devices/challenge') { challenge(); return SLEEP(3000); } // the new sign-in is on its way for 3 s
      if (r.status === 401) { released++; return challenged.then(() => SLEEP(500)); } // the old token's answer arrives meanwhile
      return undefined;
    };
    try {
      await sleepPastTheToken();
      await Promise.race([challenged, SLEEP(60_000)]);
      await SLEEP(8_000);
    } finally { relay.hold = undefined; }
    await tool('check-pending-commitments');
    expect(released, 'the case needs at least one 401 in the window').toBeGreaterThan(0);
    expect(log.slice(from)).not.toContain('gateway LOCKED');
    expect((await health()).vaultUnlocked).toBe(true);
    await signedIn();
    const w = await tool('records__create_record', { title: 'After the window', content: 'x', type: 'note' });
    expect(w.isError, w.text).toBe(false);
    expect(said.slice(first).join('\n')).not.toMatch(/Mandates changed/);
  }, 300_000);

  it('3. a mandate really revoked while the computer slept is told as revoked, once', async () => {
    if (!(await health()).vaultUnlocked) await unlock();
    await signedIn();
    await tool('check-pending-commitments');
    await sleepPastTheToken(async () => {
      await db.query(`insert into authorization_revocations (authorization_id, revoked_by, revoked_at) values ($1, $2, $3)`, [authz.end, person.userId, Math.floor(Date.now() / 1000) + offset]);
    });
    const seen: string[] = [];
    await until('the AI is told', async () => { const t = (await tool('check-pending-commitments')).text; seen.push(t); return /revoked "Supplier calls"/.test(t) ? true : undefined; }, 120_000, 2000)
      .catch((e) => { throw new Error(`${e}\n${seen.join('\n---\n')}`); });
    expect(seen.join('\n')).not.toMatch(/Customer calls/);
    expect((await tool('check-pending-commitments')).text).not.toMatch(/Mandates changed/);
  }, 300_000);

  it('4. Logout still locks, nothing runs while locked, and no mandate is called revoked', async () => {
    await unlock(); // the page session went idle during the sleeps: the person enters the password on the page
    await signedIn();
    const before = await recordTitles(dataDir);
    const out = await page('POST', '/auth/logout', {});
    expect(out.status, JSON.stringify(out.json)).toBe(200);
    expect((await health()).vaultUnlocked).toBe(false);
    const r = await tool('records__create_record', { title: 'While locked', content: 'x', type: 'note' });
    expect(r.text).toMatch(/is locked because Logout was pressed/);
    expect(r.text).not.toMatch(/Mandates changed/);
    expect(await recordTitles(dataDir)).toEqual(before);
    // the unlock alone signs the gateway in again: no Connect is pressed
    await unlock();
    await signedIn();
  }, 200_000);
});

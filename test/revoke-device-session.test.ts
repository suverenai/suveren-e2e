/**
 * Revoking a mandate (POST /api/authorizations/:id/revoke) and how the caller signed in, against the REAL Authority
 * Server (`next start`, real Postgres, SUVEREN_DEVICE_KEYS=on and SUVEREN_API_KEY_RETIRE=on as in production), REAL
 * gateways built from source, and a real Chromium with a virtual WebAuthn authenticator for the AS dashboard.
 *
 * An account with a device chain revokes with a device session (its gateway, signed in with its device key) or from a
 * dashboard session opened by passkey. The API key, and a browser or gateway session the key opened, get 403 and
 * nothing is revoked. An account without a chain revokes as before.
 *
 * Cases
 *   1. A chain account WITHOUT a dashboard passkey (its key is not retired): the key, a key-opened browser session and
 *      a key-opened gateway session get 403; the AS dashboard's Revoke button, signed in with the key, says why and
 *      revokes nothing; the account's device session revokes.
 *   2. The same person after a dashboard passkey (approved by the device): the dashboard, signed in by passkey,
 *      revokes with its Revoke button.
 *   3. A team admin whose gateway set up device keys with its own set-up revokes a member's mandate through that
 *      gateway's page path (the team-admin Revoke button calls `POST /api/authorizations/:id/revoke` through the
 *      gateway's /api proxy, which carries the gateway's device session); the admin's API key gets 403 for the same.
 *   4. An account without a chain, on a real gateway signed in with the key: the page's give with `replaces`
 *      (the gateway revokes the replaced mandate itself) and the gateway's /api proxy revoke both succeed; the API key
 *      revokes too.
 *
 * Seams that are not HTTP (each a write into the throwaway database, as in test/stage-c-every-device and
 * test/api-key-retire): an email-link dashboard session row, needed for an enrolment code (nothing in a test can click
 * an email). Mandates of chain accounts are granted by a test-held device first (src/helpers/mandate-grant.ts), as the
 * Authority Server requires since stage B.
 *
 * Not covered here: a chain gateway's own give with Touch ID, including its `replaces` (CI computers have no check key;
 * a chain gateway's replacement is ended by the Authority Server inside /api/as/mandate and never calls this route;
 * the phone suite's give-on-phone change covers it). The gateway's retry loop for a failed replaced-revoke uses the
 * same AS credential as the /api proxy of case 3; it is not run separately here.
 *
 * Skips unless SUVEREN_DB_URL is set and the AS under test has the dashboard passkey routes and migration 037.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import pg from 'pg';
import { chromium, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { objectHash, signObject, type ChainEntry } from '@humanagencyp/hap-core/device-keys';
import type { MandatePayload } from '@humanagencyp/hap-core';

import { AS_DIR } from '../src/helpers/as-dir.js';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient, mintAuthorizationId } from '../src/helpers/sp-client.js';
import { e2ePort } from '../src/helpers/ports.js';
import { hashGateContent, computeBoundsHash, computeScopeHash, computeExecutionContextHash } from '../src/helpers/crypto.js';
import { PROFILE_V07, profileHashFor, loadProfile, newestProfileId } from '../src/helpers/profiles.js';
import { ControlPlaneClient, PROFILES_DIR, newSecret, startControlPlane, startMcpServer, type StackOptions } from '../src/helpers/gateway-stack.js';
import { checkOver, genesisEntry, headOf, newDevice, newRoot, signinBody, type Device, type Root } from '../src/helpers/device-chain.js';
import { grantMembersOf, newMandateId, signedGrant } from '../src/helpers/mandate-grant.js';

const AS_PORT = e2ePort(19735);
const AS_URL = `http://localhost:${AS_PORT}`;
const GW_A = { cp: e2ePort(19736), mcp: e2ePort(19737) };
const GW_L = { cp: e2ePort(19738), mcp: e2ePort(19739) };
const GATEWAY_HEADER = { 'x-suveren-gateway-version': '0.53.0' };
const PASSWORD = 'correct horse battery staple';
const REFUSAL = 'This account uses device keys: end the mandate in your Suveren Gateway, or sign in here with your passkey.';

const CHARGE = PROFILE_V07.charge;
const CHARGE_KEYS = ['profile', 'amount_max', 'amount_daily_max', 'amount_monthly_max', 'transaction_count_daily_max'];
const CUSTOMERS = newestProfileId('customers', PROFILES_DIR);
const CUSTOMER_LIMITS = { read_access: 'unlimited', export_access: 'none', write_daily_max: 5, delete_daily_max: 0, setup_daily_max: 0 };

const available = !!process.env.SUVEREN_DB_URL
  && existsSync(join(AS_DIR, 'src', 'app', 'api', 'passkeys', 'login', 'route.ts'))
  && (() => { try { return readdirSync(join(AS_DIR, 'migrations')).some((f) => f.startsWith('037_api_key_retire')); } catch { return false; } })();

const pm = new ProcessManager();
const sp = new SPClient(AS_URL);
const dirs: string[] = [];
let db: pg.Client;
let browser: Browser;

// ─── HTTP ────────────────────────────────────────────────────────────────────

interface Res { status: number; json: any; setCookie: string | null }
async function http(base: string, method: string, path: string, o: { token?: string; apiKey?: string; cookie?: string; body?: unknown; headers?: Record<string, string> } = {}): Promise<Res> {
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    'x-forwarded-for': `10.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`,
    ...(o.headers ?? {}),
  };
  if (o.token) headers.authorization = `Bearer ${o.token}`;
  if (o.apiKey) headers['x-api-key'] = o.apiKey;
  if (o.cookie) headers.cookie = o.cookie;
  const res = await fetch(`${base}${path}`, { method, headers, body: o.body === undefined ? undefined : JSON.stringify(o.body) });
  const text = await res.text();
  let json: any = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  return { status: res.status, json, setCookie: res.headers.get('set-cookie') };
}
const as = (method: string, path: string, o?: Parameters<typeof http>[3]) => http(AS_URL, method, path, o);
const show = (r: Res) => JSON.stringify(r.json);
const now = () => Math.floor(Date.now() / 1000);
const cookieOf = (r: Res) => /hap-session=([^;]+)/.exec(r.setCookie ?? '')?.[1];
const revokeAt = (base: string, id: string, o: Parameters<typeof http>[3]) =>
  http(base, 'POST', `/api/authorizations/${encodeURIComponent(id)}/revoke`, { ...o, body: { reason: 'e2e revoke' } });

async function revokedBy(id: string): Promise<string | null> {
  const r = await db.query<{ revoked_by: string }>('select revoked_by from authorization_revocations where authorization_id = $1', [id]);
  return r.rows[0]?.revoked_by ?? null;
}

// ─── People ──────────────────────────────────────────────────────────────────

interface Person { name: string; id: string; apiKey: string }
interface Chained extends Person { root: Root; dev: Device; tip: ChainEntry; token: string }

async function register(name: string): Promise<Person> {
  const r = await sp.register(name, `${name.toLowerCase().replace(/\W+/g, '-')}-${randomUUID().slice(0, 8)}@test.local`);
  return { name, id: r.user.id, apiKey: r.apiKey };
}

/** An email-link dashboard session (a database row: nothing in a test can click an email). */
async function emailLinkCookie(userId: string): Promise<string> {
  const token = randomUUID();
  await db.query(`insert into sessions (token, user_id, kind, created_at, expires_at, opened_by) values ($1, $2, 'email-link', $3, $4, 'email-link')`, [token, userId, now(), now() + 3600]);
  return `hap-session=${token}`;
}

async function enrolmentCodeFor(userId: string): Promise<string> {
  const r = await as('POST', '/api/enrolment-codes', { cookie: await emailLinkCookie(userId) });
  expect(r.status, show(r)).toBe(201);
  return r.json.code;
}

async function deviceToken(root: Root, dev: Device, tip: ChainEntry): Promise<string> {
  const ch = await as('POST', '/api/devices/challenge', { body: { key_id: dev.record.key_id } });
  expect(ch.status, show(ch)).toBe(200);
  const s = await as('POST', '/api/devices/session', { body: await signinBody(root, dev, await headOf(tip), ch.json) });
  expect(s.status, show(s)).toBe(200);
  return s.json.token as string;
}

/** A chain made here: one test-held device with a check key, a genesis, a device session. */
async function chain(p: Person): Promise<Chained> {
  const root = await newRoot();
  const dev = await newDevice();
  const g = await genesisEntry(root, dev);
  const r = await as('POST', '/api/devices/chain', { body: { entry: g, enrolment_code: await enrolmentCodeFor(p.id) } });
  expect(r.status, show(r)).toBe(201);
  return { ...p, root, dev, tip: g, token: await deviceToken(root, dev, g) };
}

/** A charge mandate of a chain account, granted on its device first (plan 4.4), then issued. Returns the authorization id. */
async function grantedMandate(p: Chained, groupId: string, title: string): Promise<string> {
  const bounds = { profile: CHARGE, amount_max: 500, amount_daily_max: 5000, amount_monthly_max: 50_000, transaction_count_daily_max: 50 };
  const request = {
    profile_id: CHARGE, profile_hash: profileHashFor(CHARGE, PROFILES_DIR), group_id: groupId, bounds,
    bounds_hash: computeBoundsHash(bounds, CHARGE_KEYS),
    scope_hash: computeScopeHash({ currency: 'EUR', action_type: 'charge' }, ['currency', 'action_type']),
    domain: 'owner', did: p.root.did, mandate_owners: [{ did: p.root.did }], commitment_mode: 'review',
    gate_content_hashes: hashGateContent({ intent: `Revoke e2e: ${title}.` }),
    execution_context_hash: computeExecutionContextHash(loadProfile(CHARGE, PROFILES_DIR) as { executionContextSchema?: unknown }),
    supported_versions: ['0.8', '0.7'],
    title,
  };
  const mandateId = newMandateId();
  const authorization = mintAuthorizationId();
  const expiresAt = now() + 86_400;
  const payload = {
    mandate_id: mandateId, version: '0.8', profile_id: request.profile_id, profile_hash: request.profile_hash,
    bounds_hash: request.bounds_hash, scope_hash: request.scope_hash, execution_context_hash: request.execution_context_hash,
    issuer: 'did:key:z', mandate_owners: [{ did: p.root.did }], gate_content_hashes: request.gate_content_hashes,
    commitment_mode: request.commitment_mode, issued_at: now(), expires_at: expiresAt,
  } as unknown as MandatePayload;
  const grant = await as('POST', `/api/mandates/${encodeURIComponent(mandateId)}/grants`, {
    token: p.token,
    body: await signedGrant({
      dev: p.dev, ownerDid: p.root.did, head: await headOf(p.tip), mandateId, version: 1,
      members: grantMembersOf(payload, { authorizationId: authorization, groupId, replaces: null, chainDids: [p.root.did] }),
    }),
  });
  expect(grant.status, show(grant)).toBe(201);
  const m = await as('POST', '/api/as/mandate', { token: p.token, body: { ...request, authorization_id: authorization, mandate_id: mandateId, mandate_version: 1, expires_at: expiresAt } });
  expect(m.status, show(m)).toBeLessThan(300);
  return m.json.authorization_id as string;
}

// ─── Gateways ────────────────────────────────────────────────────────────────

interface Gw { name: string; url: string; session?: { cookie: string; token: string } }

async function startGw(name: string, ports: { cp: number; mcp: number }): Promise<Gw> {
  const dataDir = mkdtempSync(join(tmpdir(), `hap-e2e-revoke-${name}-`));
  dirs.push(dataDir);
  const stack: StackOptions = { dataDir, ports, secret: newSecret(), asUrl: AS_URL, extraEnv: { SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_DEVICE_KEYS: 'on' } };
  await startControlPlane(pm, stack, `${name}-cp`);
  await startMcpServer(pm, stack, `${name}-mcp`);
  return { name, url: `http://localhost:${ports.cp}` };
}

/** Sign the gateway in with the account key, set the unlock password, keep the page session. */
async function loginAndLock(gw: Gw, apiKey: string): Promise<void> {
  const login = await new ControlPlaneClient(gw.url).login(apiKey);
  expect(login.status, JSON.stringify(login.body)).toBe(200);
  const res = await fetch(`${gw.url}/auth/password/set`, {
    method: 'POST', headers: { 'content-type': 'application/json', origin: gw.url, 'x-api-key': apiKey }, body: JSON.stringify({ password: PASSWORD }),
  });
  const body = (await res.json()) as { sessionToken?: string };
  expect(res.status, JSON.stringify(body)).toBe(200);
  const cookie = /suveren_page_session=([^;]+)/.exec(res.headers.get('set-cookie') ?? '')?.[1];
  expect(cookie, 'no page-session cookie').toBeTruthy();
  gw.session = { cookie: cookie!, token: body.sessionToken! };
}

function pageHeaders(gw: Gw): Record<string, string> {
  expect(gw.session, `${gw.name} has no page session`).toBeTruthy();
  return { origin: gw.url, cookie: `suveren_page_session=${gw.session!.cookie}`, 'x-suveren-session': gw.session!.token };
}

// ─── The AS dashboard in a browser ───────────────────────────────────────────

interface Browserish { context: BrowserContext; page: Page }

async function newBrowser(): Promise<Browserish> {
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  return { context, page };
}

async function signInWithKey(b: Browserish, apiKey: string): Promise<void> {
  await b.page.goto(`${AS_URL}/login`);
  { const k = b.page.getByTestId('api-key-signin'); if (await k.count()) await k.locator('summary').click(); }
  await b.page.fill('#apiKey', apiKey);
  await b.page.click('form button[type=submit]');
  await b.page.waitForURL(/\/dashboard/, { timeout: 30_000 });
}

async function signInWithPasskey(b: Browserish): Promise<void> {
  await b.context.clearCookies();
  await b.page.goto(`${AS_URL}/login`);
  await b.page.getByTestId('passkey-signin').getByRole('button').click();
  await b.page.waitForURL(/\/dashboard/, { timeout: 30_000 });
}

/** Create a dashboard passkey in the browser and have the person's device approve it. */
async function addDashboardPasskey(b: Browserish, p: Chained): Promise<void> {
  await b.page.goto(`${AS_URL}/dashboard/passkeys`);
  await b.page.getByTestId('passkey-register').getByRole('button').click();
  await b.page.getByTestId('passkey-pending').waitFor({ timeout: 30_000 });
  const requestId = (await b.page.getByTestId('passkey-request-id').textContent())!.trim();
  const credId = (await b.page.getByTestId('passkey-cred-id').textContent())!.trim();
  const head = await headOf(p.tip);
  const register = {
    typ: 'suveren-passkey-register', v: 1, root_did: p.root.did, key_id: p.dev.record.key_id, chain_seq: head.seq, chain_head: head.hash,
    request_id: requestId, cred_id: credId, rp_id: 'localhost', issued_at: now(),
  };
  const sig = await signObject(register as never, p.dev.seed);
  const check = await checkOver(p.dev.checkPriv, await objectHash(register as never));
  const ok = await as('POST', '/api/passkeys/register', { token: p.token, body: { register, sig, check } });
  expect(ok.status, show(ok)).toBe(201);
}

/** Press the dashboard's Revoke button on the row titled `title`; returns the alert text, if one came. */
async function pressRevoke(b: Browserish, title: string): Promise<string | null> {
  await b.page.goto(`${AS_URL}/dashboard/mandates`);
  const row = b.page.locator('tr', { hasText: title });
  await row.waitFor({ timeout: 30_000 });
  let alertText: string | null = null;
  const onDialog = async (d: import('@playwright/test').Dialog) => {
    if (d.type() === 'alert') alertText = d.message();
    await d.accept();
  };
  b.page.on('dialog', onDialog);
  try {
    const answered = b.page.waitForResponse((r) => r.url().includes('/revoke') && r.request().method() === 'POST', { timeout: 30_000 });
    await row.getByRole('button', { name: 'Revoke' }).click();
    await answered;
    await b.page.waitForTimeout(500);
  } finally {
    b.page.off('dialog', onDialog);
  }
  return alertText;
}

// ─── Suite ───────────────────────────────────────────────────────────────────

describe.skipIf(!available)('revoke needs a device session or a passkey dashboard for a device-key account (real AS, real gateways, real browser)', () => {
  beforeAll(async () => {
    pm.buildGateway();
    await pm.startSP(AS_PORT, {
      name: 'as-revoke',
      env: { SUVEREN_DEVICE_KEYS: 'on', SUVEREN_API_KEY_RETIRE: 'on', SUVEREN_DASHBOARD_ORIGIN: AS_URL, SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS: '1' },
    });
    db = new pg.Client({ connectionString: pm.asDatabaseUrl()! });
    await db.connect();
    browser = await chromium.launch({ headless: true, args: ['--disable-blink-features=AutomationControlled'] });
  }, 600_000);

  afterAll(async () => {
    await browser?.close().catch(() => undefined);
    await db?.end().catch(() => undefined);
    await pm.killAll();
    for (const d of dirs) rmSync(d, { recursive: true, force: true });
  }, 60_000);

  describe('cases 1 and 2: one person with a device chain, before and after a dashboard passkey', () => {
    let p: Chained;
    let b: Browserish;
    let personal = '';

    beforeAll(async () => {
      p = await chain(await register('Revoke Person'));
      personal = await sp.getPersonalGroupId(p.apiKey);
      b = await newBrowser();
    }, 120_000);
    afterAll(async () => { await b?.context.close().catch(() => undefined); });

    it('1. the API key, a key-opened browser session and a key-opened gateway session get 403; nothing is revoked', async () => {
      const id = await grantedMandate(p, personal, 'Key refused');
      const browserSession = await as('POST', '/api/auth/session', { apiKey: p.apiKey });
      expect(browserSession.status, show(browserSession)).toBe(200);
      const gatewaySession = await as('POST', '/api/auth/session', { apiKey: p.apiKey, headers: GATEWAY_HEADER });
      expect(gatewaySession.status, show(gatewaySession)).toBe(200);
      for (const how of [{ apiKey: p.apiKey }, { cookie: `hap-session=${cookieOf(browserSession)}` }, { cookie: `hap-session=${cookieOf(gatewaySession)}` }]) {
        const r = await revokeAt(AS_URL, id, how);
        expect(r.status, show(r)).toBe(403);
        expect(r.json).toEqual({ error: REFUSAL });
      }
      expect(await revokedBy(id)).toBeNull();
    });

    it('1. the dashboard signed in with the key: Revoke says why and revokes nothing', async () => {
      const id = await grantedMandate(p, personal, 'Dashboard key');
      await signInWithKey(b, p.apiKey);
      expect(await pressRevoke(b, 'Dashboard key')).toBe(REFUSAL);
      expect(await revokedBy(id)).toBeNull();
    }, 90_000);

    it('1. the account\'s device session revokes (201)', async () => {
      const id = await grantedMandate(p, personal, 'Device revokes');
      const r = await revokeAt(AS_URL, id, { token: p.token });
      expect(r.status, show(r)).toBe(201);
      expect(await revokedBy(id)).toBe(p.id);
    });

    it('2. after a dashboard passkey: the dashboard signed in by passkey revokes with its Revoke button', async () => {
      const id = await grantedMandate(p, personal, 'Passkey revokes');
      await addDashboardPasskey(b, p);
      await signInWithPasskey(b);
      const cookie = (await b.context.cookies()).find((c) => c.name === 'hap-session')!;
      const row = await db.query<{ kind: string; opened_by: string }>('select kind, opened_by from sessions where token = $1', [cookie.value]);
      expect(row.rows[0]).toEqual({ kind: 'browser', opened_by: 'passkey' });
      expect(await pressRevoke(b, 'Passkey revokes')).toBeNull();
      expect(await revokedBy(id)).toBe(p.id);
    }, 120_000);
  });

  describe('case 3: a team admin revokes a member\'s mandate through the admin\'s device-key gateway', () => {
    let admin: Person;
    let member: Chained;
    let teamId = '';
    let gw: Gw;

    beforeAll(async () => {
      admin = await register('Revoke Admin');
      const m0 = await register('Revoke Member');
      // The team first, while nobody has a chain (as test/stage-c-every-device).
      const team = await sp.createGroup(admin.apiKey, `Revoke Team ${Date.now()}`);
      teamId = team.group.id;
      await sp.joinGroup(m0.apiKey, team.inviteCode, admin.apiKey);
      // Charge is enabled for the team, the member may give it (a team profile needs an approver configuration).
      const cfg = await as('PUT', `/api/groups/${teamId}/profile-config/${encodeURIComponent(CHARGE)}`, {
        apiKey: admin.apiKey, body: { grantors: [m0.id], approvers: [m0.id], approvals: 1 },
      });
      expect(cfg.status, show(cfg)).toBeLessThan(300);
      member = await chain(m0);

      // The admin's real gateway: sign in with the key, set the password, then the gateway's own device-key set-up.
      gw = await startGw('gw-admin', GW_A);
      await loginAndLock(gw, admin.apiKey);
      const start = await http(gw.url, 'POST', '/auth/device/setup/start', { body: { label: 'Admin computer' }, headers: pageHeaders(gw) });
      expect(start.status, show(start)).toBe(200);
      const fin = await http(gw.url, 'POST', '/auth/device/setup/finish', { body: { setupId: start.json.setupId, enrolmentCode: await enrolmentCodeFor(admin.id) }, headers: pageHeaders(gw) });
      expect(fin.status, show(fin)).toBe(200);
      expect(fin.json.signedIn, show(fin)).toBe(true);
      const rootDid = await db.query<{ root_did: string | null }>('select root_did from users where id = $1', [admin.id]);
      expect(rootDid.rows[0].root_did).toBe(start.json.rootDid);
    }, 600_000);

    it('the admin\'s API key gets 403 for a member\'s mandate; nothing is revoked', async () => {
      const id = await grantedMandate(member, teamId, 'Member mandate A');
      const r = await revokeAt(AS_URL, id, { apiKey: admin.apiKey });
      expect(r.status, show(r)).toBe(403);
      expect(r.json).toEqual({ error: REFUSAL });
      expect(await revokedBy(id)).toBeNull();
    });

    it('the admin\'s gateway revokes it through its /api proxy, the team-admin Revoke button\'s call (201, revoked by the admin)', async () => {
      const id = await grantedMandate(member, teamId, 'Member mandate B');
      const r = await revokeAt(gw.url, id, { headers: pageHeaders(gw) });
      expect(r.status, show(r)).toBe(201);
      expect(await revokedBy(id)).toBe(admin.id);
      // 201 is itself the proof that the gateway's proxy carried its device session: a key-opened session of this
      // admin (the gateway's first sign-in made one) is refused with 403 by the same route (test above).
    });
  });

  describe('case 4: an account without a device chain, unchanged', () => {
    let p: Person;
    let gw: Gw;

    beforeAll(async () => {
      p = await register('Revoke Plain');
      gw = await startGw('gw-plain', GW_L);
      await loginAndLock(gw, p.apiKey);
    }, 300_000);

    const sign = (body: Record<string, unknown>) => http(gw.url, 'POST', '/api/mandate/sign', {
      headers: pageHeaders(gw),
      body: { team: 'personal', profile: CUSTOMERS, limits: CUSTOMER_LIMITS, scope: { contact_type: 'customer' }, intent: 'Revoke e2e, plain account.', mode: 'review', ttlSeconds: 3600, discloseIdentity: false, ...body },
    });

    it('the gateway\'s give with `replaces` revokes the replaced mandate itself', async () => {
      const first = await sign({ title: 'Plain first' });
      expect(first.status, show(first)).toBe(200);
      const second = await sign({ title: 'Plain second', limits: { ...CUSTOMER_LIMITS, write_daily_max: 3 }, replaces: first.json.authorizationId });
      expect(second.status, show(second)).toBe(200);
      expect(second.json.revokeError, show(second)).toBeUndefined();
      expect(await revokedBy(first.json.authorizationId)).toBe(p.id);
    }, 90_000);

    it('the gateway\'s /api proxy revokes (201)', async () => {
      const made = await sign({ title: 'Plain proxy' });
      expect(made.status, show(made)).toBe(200);
      const r = await revokeAt(gw.url, made.json.authorizationId, { headers: pageHeaders(gw) });
      expect(r.status, show(r)).toBe(201);
      expect(await revokedBy(made.json.authorizationId)).toBe(p.id);
    }, 60_000);

    it('the API key revokes (201)', async () => {
      const made = await sign({ title: 'Plain key' });
      expect(made.status, show(made)).toBe(200);
      const r = await revokeAt(AS_URL, made.json.authorizationId, { apiKey: p.apiKey });
      expect(r.status, show(r)).toBe(201);
    }, 60_000);
  });
});

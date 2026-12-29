/**
 * Leaving and removal, end to end (team approval S2): THREE real gateways (control plane + MCP server, each its own data folder and
 * device chain), the real Authority Server (device keys on), the real records connector, real browsers on the gateway pages and on
 * the Authority Server's dashboard.
 *
 * A team of three on a signed member list: Anna (admin, owner of the mandate), Ben and Cora (colleagues who may approve above the cap).
 *   1. The dashboard offers no "Disable" for a person the list names; a note names the admin's gateway as the place (and the Authority
 *      Server refuses the old route with LIST_REQUIRED).
 *   2. REMOVAL. Ben approves the owner's waiting action while the owner's MCP server is down (the approval is stored, the action has not run).
 *      Anna removes Ben on her Team page (a signed removal, a new list version). The owner's gateway comes back: the action does NOT run
 *      and no ticket is issued (the Authority Server no longer counts Ben at the ticket); the Authority Server refuses Ben's later decision;
 *      a new action above the cap is refused at filing (the mandate still names Ben; the owner gives it again).
 *   3. LEAVE. Cora does the same with her own signed leave on her Team page (no touch, no admin). Her approval does not run the action either.
 *      No mandate naming her is signed (the Authority Server's eligible approvers leave out a person who left); after the owner's gateway
 *      refreshes, her leave counts before the admin signed anything. The admin's gateway offers "Cora left"
 *      and signs the removal.
 *   4. RE-ADD. The admin cannot reactivate Ben in the dashboard (409 LIST_REQUIRED: it would undo a signed removal without a signature). Ben asks
 *      to join again; membership comes back only through a list the admin signs, and trust with it. Ben's own gateway, after its refresh, says he is not on the list; he signs a NEW anchor (the old one is
 *      spent); the admin signs a new list; only then is he an approver again.
 *
 * Seams: the owner's MCP server is stopped and started (the AI cannot run an approved action while it is down); after the restart the owner
 * unlocks over the API and her later admin steps (removing Cora, adding Ben) use the page's own routes, because a second browser unlock on
 * that gateway does not finish in this harness. Not covered: the 5 and 15 minute windows are not waited for (the clocked unit tests in
 * control-plane/src/__tests__/team-trust.test.ts cover them); the phone; Windows Hello; the owner's gateway refusing on a removed colleague's
 * decision when the Authority Server does NOT (that needs a dishonest server; the gateway's own re-check is another change).
 */
import { test, expect, type Page } from '@playwright/test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import type pg from 'pg';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ProcessManager } from '../../src/helpers/process-manager';
import { GW_DIR, PROFILES_DIR, RECORDS_INTEGRATION, newSecret, recordTitles, startControlPlane, startMcpServer, type StackOptions } from '../../src/helpers/gateway-stack';
import { GatewayClient } from '../../src/helpers/gateway-client';
import { buildEntry, entryHash, rootKeyFromRecoveryCode, signEntry, verifyChain, type ChainEntry } from '@humanagencyp/hap-core/device-keys';
import { assertion, newPhone, type Phone } from '../../src/helpers/phone-passkey';
import { e2ePort } from '../../src/helpers/ports';
import { codeOf, connectDb, enrolmentCode, http, newPerson, show, stackFromEnv, until, type PhoneStack, type Person } from '../../src/helpers/phone-app';

const helper = process.env.HAP_E2E_HELPER_APP;
const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
const HAS_PASSWORD_CHECK = existsSync(join(GW_DIR, 'apps', 'control-plane', 'src', 'lib', 'password-check.ts'));
const NO_TOUCH_ID_HERE = process.platform !== 'darwin' || process.arch !== 'arm64';
/** How this computer's check is given: Touch ID (the debug helper), the unlock password (no Touch ID here), or neither can run here. */
const MODE: 'touch' | 'password' | null = helper ? 'touch' : HAS_PASSWORD_CHECK && NO_TOUCH_ID_HERE ? 'password' : null;

test.skip(!!unavailable, `chain gateway not available: ${unavailable}`);
test.skip(!MODE, 'a check key is needed: the password check key (a computer without Touch ID: Linux CI) or the debug unlock helper (HAP_E2E_HELPER_APP)');
test.skip(({ browserName }) => browserName !== 'chromium', 'the gateway page is the same in every browser');
// The gateway page refuses sign-in and approvals in a browser that says it is automated.
test.use({ launchOptions: { args: ['--disable-blink-features=AutomationControlled'] } });
test.describe.configure({ mode: 'serial' });

const PASSWORD = 'correct horse battery staple 42';
// Outside the machine's lanes and the other phone-suite gateways (19680/81, 19690+, 19940-46, 19950+, 19970+).
const BASE_PORT = e2ePort(19975);
const SHOTS = process.env.HAP_E2E_SHOTS_DIR;

let stack: PhoneStack;
let db: pg.Client;
const pm = new ProcessManager();
const dirs: string[] = [];
let nextPort = BASE_PORT;

test.beforeAll(async () => {
  if (unavailable || !MODE) return;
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
interface Gw { name: string; url: string; mcpUrl: string; stack: StackOptions; headers: Record<string, string>; dataDir: string }
const showRes = (r: Res): string => `${r.status} ${JSON.stringify(r.json)}`;

async function newGateway(p: Person, name: string): Promise<Gw> {
  const dataDir = mkdtempSync(join(tmpdir(), `hap-e2e-leaving-${name}-`));
  dirs.push(dataDir);
  const ports = { cp: nextPort++, mcp: nextPort++ };
  const so: StackOptions = {
    dataDir, ports, secret: newSecret(), asUrl: stack.asUrl,
    extraEnv: {
      SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_APP_ORIGIN: stack.appUrl, SUVEREN_DEVICE_KEYS: 'on',
      ...(helper ? { SUVEREN_HELPER_APP: helper, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' } : {}),
    },
  };
  await startControlPlane(pm, so, `${name}-cp`);
  await startMcpServer(pm, so, `${name}-mcp`);
  const url = `http://localhost:${ports.cp}`;
  const login = await fetch(`${url}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': p.apiKey }, body: '{}' });
  expect(login.status, await login.clone().text()).toBe(200);
  const set = await fetch(`${url}/auth/password/set`, { method: 'POST', headers: { 'content-type': 'application/json', origin: url, 'x-api-key': p.apiKey }, body: JSON.stringify({ password: PASSWORD }) });
  const body = (await set.json()) as { sessionToken?: string };
  expect(set.status, JSON.stringify(body)).toBe(200);
  const cookie = /suveren_page_session=([^;]+)/.exec(set.headers.get('set-cookie') ?? '')?.[1];
  expect(cookie, 'no page-session cookie').toBeTruthy();
  return { name, url, mcpUrl: `http://localhost:${ports.mcp}`, stack: so, dataDir, headers: { 'content-type': 'application/json', origin: url, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': body.sessionToken! } };
}

async function call(gw: Gw, method: 'GET' | 'POST', path: string, body?: unknown): Promise<Res> {
  const res = await fetch(`${gw.url}${path}`, { method, headers: gw.headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let json: any = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text.slice(0, 500) }; }
  return { status: res.status, json };
}

/** The password goes in the body where the check key is the password; a Touch ID computer needs none. */
const withCheck = <T extends object>(body: T): T & { password?: string } => (MODE === 'password' ? { ...body, password: PASSWORD } : body);

async function setUp(gw: Gw, p: Person): Promise<{ rootDid: string; recoveryCode: string }> {
  const start = await call(gw, 'POST', '/auth/device/setup/start', withCheck({ label: 'Office computer', checkKey: true }));
  expect(start.status, showRes(start)).toBe(200);
  const fin = await call(gw, 'POST', '/auth/device/setup/finish', { setupId: start.json.setupId, enrolmentCode: await enrolmentCode(stack, db, p) });
  expect(fin.status, showRes(fin)).toBe(200);
  expect(fin.json.signedIn, showRes(fin)).toBe(true);
  return { rootDid: start.json.rootDid as string, recoveryCode: start.json.recoveryCode as string };
}

/** A second device joins the person's chain by a root-signed `add` (a seam, as the colleague spec does): the admin keeps two devices that can sign before she starts the list. */
async function admitSecondDevice(p: Person, recoveryCode: string, phone: Phone): Promise<void> {
  const root = await rootKeyFromRecoveryCode(recoveryCode);
  const entries = (await db.query(`select entry from device_chain_entries where user_id = $1 order by seq`, [p.userId])).rows.map((x: { entry: ChainEntry }) => x.entry);
  const state = await verifyChain({ expectedRootDid: root.did, entries });
  const e = buildEntry({ root_did: root.did, seq: state.head.seq + 1, prev: state.head.hash, op: 'add', created_at: Math.floor(Date.now() / 1000), signer: 'root', device: phone.record });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, 'root', root.privateSeed), await signEntry(e, phone.record.key_id, phone.seed)];
  e.checks = [{ by: phone.record.key_id, check: await assertion(phone, h) }];
  await verifyChain({ expectedRootDid: root.did, entries: [...entries, e] });
  const d = e.device!;
  await db.query(`insert into device_chain_entries (user_id, seq, entry_hash, entry, stored_at) values ($1, $2, $3, $4::jsonb, $5)`, [p.userId, e.seq, h, JSON.stringify(e), Math.floor(Date.now() / 1000)]);
  await db.query(
    `insert into devices (key_id, user_id, sign_pub, read_pub, kind, label, "check", added_seq, removed_seq) values ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, null)`,
    [d.key_id, p.userId, d.sign_pub, d.read_pub, d.kind, d.label, d.check ? JSON.stringify(d.check) : null, e.seq],
  );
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
      if (await next.isEnabled().catch(() => false)) { await next.click({ timeout: 5_000 }).catch(() => undefined); continue; }
      await page.getByTestId('approval-later').click({ timeout: 5_000 }).catch(() => undefined);
    }
    await goInPage(page, '/approvals');
    await page.waitForTimeout(1_500);
    const row = page.locator(`[data-testid="approval-row"][data-proposal-id="${id}"] button`).first();
    if (!(await card.isVisible().catch(() => false)) && (await row.isVisible({ timeout: 3_000 }).catch(() => false))) await row.click({ timeout: 5_000 }).catch(() => undefined);
  }
  await expect(card).toBeVisible({ timeout: 30_000 });
  return card;
}
const shotter = (page: Page, who: string, info: { outputPath: (n: string) => string; attach: (n: string, o: { path: string; contentType: string }) => Promise<void> }) => async (name: string) => {
  const path = SHOTS ? join(SHOTS, `${who}-${name}.png`) : info.outputPath(`${who}-${name}.png`);
  if (SHOTS) mkdirSync(SHOTS, { recursive: true });
  await page.screenshot({ path, fullPage: true });
  await info.attach(`${who}-${name}`, { path, contentType: 'image/png' });
};
/** Where the check is given on this computer: the unlock password typed in `scope`, or nothing (Touch ID asks by itself). */
async function giveCheck(scope: Page | ReturnType<Page['locator']>): Promise<void> {
  if (MODE !== 'password') return;
  const field = scope.locator('input[type="password"]').first();
  await expect(field, 'the unlock password is asked for where Touch ID would be').toBeVisible({ timeout: 60_000 });
  await field.fill(PASSWORD);
}
const digits = (s: string | null): string => (s ?? '').replace(/\D/g, '');
/** The identity code the page shows for its own person (read by the test as two people would read it to each other). */
async function ownCode(scope: Page | ReturnType<Page['locator']>): Promise<string> {
  const el = scope.getByTestId('join-code-own').first();
  await expect(el).toBeVisible({ timeout: 30_000 });
  return digits(await el.textContent());
}

// ─── The AI ───────────────────────────────────────────────────────────────────────

/** The real records connector, declared by the test under the `charge` profile: create_record with an amount is a "charge". */
const PAYMENTS_INTEGRATION = {
  ...RECORDS_INTEGRATION, id: 'payments', name: 'Payments (the records connector, declared under the charge profile)', profile: 'charge',
  toolGating: {
    default: { executionMapping: {}, staticExecution: { action_type: 'unclassified' } },
    overrides: {
      // the connector has no amount: the NUMBER OF TAGS of a record stands for it (the length of the list), a stand-in only for the shape
      create_record: { executionMapping: { tags: { field: 'amount', transform: 'length' } }, staticExecution: { action_type: 'charge', currency: 'EUR' } },
      list_records: { category: 'read', boundField: 'read_access', requiredValue: 'unlimited' },
      get_record: { category: 'read', boundField: 'read_access', requiredValue: 'unlimited' },
      search_records: { category: 'read', boundField: 'read_access', requiredValue: 'unlimited' },
      export_records: { category: 'disabled' },
    },
  },
};

/** A list of `n` tags: the stand-in for an amount of `n` (see PAYMENTS_INTEGRATION). */
const tagsOf = (n: number): string[] => Array.from({ length: n }, (_, i) => `t${i}`);

async function callTool(agent: Client, name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const r = await agent.callTool({ name, arguments: args }, undefined, { timeout: 120_000 });
  const content = (r.content ?? []) as Array<{ type: string; text?: string }>;
  return { text: content.map((x) => x.text ?? '').join('\n'), isError: r.isError === true };
}

function newestProfileId(area: string): string {
  const dir = join(PROFILES_DIR, area);
  const versions = readdirSync(dir).filter((f) => f.endsWith('.profile.json')).map((f) => f.replace('.profile.json', ''));
  versions.sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  return JSON.parse(readFileSync(join(dir, `${versions.at(-1)!}.profile.json`), 'utf8')).id as string;
}


// ═══════════════════════════════════════════════════════════════════════════════════

/** Put a member on the admin's list over the gateways' own routes (the page's steps; the page itself is covered by the colleague spec). */
async function addToList(gwAdmin: Gw, gwMember: Gw, teamId: string, member: Person): Promise<number> {
  const mv = await call(gwMember, 'GET', `/api/team-join/member/${teamId}`);
  expect(mv.status, showRes(mv)).toBe(200);
  const av = await call(gwAdmin, 'GET', `/api/team-join/admin/${teamId}`);
  expect(av.status, showRes(av)).toBe(200);
  const c1 = await call(gwMember, 'POST', `/api/team-join/member/${teamId}/check`, { code: av.json.yourCode });
  expect(c1.json?.match, showRes(c1)).toBe(true);
  const a1 = await call(gwMember, 'POST', `/api/team-join/member/${teamId}/anchor`, withCheck({}));
  expect(a1.status, showRes(a1)).toBe(200);
  const c2 = await call(gwAdmin, 'POST', `/api/team-join/admin/${teamId}/${member.userId}/check`, { code: mv.json.yourCode });
  expect(c2.json?.match, showRes(c2)).toBe(true);
  const added = await call(gwAdmin, 'POST', `/api/team-join/admin/${teamId}/${member.userId}/add`, withCheck({}));
  expect(added.status, showRes(added)).toBe(200);
  return added.json.version as number;
}

const memberStatusOf = (r: { rows: Array<{ status: string | null }> }): string => r.rows[0]?.status ?? 'active';
const proposalIdOf = (text: string): string => {
  const id = /Proposal ID: (\S+?)\./.exec(text)?.[1];
  expect(id, text).toBeTruthy();
  return id!;
};

test('removal, leave and re-adding a colleague, through real gateways', async ({ browser }, testInfo) => {
  test.setTimeout(Number(process.env.HAP_E2E_LEAVING_TIMEOUT ?? 900_000));
  const t0 = Date.now();
  const T = (label: string) => console.error(`[T +${Math.round((Date.now() - t0) / 1000)}s] ${label}`);
  const alice = await newPerson(stack, 'Anna Admin');
  const bob = await newPerson(stack, 'Ben Colleague');
  const carol = await newPerson(stack, 'Cora Colleague');
  const gwA = await newGateway(alice, 'tl-alice');
  const gwB = await newGateway(bob, 'tl-bob');
  const gwC = await newGateway(carol, 'tl-carol');
  const aliceSetup = await setUp(gwA, alice);
  await setUp(gwB, bob);
  await setUp(gwC, carol);

  // The team, as an older server makes it; then the admin starts the list and adds both colleagues (version 1, 2, 3).
  const made = await http(stack.asUrl, 'POST', '/api/groups', { apiKey: alice.apiKey, body: { name: `Leaving ${Date.now()}` } });
  expect(made.status, show(made)).toBe(201);
  const teamId = made.json.group.id as string;
  const teamName = made.json.group.name as string;
  for (const p of [bob, carol]) {
    const join = await http(stack.asUrl, 'POST', '/api/groups/join', { apiKey: p.apiKey, body: { inviteCode: made.json.inviteCode } });
    expect(join.status, show(join)).toBe(202);
    const ok = await http(stack.asUrl, 'POST', `/api/groups/${teamId}/requests/${p.userId}`, { apiKey: alice.apiKey, body: { action: 'confirm' } });
    expect(ok.status, show(ok)).toBe(200);
  }
  for (const g of [gwA, gwB, gwC]) expect((await call(g, 'POST', '/resync-gates')).status).toBe(200);
  await admitSecondDevice(alice, aliceSetup.recoveryCode, await newPhone(stack.appUrl));
  const started = await call(gwA, 'POST', `/api/team-join/admin/${teamId}/start`, withCheck({}));
  expect(started.status, showRes(started)).toBe(200);
  expect(await addToList(gwA, gwB, teamId, bob)).toBe(2);
  expect(await addToList(gwA, gwC, teamId, carol)).toBe(3);
  const versions = async () => (await db.query(`select version from team_member_lists where team_id = $1 order by version`, [teamId])).rows.map((r: { version: number }) => r.version);
  expect(await versions()).toEqual([1, 2, 3]);
  T('team of three on list version 3');

  const charge = newestProfileId('charge');
  const setTeam = async (approvers: string[]) => {
    const r = await http(stack.asUrl, 'PUT', `/api/groups/${teamId}/profile-config/${encodeURIComponent(charge)}`, {
      apiKey: alice.apiKey, body: { grantors: [alice.userId], approvers, approvals: 1, caps: { amount_max: { value: 5, kind: 'approval' } } },
    });
    expect(r.status, show(r)).toBe(200);
  };
  await setTeam([bob.userId, carol.userId]);
  const REQUEST = {
    profile: 'charge', limits: { read_access: 'unlimited', amount_max: 20, amount_daily_max: 200, amount_monthly_max: 1000, charge_daily_max: 10, manage_daily_max: 0 },
    scope: { currency: 'EUR' }, intent: 'Pay the supplier invoices of the team.', mode: 'automatic', ttlSeconds: 3600, title: 'Supplier payments', team: teamId,
  };
  const prepared = await call(gwA, 'POST', '/api/mandate/prepare', REQUEST);
  expect(prepared.status, showRes(prepared)).toBe(200);
  expect(prepared.json.blocked, showRes(prepared)).toBeFalsy();
  const signed = await call(gwA, 'POST', '/api/mandate/sign', withCheck({ ...REQUEST, planHash: prepared.json.planHash }));
  expect(signed.status, showRes(signed)).toBe(200);
  let authorizationId = signed.json.authorizationId as string;
  const internal = new GatewayClient(gwA.mcpUrl, gwA.stack.secret);
  await internal.addIntegration(PAYMENTS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]);
  await internal.waitForIntegration('payments');

  const pageA = await (await browser.newContext()).newPage();
  const pageB = await (await browser.newContext()).newPage();
  const pageC = await (await browser.newContext()).newPage();
  const pageAs = await (await browser.newContext({ ignoreHTTPSErrors: true })).newPage();
  const shotA = shotter(pageA, 'admin', testInfo);
  const shotB = shotter(pageB, 'ben', testInfo);
  const shotC = shotter(pageC, 'cora', testInfo);
  const shotD = shotter(pageAs, 'dashboard', testInfo);
  let agent: Client | null = null;
  const connectAgent = async (gw: Gw): Promise<Client> => {
    const c = new Client({ name: 'team-leaving-ai', version: '1.0.0' }, { capabilities: {} });
    await c.connect(new SSEClientTransport(new URL(`${gw.mcpUrl}/sse`)));
    await until('the payment mandate is live for the AI', async () => (/charge@/.test((await callTool(c, 'list-authorizations', {})).text) ? true : undefined), 60_000, 1_000);
    return c;
  };
  const receipts = async () => (await db.query(`select count(*)::int as n from receipts where authorization_id = $1`, [authorizationId])).rows[0].n as number;
  const proposalRow = async (id: string) => (await db.query(`select status, approved_by, pending_approvers, execution_result from proposals where id = $1`, [id])).rows[0] as { status: string; pending_approvers: string[] | null; approved_by: Record<string, unknown> | null; execution_result: unknown };
  /** The owner's gateway goes down (the AI's connection with it), so an approved action cannot run until it is back. */
  let mcpName = 'tl-alice-mcp';
  let restarts = 0;
  const ownerMcpDown = async () => { await agent?.close().catch(() => undefined); agent = null; await pm.stopProcess(mcpName); };
  const ownerMcpUp = async () => {
    mcpName = `tl-alice-mcp-${++restarts}`;
    await startMcpServer(pm, gwA.stack, mcpName);
    // The control plane hands the unlocked session to the MCP server when the person unlocks; a restarted MCP server has none yet.
    const unlock = await fetch(`${gwA.url}/auth/unlock`, { method: 'POST', headers: { 'content-type': 'application/json', origin: gwA.url }, body: JSON.stringify({ password: PASSWORD }) });
    expect(unlock.status, 'the owner unlocks again after her MCP server came back').toBe(200);
    // Her page session after that unlock (used for the API calls and for a new browser window).
    const ub = (await unlock.json().catch(() => ({}))) as { sessionToken?: string };
    const uc = /suveren_page_session=([^;]+)/.exec(unlock.headers.get('set-cookie') ?? '')?.[1];
    if (uc) gwA.headers = { ...gwA.headers, cookie: `suveren_page_session=${uc}`, ...(ub.sessionToken ? { 'x-suveren-session': ub.sessionToken } : {}) };
    await internal.addIntegration(PAYMENTS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]).catch(() => undefined);
    await internal.waitForIntegration('payments');
    agent = await connectAgent(gwA);
  };
  const approveOnPage = async (page: Page, proposalId: string) => {
    page.on('response', async (r) => { if (r.status() >= 400 && !/profile-config/.test(r.url())) console.error(`[HTTP ${r.status()}] ${r.url().replace(/^https?:\/\/[^/]+/, '')} ${(await r.text().catch(() => '')).slice(0, 300)}`); });
    // The card is drawn again whenever the list refreshes: find it again and press once the button is on.
    let pressed = false;
    let cardMissing = false;
    for (let attempt = 0; attempt < 6 && !pressed; attempt++) {
      try {
        // After the first try (a card of an earlier action may stay open on the page, showing its result): a fresh load of the page.
        if (attempt > 0 && cardMissing) {
          await page.goto(`${new URL(page.url()).origin}/approvals`);
          const field = page.locator('#unlock-password');
          if (await field.waitFor({ state: 'visible', timeout: 5_000 }).then(() => true, () => false)) {
            await field.fill(PASSWORD);
            await field.press('Enter');
            await expect(page.locator('.page-title').first()).toBeVisible({ timeout: 60_000 });
          }
        }
        await goInPage(page, '/approvals');
        const card = await openCard(page, proposalId);
        await giveCheck(card);   // in password mode the button is on only once the unlock password is typed
        await expect(card.getByTestId('btn-approve')).toBeEnabled({ timeout: 30_000 });
        await card.getByTestId('btn-approve').click({ timeout: 30_000 });
        pressed = true;
      } catch (e) { cardMissing = /approval-card/.test(String(e)); console.error(`[approve attempt ${attempt}] ${String(e).slice(0, 160)}`); }
    }
    expect(pressed, 'the approve button was pressed').toBe(true);
    await until(`proposal ${proposalId} is approved at the Authority Server`, async () => (['committed', 'executed'].includes((await proposalRow(proposalId)).status) ? true : undefined), 90_000, 1_000);
  };

  try {
    agent = await connectAgent(gwA);

    // ── 1. The dashboard: a listed person is not removed there ─────────────────────────
    await pageAs.goto(`${stack.asUrl}/login`);
    { const k = pageAs.getByTestId('api-key-signin'); if (await k.count()) await k.locator('summary').click(); }
    await pageAs.locator('input#apiKey').fill(alice.apiKey);
    await pageAs.click('form button[type=submit]');
    await pageAs.waitForURL((u) => u.toString().includes('/dashboard'), { timeout: 30_000 });
    await pageAs.goto(`${stack.asUrl}/dashboard/groups/${teamId}`);
    await expect(pageAs.getByTestId('member-listed-note').first(), 'a listed person has no Disable button, a note names the gateway').toBeVisible({ timeout: 30_000 });
    await expect(pageAs.getByRole('button', { name: 'Disable' }), 'no Disable button for a person the list names').toHaveCount(0);
    await shotD('1-listed-members');
    const legacy = await http(stack.asUrl, 'POST', `/api/groups/${teamId}/members/${bob.userId}/disable`, { apiKey: alice.apiKey });
    expect(legacy.status, show(legacy)).toBe(409);
    expect(legacy.json?.code, show(legacy)).toBe('LIST_REQUIRED');
    // The hard remove ("remove from the team", used for accounts that are gone) refuses a listed person the same way.
    const hard = await http(stack.asUrl, 'DELETE', `/api/groups/${teamId}/members/${bob.userId}`, { apiKey: alice.apiKey });
    expect(hard.status, show(hard)).toBe(409);
    expect(hard.json?.code, show(hard)).toBe('LIST_REQUIRED');

    T('1 dashboard checked');
    // ── 2. REMOVAL of Ben ──────────────────────────────────────────────────────────────
    const big1 = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Invoice one', content: 'x', tags: tagsOf(12) });
    const p1 = proposalIdOf(big1.text);
    const big1b = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Invoice two', content: 'x', tags: tagsOf(13) });
    const p2 = proposalIdOf(big1b.text);
    // Each colleague's gateway verifies the team's list itself before it decides (the Team page does the same when it is opened).
    for (const g of [gwB, gwC]) expect((await call(g, 'GET', '/api/mandate/team-trust?refresh=1')).json.state).toBe('verified');
    await ownerMcpDown();
    await approveOnPage((await openPage(pageB, gwB), pageB), p1);
    const before = await proposalRow(p1);
    expect(Object.keys(before.approved_by ?? {})).toEqual([bob.userId]);
    const ticketsBefore = await receipts();
    T('2 ben approved while the owner gateway is down');

    await openPage(pageA, gwA);
    await goInPage(pageA, '/team');
    const removeCard = pageA.getByTestId('changes-remove-member');
    await expect(removeCard).toBeVisible({ timeout: 60_000 });
    await removeCard.getByTestId('changes-remove-choose').selectOption({ label: bob.name });
    await shotA('1-remove-ben');
    if (MODE === 'password') await pageA.locator('#team-changes-password').fill(PASSWORD);   // the unlock password: one field above the Team changes card
    await removeCard.getByTestId('changes-remove-member-button').click();
    await expect(pageA.getByTestId('changes-result')).toContainText(/removed/i, { timeout: 60_000 });
    await shotA('2-ben-removed');
    expect(await versions(), 'the removal is a new list version').toEqual([1, 2, 3, 4]);
    const benNow = (await db.query(`select status, disabled_by from group_members where group_id = $1 and user_id = $2`, [teamId, bob.userId])).rows[0];
    expect(benNow.status).toBe('disabled');
    expect(benNow.disabled_by, 'removed by the admin').toBe(alice.userId);
    // AS 0.6.x (security review 4b): the approved action whose only approval was Ben's is closed AT THE REMOVAL, with the approved
    // sentence, before any gateway asks for its ticket.
    const p1AtRemoval = (await db.query(`select status, refusal from proposals where id = $1`, [p1])).rows[0] as { status: string; refusal: { code?: string; message?: string } | null };
    expect(p1AtRemoval.status, 'closed at the removal, not left for the ticket').toBe('refused');
    expect(p1AtRemoval.refusal?.message).toBe('An approval on this action came from someone who is no longer in the team, so it no longer counts. Nothing ran.');
    // Walkthrough finding 7: the waiting action no longer names Ben among the people who may decide it; Cora can, so it stays open.
    const p2AtRemoval = await proposalRow(p2);
    expect(p2AtRemoval.status).toBe('pending');
    expect(p2AtRemoval.pending_approvers, 'only Cora may decide it now').toEqual([carol.userId]);

    await ownerMcpUp();
    // What the AI is told about the waiting action: one colleague can approve it, not two.
    const p2Said = await callTool(agent!, 'check-pending-commitments', { proposal_id: p2 });
    T(`2 the AI is told about the waiting action: ${p2Said.text.slice(0, 300)}`);
    expect(p2Said.text, 'still waiting').toMatch(/PENDING/);
    expect(p2Said.text, 'one colleague left who can approve').toMatch(/\b1 colleague\b/);
    expect(p2Said.text, 'never the removed one counted').not.toMatch(/2 colleagues/);
    // The approved action does not run: the Authority Server no longer counts Ben's decision at the ticket. It does NOT close the action for
    // good: Cora can still decide it, so the proposal falls back to waiting (Ben's approval taken back) and nothing ran.
    await new Promise((r) => setTimeout(r, 20_000));
    expect(await recordTitles(gwA.dataDir), 'the action approved by a removed colleague did not run').not.toContain('Invoice one');
    expect(await receipts(), 'no ticket was issued on the removed colleague\'s decision').toBe(ticketsBefore);
    const after = await proposalRow(p1);
    T(`2 after restart: proposal ${after.status} approved_by ${JSON.stringify(Object.keys(after.approved_by ?? {}))}`);
    expect(after.status, 'closed, not run: the removed colleague\'s approval no longer counts and the owner\'s gateway asks again').toBe('refused');
    // Ben's later decision is refused by the Authority Server; his own page no longer offers the action.
    const prop2 = await http(stack.asUrl, 'GET', `/api/proposals/${p2}`, { apiKey: carol.apiKey });
    const fp2 = (prop2.json?.proposal?.contentHash ?? prop2.json?.contentHash) as string | undefined;
    expect(fp2, show(prop2).slice(0, 300)).toMatch(/^sha256:/);
    const benTries = await http(stack.asUrl, 'POST', `/api/proposals/${p2}/approve`, { apiKey: bob.apiKey, body: { domain: 'owner', proposalContentHash: fp2 } });
    expect(benTries.status, show(benTries)).toBeGreaterThanOrEqual(400);
    expect(benTries.status).toBeLessThan(500);
    expect(codeOf(benTries), show(benTries)).toBe('DECIDER_INVALID');
    expect((await proposalRow(p2)).status, 'still waiting for someone who may decide').toBe('pending');
    // A NEW action above the cap, after Ben's removal. Owner's decision 2026-12-23 ("Cora can still approve"): the mandate still names Ben, but
    // the count it signs is ONE approval and Cora remains, so the request is filed to her (Ben never counts as a decider) and she can approve it.
    // "The people who may approve this have changed ... Give the mandate again" is only for FEWER eligible approvers than the mandate needs.
    const big3 = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Invoice four', content: 'x', tags: tagsOf(14) });
    T(`2 a new big action after the removal: ${big3.text.slice(0, 260)}`);
    expect(big3.text, 'filed to the colleague who remains').toMatch(/Proposal ID/);
    expect(big3.text, 'one reviewer is left: Cora').toMatch(/Approval required from 1 reviewer/);
    const pBig3 = proposalIdOf(big3.text);
    expect((await proposalRow(pBig3)).pending_approvers, 'Ben is not a decider of it').toEqual([carol.userId]);
    const ticketsBeforeBig3 = await receipts();
    await approveOnPage((await openPage(pageC, gwC), pageC), pBig3);
    await until('the action ran on the remaining colleague\'s approval', async () => ((await recordTitles(gwA.dataDir)).includes('Invoice four') ? true : undefined), 120_000, 1_000);
    expect(await receipts(), 'one ticket, after Cora\'s approval').toBe(ticketsBeforeBig3 + 1);
    // The owner gives the mandate again, naming the people who are in the team now (the Authority Server's eligible approvers leave out Ben).
    const ended = await call(gwA, 'POST', '/api/mandate/revoke', withCheck({ authorizationId }));
    expect(ended.status, showRes(ended)).toBeLessThan(300);
    await setTeam([carol.userId]);   // Ben is out: the settings no longer accept him (below)
    const REQUEST2 = { ...REQUEST, title: 'Supplier payments (given again)' };
    const prep2 = await call(gwA, 'POST', '/api/mandate/prepare', REQUEST2);
    expect(prep2.status, showRes(prep2)).toBe(200);
    expect(prep2.json.blocked, `a removed approver does not block the area: ${showRes(prep2).slice(0, 300)}`).toBeFalsy();
    const sign2 = await call(gwA, 'POST', '/api/mandate/sign', withCheck({ ...REQUEST2, planHash: prep2.json.planHash }));
    expect(sign2.status, showRes(sign2)).toBe(200);
    authorizationId = sign2.json.authorizationId as string;
    await until('the new mandate is live for the AI', async () => (/Supplier payments \(given again\)|charge@/.test((await callTool(agent!, 'list-authorizations', {})).text) ? true : undefined), 60_000, 1_000);
    const reAsk = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Invoice one', content: 'x', tags: tagsOf(12) });
    const pAgain = proposalIdOf(reAsk.text);
    const base2 = await receipts();
    await approveOnPage((await openPage(pageC, gwC), pageC), pAgain);
    await until('the action ran on the remaining colleague\'s approval', async () => ((await recordTitles(gwA.dataDir)).includes('Invoice one') ? true : undefined), 120_000, 1_000);
    expect(await receipts(), 'one ticket, after Cora\'s approval').toBe(base2 + 1);
    expect((await recordTitles(gwA.dataDir)).filter((t) => t === 'Invoice one'), 'it ran once').toHaveLength(1);
    const big4 = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Invoice two', content: 'x', tags: tagsOf(13) });
    const p2b = proposalIdOf(big4.text);
    const big5 = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Invoice three', content: 'x', tags: tagsOf(15) });
    const p3 = proposalIdOf(big5.text);
    // Ben's page (open and unlocked): the person comes back to the tab, the page asks again which team Ben is in, and shows the Team page.
    await pageB.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
    await pageB.waitForTimeout(2_000);
    await goInPage(pageB, '/');
    await pageB.waitForTimeout(1_000);
    await goInPage(pageB, '/team');
    await pageB.getByTestId('approval-later').click({ timeout: 3_000 }).catch(() => undefined);
    await expect(pageB.getByText('You are working solo.'), 'Ben is a Personal account again').toBeVisible({ timeout: 30_000 });
    await shotB('1-after-removal');
    const benRevoked = await db.query(`select count(*)::int as n from authorizations a where a.created_by = $1 and a.group_id = $2`, [bob.userId, teamId]);
    expect(benRevoked.rows[0].n, 'Ben owned no team mandate').toBe(0);
    await pageAs.goto(`${stack.asUrl}/dashboard/groups/${teamId}`);
    await expect(pageAs.getByTestId('member-rejoin-note').first(), 'a removed person has no Reactivate button: they are added again only by a signed list').toBeVisible({ timeout: 30_000 });
    await expect(pageAs.getByRole('button', { name: 'Reactivate' })).toHaveCount(0);
    await shotD('2-ben-removed');

    T('2 removal checked');
    // ── 3. LEAVE of Cora ──────────────────────────────────────────────────────────────
    // Cora approves p2 while the owner's gateway is down, then leaves by herself.
    await ownerMcpDown();
    await approveOnPage(pageC, p2b);
    const ticketsBefore2 = await receipts();
    await goInPage(pageC, '/team');
    await pageC.locator('summary', { hasText: 'Leave team' }).click();
    await pageC.getByTestId('leave-confirm-input').fill(teamName);
    await shotC('1-leave');
    await pageC.getByTestId('leave-team-button').click();
    await expect(pageC.getByText('You have left the team.')).toBeVisible({ timeout: 60_000 });
    await shotC('2-left');
    const leaves = await db.query(`select list_version from team_leaves where team_id = $1 and user_id = $2`, [teamId, carol.userId]);
    expect(leaves.rows.length, 'her own signed leave is stored').toBe(1);
    expect(leaves.rows[0].list_version).toBe(4);
    const coraNow = (await db.query(`select status, disabled_by from group_members where group_id = $1 and user_id = $2`, [teamId, carol.userId])).rows[0];
    expect(coraNow.status).toBe('disabled');
    expect(coraNow.disabled_by).toBe('self');
    // AS 0.6.x: her leave closes what her approval carried (4b) and what she alone could still decide (finding 7).
    const p2bAtLeave = (await db.query(`select status, refusal from proposals where id = $1`, [p2b])).rows[0] as { status: string; refusal: { message?: string } | null };
    expect(p2bAtLeave.status, 'the action only Cora approved is closed at her leave').toBe('refused');
    expect(p2bAtLeave.refusal?.message).toBe('An approval on this action came from someone who is no longer in the team, so it no longer counts. Nothing ran.');
    const p3AtLeave = (await db.query(`select status, refusal, pending_approvers from proposals where id = $1`, [p3])).rows[0] as { status: string; refusal: { code?: string; message?: string } | null; pending_approvers: string[] | null };
    expect(p3AtLeave.status, 'the waiting action nobody left can approve is closed').toBe('refused');
    expect(p3AtLeave.refusal?.code).toBe('APPROVAL_IMPOSSIBLE');
    expect(p3AtLeave.pending_approvers ?? []).toEqual([]);
    const p3Reason = p3AtLeave.refusal?.message ?? '';
    expect(await versions(), 'a leave is not a list version: the admin has not signed anything').toEqual([1, 2, 3, 4]);

    await ownerMcpUp();
    await new Promise((r) => setTimeout(r, 20_000));
    expect(await recordTitles(gwA.dataDir), 'the action approved by a colleague who then left did not run').not.toContain('Invoice two');
    expect(await receipts(), 'no ticket on a leaver\'s decision').toBe(ticketsBefore2);
    expect((await proposalRow(p2b)).status).not.toBe('executed');
    // What the AI is told about the waiting action that was closed: the Authority Server's reason, nothing ran, never a success.
    const p3Said = await callTool(agent!, 'check-pending-commitments', { proposal_id: p3 });
    T(`3 the AI is told about the closed waiting action: ${p3Said.text.slice(0, 400)}`);
    expect(p3Said.text, 'the Authority Server\'s reason reaches the AI').toContain(p3Reason);
    expect(p3Said.text).toMatch(/Nothing ran/);
    expect(p3Said.text).not.toMatch(/PENDING|EXECUTED/);
    // Gateway 0.59: it is told as closed, never as "was approved" (it never was) nor "ask for a higher limit" (that does not help).
    expect(p3Said.text, 'closed, not refused after an approval').toContain(`Proposal ${p3} is CLOSED and will never run.`);
    expect(p3Said.text).not.toMatch(/was approved|higher limit/);
    // Asked with no id, the AI hears it as closed too (before 0.59 a closed request was left out of the listing).
    const listed = await callTool(agent!, 'check-pending-commitments', {});
    T(`3 the listing: ${listed.text.slice(0, 400)}`);
    expect(listed.text, 'the listing says it is closed').toContain(`Proposal ${p3} is CLOSED and will never run.`);
    expect(listed.text).not.toContain(`Proposal ${p3} is PENDING`);
    // The action Cora alone approved, closed at her leave: the owner-approved next step, never "a higher limit".
    const p2bSaid = await callTool(agent!, 'check-pending-commitments', { proposal_id: p2b });
    T(`3 the AI is told about the approved action closed at the leave: ${p2bSaid.text.slice(0, 400)}`);
    expect(p2bSaid.text).toContain('no longer in the team');
    expect(p2bSaid.text).toContain('Tell the person that an approver left the team; they decide who approves it now.');
    expect(p2bSaid.text).not.toMatch(/higher limit|EXECUTED/);

    // The team's settings no longer accept someone who left as an approver, so no mandate can name her.
    const putCora = await http(stack.asUrl, 'PUT', `/api/groups/${teamId}/profile-config/${encodeURIComponent(charge)}`, {
      apiKey: alice.apiKey, body: { grantors: [alice.userId], approvers: [carol.userId], approvals: 1, caps: { amount_max: { value: 5, kind: 'approval' } } },
    });
    expect(putCora.status, show(putCora)).toBe(400);
    expect(putCora.json?.code, show(putCora)).toBe('APPROVER_NOT_MEMBER');
    await setTeam([alice.userId]);
    // Nobody who may approve is left (Ben removed, Cora left; the mandate names only them): a new above-cap action is refused by the Authority
    // Server with its own sentence. (With a mandate that needs two approvals and one remaining the refusal is "Give the mandate again" (AS unit tests,
    // ticket and proposals routes); this team signs one, so with none left it is "Nobody who is still in the team can approve this".) Nothing is filed, nothing counted.
    const big6 = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Invoice six', content: 'x', tags: tagsOf(16) });
    T(`3 a new big action when nobody is left: ${big6.text.slice(0, 260)}`);
    expect(big6.text, 'refused with the Authority Server\'s reason').toContain("Nobody who is still in the team can approve this. The team admin adds an approver in the team's settings.");
    expect(big6.text).not.toMatch(/Proposal ID/);
    expect(await receipts(), 'no ticket was counted for it').toBe(ticketsBefore2);
    // Cora's own decision on the action that waited for her is refused by the Authority Server.
    const prop3 = await http(stack.asUrl, 'GET', `/api/proposals/${p3}`, { apiKey: alice.apiKey });
    const fp3 = (prop3.json?.proposal?.contentHash ?? prop3.json?.contentHash) as string | undefined;
    expect(fp3, show(prop3).slice(0, 200)).toMatch(/^sha256:/);
    const coraTries = await http(stack.asUrl, 'POST', `/api/proposals/${p3}/approve`, { apiKey: carol.apiKey, body: { domain: 'owner', proposalContentHash: fp3 } });
    expect(coraTries.status, show(coraTries)).toBeGreaterThanOrEqual(400);
    expect(coraTries.status).toBeLessThan(500);
    // It was closed at her leave (above), so the answer is that it is decided, not that she may not decide.
    expect(codeOf(coraTries), show(coraTries)).toBe('PROPOSAL_ALREADY_DECIDED');
    // The gateway's own refresh brings the leave in: it counts before the admin signed anything.
    const fresh = await call(gwA, 'GET', '/api/mandate/team-trust?refresh=1');
    expect(fresh.json.state, showRes(fresh)).toBe('verified');
    expect(JSON.stringify(fresh.json.members), 'Cora\'s own leave takes her off Anna\'s honoured list').not.toContain(carol.name);

    // The admin's gateway offers the removal of Cora and signs it (version 5). (The admin's browser window cannot be unlocked again after the MCP
    // server's restart and the owner's unlock over the API, see the pull request; this is driven through the routes the page uses.)
    const offered = await call(gwA, 'GET', `/api/team-changes/${teamId}`);
    expect(offered.status, showRes(offered)).toBe(200);
    const leftOffer = (offered.json.remove as Array<{ did: string; name: string; reason: string }>).find((o) => o.name === carol.name);
    expect(leftOffer, `Cora's leave is offered as a removal: ${showRes(offered).slice(0, 300)}`).toBeTruthy();
    expect(leftOffer!.reason, 'the offer says she left').toBe('left');
    const removedCora = await call(gwA, 'POST', `/api/team-changes/${teamId}/remove`, withCheck({ did: leftOffer!.did }));
    expect(removedCora.status, showRes(removedCora)).toBe(200);
    expect(await versions()).toEqual([1, 2, 3, 4, 5]);
    const listNow = await db.query(`select list from team_member_lists where team_id = $1 and version = 5`, [teamId]);
    expect((listNow.rows[0].list.members as Array<{ did: string }>).length, 'only the admin is left on the list').toBe(1);

    T('3 leave checked');
    // ── 4. RE-ADDING Ben ──────────────────────────────────────────────────────────────
    const putBen = await http(stack.asUrl, 'PUT', `/api/groups/${teamId}/profile-config/${encodeURIComponent(charge)}`, {
      apiKey: alice.apiKey, body: { grantors: [alice.userId], approvers: [bob.userId], approvals: 1, caps: { amount_max: { value: 5, kind: 'approval' } } },
    });
    expect(putBen.status, `Ben cannot be named an approver while he is out: ${show(putBen)}`).toBe(400);
    // The admin cannot reactivate Ben in the dashboard: that would undo a signed removal without a signature.
    const react = await http(stack.asUrl, 'POST', `/api/groups/${teamId}/members/${bob.userId}/reactivate`, { apiKey: alice.apiKey });
    expect(react.status, show(react)).toBe(409);
    expect(react.json?.code, show(react)).toBe('LIST_REQUIRED');
    expect(memberStatusOf(await db.query(`select status from group_members where group_id = $1 and user_id = $2`, [teamId, bob.userId])), 'still removed').toBe('disabled');
    // Ben asks to join again with the invite code, like anyone; the Authority Server lets a removed person ask once the team has a list.
    const again1 = await http(stack.asUrl, 'POST', '/api/groups/join', { apiKey: bob.apiKey, body: { inviteCode: made.json.inviteCode } });
    expect(again1.status, show(again1)).toBe(202);
    // THE WINDOW on the removed person's own gateway: it verified the list before the removal and asks again only after 5 minutes, so it may still
    // read "listed" (inside the window) or already "unlisted" (a slow run). Its own refresh says the truth: this person is not named by the list.
    const seenFirst = await call(gwB, 'GET', `/api/team-join/member/${teamId}`);
    T(`4 Ben's gateway before its refresh reads: ${seenFirst.json?.list}`);
    const bensTrust = await call(gwB, 'GET', '/api/mandate/team-trust?refresh=1');
    expect(bensTrust.json, showRes(bensTrust)).toMatchObject({ state: 'warning', code: 'team_not_a_member', blocking: true });
    expect((await call(gwB, 'GET', `/api/team-join/member/${teamId}`)).json.list, 'after its refresh Ben\'s gateway says: not on the list').toBe('unlisted');
    // Ben compares the admin's code and signs a NEW anchor (his old one admitted him once and is spent).
    const adminView = await call(gwA, 'GET', `/api/team-join/admin/${teamId}`);
    expect(adminView.status, showRes(adminView)).toBe(200);
    expect((adminView.json.requests as Array<{ userId: string }>).map((e) => e.userId), 'the admin sees Ben\'s request to join again').toContain(bob.userId);
    const bensView = await call(gwB, 'GET', `/api/team-join/member/${teamId}`);
    const bensCode = bensView.json.yourCode as string;
    if (!bensView.json.compared) {
      const cm = await call(gwB, 'POST', `/api/team-join/member/${teamId}/check`, { code: adminView.json.yourCode });
      expect(cm.json?.match, showRes(cm)).toBe(true);
    }
    const anc = await call(gwB, 'POST', `/api/team-join/member/${teamId}/anchor`, withCheck({}));
    expect(anc.status, showRes(anc)).toBe(200);
    const anchors = await db.query(`select version, admitted_in_version from team_anchors where team_id = $1 and user_id = $2 order by version`, [teamId, bob.userId]);
    expect(anchors.rows.map((r: { version: number }) => r.version), 'a second anchor, not the spent one').toEqual([1, 2]);
    expect(anchors.rows[0].admitted_in_version, 'the first anchor admitted him once').not.toBeNull();
    // The admin compares Ben's code and signs the new list.
    const c3 = await call(gwA, 'POST', `/api/team-join/admin/${teamId}/${bob.userId}/check`, { code: bensCode });
    expect(c3.json?.match, showRes(c3)).toBe(true);
    const added2 = await call(gwA, 'POST', `/api/team-join/admin/${teamId}/${bob.userId}/add`, withCheck({}));
    expect(added2.status, showRes(added2)).toBe(200);
    expect(memberStatusOf(await db.query(`select status from group_members where group_id = $1 and user_id = $2`, [teamId, bob.userId])), 'the signed list made him a member again').toBe('active');
    expect(await versions(), 'Ben is back only through a new list the admin signed').toEqual([1, 2, 3, 4, 5, 6]);
    await setTeam([bob.userId]);
    const again = await call(gwA, 'POST', '/api/mandate/prepare', { ...REQUEST, title: 'Supplier payments (Ben again)' });
    expect(again.json.blocked, `Ben is an approver again: ${showRes(again).slice(0, 300)}`).toBeFalsy();
    T('4 re-added');
  } finally {
    await agent?.close().catch(() => undefined);
    for (const p of [pageA, pageB, pageC, pageAs]) await p.context().close().catch(() => undefined);
  }
});

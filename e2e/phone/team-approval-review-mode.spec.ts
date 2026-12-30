/**
 * Mode "review" with the team's cap, end to end: TWO real gateways (control plane + MCP server, each its own data folder and device
 * chain), the real Authority Server (device keys on), the real records connector, real browsers on both gateway pages.
 *
 * content/0.8/protocol.md → Group roles, rule 7: a `review` mandate in a group with approval-kind caps is signed as `review` AND carries
 * the group's above-cap fields. "Every action still waits for the Mandate Owner; a proposal whose values exceed a cap is committed only
 * when the owner and `above_cap_approvals` other approvers have approved."
 *
 * Found in the owner's walkthrough of gateway 0.59 (temp/1.0/review-teamcap-stuck.md): the colleague approved, the Authority Server
 * marked the proposal committed without the owner, the owner's gateway (rightly) refused to run it without her device decision, and
 * the owner had no card to give one. The action never ran and nobody was told.
 *
 * Anna (admin, owner of the mandate) and Ben (the colleague who approves above the cap) on a signed member list. Anna gives a
 * `review` mandate; the team's cap is 5.
 *   1. The signed mandate is `review` and names Ben as the above-cap approver.
 *   2. Below the cap: the AI's action waits for Anna only. Its answer names the area, not a raw id. Ben is not asked. Anna approves
 *      on her page; it runs once.
 *   3. Above the cap, Anna first: Anna's page offers her the card. Her approval alone does not run it (still pending at the Authority
 *      Server). Ben approves on his page: it runs once, with one ticket.
 *   4. Above the cap, Ben first: his approval alone does not run it (still pending). Anna's card is still there; she approves: it
 *      runs once.
 *
 * Seams, as the other team specs: the account-key sign-in, the set-up and the member list through the gateways' own routes; the
 * second device of the admin is written into her chain by the test. Not covered: the phone app (its list uses the same routing rule,
 * changed in the same gateway PR), Windows Hello, two approvals (`above_cap_approvals: 2`), a v0.7 mandate.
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
import { waitForPanelStill } from '../../src/helpers/gateway-ui';
import { e2ePort } from '../../src/helpers/ports';
import { connectDb, enrolmentCode, http, newPerson, show, stackFromEnv, until, type PhoneStack, type Person } from '../../src/helpers/phone-app';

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
// Outside the machine's lanes and the other phone-suite gateways (19940-48, 19950+, 19960+, 19970+, 19975-80, 19985-90, 19998).
// Two gateways, four ports. HAP_E2E_REVIEW_CAP_PORT moves them.
const BASE_PORT = Number(process.env.HAP_E2E_REVIEW_CAP_PORT ?? e2ePort(19991));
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
  const dataDir = mkdtempSync(join(tmpdir(), `hap-e2e-review-cap-${name}-`));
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

/** A second device joins the person's chain by a root-signed `add` (a seam, as the colleague spec does): the admin needs two devices that can sign to start the list. */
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
/**
 * The card of one proposal, opened from the approvals list and STILL THERE (the colleague spec's way: the panel opens by itself on a
 * page load and slides away when the route changes). Throws when it never shows: that is the finding of step 3 before the fix.
 */
async function openCard(page: Page, id: string, ms = 90_000) {
  const card = page.locator(`[data-testid="approval-card"][data-proposal-id="${id}"]`).filter({ visible: true });
  const end = Date.now() + ms;
  let lastNav = 0;
  while (Date.now() < end) {
    await waitForPanelStill(page);
    if (await card.isVisible().catch(() => false)) {
      await page.waitForTimeout(800);
      await waitForPanelStill(page);
      if (await card.isVisible().catch(() => false)) return card;
      continue;
    }
    const head = page.locator(`[data-testid="approval-row"][data-proposal-id="${id}"] .appr-item-head`);
    const strip = page.getByTestId('approval-strip-open');
    const next = page.getByTestId('approval-next');
    if (await head.count()) await head.first().click({ timeout: 5_000 }).catch(() => undefined);
    else if (await strip.isVisible().catch(() => false)) await strip.click({ timeout: 5_000 }).catch(() => undefined);
    else if ((await next.isVisible().catch(() => false)) && (await next.isEnabled().catch(() => false))) await next.click({ timeout: 5_000 }).catch(() => undefined);
    else if (Date.now() - lastNav > 10_000) { lastNav = Date.now(); await goInPage(page, '/approvals'); }
    await page.waitForTimeout(700);
  }
  throw new Error(`the card of ${id} did not show on the page`);
}
/** Where the check is given on this computer: the unlock password typed in `scope`, or nothing (Touch ID asks by itself). */
async function giveCheck(scope: Page | ReturnType<Page['locator']>): Promise<void> {
  if (MODE !== 'password') return;
  const field = scope.locator('input[type="password"]').first();
  await expect(field, 'the unlock password is asked for where Touch ID would be').toBeVisible({ timeout: 60_000 });
  await field.fill(PASSWORD);
}
const shotter = (page: Page, who: string, info: { outputPath: (n: string) => string; attach: (n: string, o: { path: string; contentType: string }) => Promise<void> }) => async (name: string) => {
  const path = SHOTS ? join(SHOTS, `${who}-${name}.png`) : info.outputPath(`${who}-${name}.png`);
  if (SHOTS) mkdirSync(SHOTS, { recursive: true });
  await page.screenshot({ path, fullPage: true });
  await info.attach(`${who}-${name}`, { path, contentType: 'image/png' });
};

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

function newestProfile(area: string): { id: string; name: string } {
  const dir = join(PROFILES_DIR, area);
  const versions = readdirSync(dir).filter((f) => f.endsWith('.profile.json')).map((f) => f.replace('.profile.json', ''));
  versions.sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  const p = JSON.parse(readFileSync(join(dir, `${versions.at(-1)!}.profile.json`), 'utf8')) as { id: string; name?: string };
  return { id: p.id, name: p.name ?? area };
}

const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;

// ═══════════════════════════════════════════════════════════════════════════════════

test('mode "review" with the team\'s cap: the owner always decides, the colleague too above the cap, in either order', async ({ browser }, testInfo) => {
  test.setTimeout(Number(process.env.HAP_E2E_REVIEW_CAP_TIMEOUT ?? 900_000));
  const t0 = Date.now();
  const T = (label: string) => console.error(`[T +${Math.round((Date.now() - t0) / 1000)}s] ${label}`);
  const alice = await newPerson(stack, 'Anna Admin');
  const bob = await newPerson(stack, 'Ben Colleague');
  const gwA = await newGateway(alice, 'rc-alice');
  const gwB = await newGateway(bob, 'rc-bob');
  const aliceSetup = await setUp(gwA, alice);
  const bobSetup = await setUp(gwB, bob);

  // The team; the admin starts the list and adds Ben (version 1, 2).
  const made = await http(stack.asUrl, 'POST', '/api/groups', { apiKey: alice.apiKey, body: { name: `Review cap ${Date.now()}` } });
  expect(made.status, show(made)).toBe(201);
  const teamId = made.json.group.id as string;
  const join = await http(stack.asUrl, 'POST', '/api/groups/join', { apiKey: bob.apiKey, body: { inviteCode: made.json.inviteCode } });
  expect(join.status, show(join)).toBe(202);
  const ok = await http(stack.asUrl, 'POST', `/api/groups/${teamId}/requests/${bob.userId}`, { apiKey: alice.apiKey, body: { action: 'confirm' } });
  expect(ok.status, show(ok)).toBe(200);
  for (const g of [gwA, gwB]) expect((await call(g, 'POST', '/resync-gates')).status).toBe(200);
  await admitSecondDevice(alice, aliceSetup.recoveryCode, await newPhone(stack.appUrl));
  const started = await call(gwA, 'POST', `/api/team-join/admin/${teamId}/start`, withCheck({}));
  expect(started.status, showRes(started)).toBe(200);
  expect(await addToList(gwA, gwB, teamId, bob)).toBe(2);
  T('team of two on list version 2');

  const charge = newestProfile('charge');
  const set = await http(stack.asUrl, 'PUT', `/api/groups/${teamId}/profile-config/${encodeURIComponent(charge.id)}`, {
    apiKey: alice.apiKey, body: { grantors: [alice.userId], approvers: [bob.userId], approvals: 1, caps: { amount_max: { value: 5, kind: 'approval' } } },
  });
  expect(set.status, show(set)).toBe(200);

  // ── 1. Anna gives a `review` mandate: signed as review, carrying the team's above-cap fields ──
  const REQUEST = {
    profile: 'charge', limits: { read_access: 'unlimited', amount_max: 20, amount_daily_max: 200, amount_monthly_max: 1000, charge_daily_max: 10, manage_daily_max: 0 },
    scope: { currency: 'EUR' }, intent: 'Pay the supplier invoices of the team.', mode: 'review', ttlSeconds: 3600, title: 'Supplier payments (Anna approves each)', team: teamId,
  };
  const prepared = await call(gwA, 'POST', '/api/mandate/prepare', REQUEST);
  expect(prepared.status, showRes(prepared)).toBe(200);
  expect(prepared.json.blocked, showRes(prepared)).toBeFalsy();
  const signed = await call(gwA, 'POST', '/api/mandate/sign', withCheck({ ...REQUEST, planHash: prepared.json.planHash }));
  expect(signed.status, showRes(signed)).toBe(200);
  const authorizationId = signed.json.authorizationId as string;
  const blob = (await db.query(`select blob from authorization_attestations where authorization_id = $1`, [authorizationId])).rows[0]?.blob as string;
  const payload = JSON.parse(Buffer.from(blob, 'base64').toString()).payload as Record<string, unknown>;
  expect(payload.version).toBe('0.8');
  expect(payload.commitment_mode, 'Group roles, rule 7: review stays review').toBe('review');
  expect(payload.above_cap_caps).toEqual({ amount_max: 5 });
  expect(payload.above_cap_approvers, 'and names the colleague by DID').toEqual([bobSetup.rootDid]);
  T('1 review mandate signed with the team cap');

  const internal = new GatewayClient(gwA.mcpUrl, gwA.stack.secret);
  await internal.addIntegration(PAYMENTS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]);
  await internal.waitForIntegration('payments');
  const internalB = new GatewayClient(gwB.mcpUrl, gwB.stack.secret);
  await internalB.addIntegration(PAYMENTS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]);
  await internalB.waitForIntegration('payments');

  const receipts = async () => (await db.query(`select count(*)::int as n from receipts where authorization_id = $1`, [authorizationId])).rows[0].n as number;
  const row = async (id: string) => (await db.query(`select status, pending_domains, pending_approvers, committed_by, approved_by from proposals where id = $1`, [id])).rows[0] as
    { status: string; pending_domains: string[]; pending_approvers: string[] | null; committed_by: Record<string, unknown>; approved_by: Record<string, unknown> | null };
  const proposalIdOf = (text: string): string => {
    const id = /Proposal ID: (\S+?)\./.exec(text)?.[1];
    expect(id, text).toBeTruthy();
    return id!;
  };
  const ranOnce = async (title: string) => {
    await until(`"${title}" ran`, async () => ((await recordTitles(gwA.dataDir)).includes(title) ? true : undefined), 120_000, 1_000);
    expect((await recordTitles(gwA.dataDir)).filter((t) => t === title), `"${title}" ran once`).toHaveLength(1);
  };
  /** Nothing ran, and the Authority Server still waits: what one half of the two decisions must leave behind. */
  const stillWaits = async (id: string, title: string, why: string) => {
    // the owner's gateway polls every few seconds: give it time to (wrongly) run it
    await new Promise((r) => setTimeout(r, 8_000));
    expect((await row(id)).status, `${why}: the Authority Server still waits for the other decision`).toBe('pending');
    expect(await recordTitles(gwA.dataDir), `${why}: nothing ran`).not.toContain(title);
  };

  const pageA = await (await browser.newContext()).newPage();
  const pageB = await (await browser.newContext()).newPage();
  const shotA = shotter(pageA, 'anna', testInfo);
  const shotB = shotter(pageB, 'ben', testInfo);
  const approveOn = async (page: Page, id: string) => {
    const card = await openCard(page, id);
    await giveCheck(card);
    await expect(card.getByTestId('btn-approve')).toBeEnabled({ timeout: 30_000 });
    await card.getByTestId('btn-approve').click({ timeout: 30_000 });
    return card;
  };
  const agent = new Client({ name: 'review-cap-ai', version: '1.0.0' }, { capabilities: {} });
  await agent.connect(new SSEClientTransport(new URL(`${gwA.mcpUrl}/sse`)));
  try {
    await until('the payment mandate is live for the AI', async () => (/charge@/.test((await callTool(agent, 'list-authorizations', {})).text) ? true : undefined), 60_000, 1_000);
    await openPage(pageA, gwA);
    await openPage(pageB, gwB);
    for (const g of [gwA, gwB]) expect((await call(g, 'GET', '/api/mandate/team-trust?refresh=1')).json.state).toBe('verified');

    // ── 2. Below the cap: Anna alone ─────────────────────────────────────────────────
    const small = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Small invoice', content: 'x', tags: tagsOf(3) });
    const p0 = proposalIdOf(small.text);
    expect.soft(small.text, 'the AI is told the area, never a raw id').not.toMatch(UUID);
    expect.soft(small.text).toContain(charge.name);
    expect.soft((await row(p0)).pending_approvers ?? [], 'below the cap the colleague is not asked').toEqual([]);
    expect((await row(p0)).pending_domains).toEqual([alice.userId]);
    await approveOn(pageA, p0);
    await ranOnce('Small invoice');
    await shotA('1-small-approved');
    T('2 below the cap: Anna alone, ran');

    // ── 3. Above the cap, Anna first ────────────────────────────────────────────────
    const big = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Big invoice', content: 'x', tags: tagsOf(12) });
    const p1 = proposalIdOf(big.text);
    expect.soft(big.text, 'the AI is told the area, never a raw id').not.toMatch(UUID);
    expect.soft(big.text, 'and that a colleague approves too').toMatch(/colleague/i);
    expect((await row(p1)).pending_approvers, 'above the cap the colleague is asked').toEqual([bob.userId]);
    const tickets1 = await receipts();
    // Anna's page offers her the card (before the fix: no card, she could never give her decision)
    await approveOn(pageA, p1);
    await shotA('2-big-owner-approved');
    await stillWaits(p1, 'Big invoice', 'Anna approved, Ben not yet');
    await shotA('2b-big-owner-approved-waits-for-colleague');
    expect(Object.keys((await row(p1)).committed_by), 'Anna\'s decision is on file').toEqual([alice.userId]);
    await approveOn(pageB, p1);
    await shotB('1-big-colleague-approved');
    await ranOnce('Big invoice');
    expect(await receipts(), 'one ticket, after both decisions').toBe(tickets1 + 1);
    T('3 above the cap, Anna then Ben: ran');

    // ── 4. Above the cap, Ben first ─────────────────────────────────────────────────
    const big2 = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Second big invoice', content: 'x', tags: tagsOf(13) });
    const p2 = proposalIdOf(big2.text);
    const tickets2 = await receipts();
    await pageB.goto(`${gwB.url}/approvals`);
    await pageB.locator('#unlock-password').waitFor({ state: 'visible', timeout: 10_000 }).then(async () => {
      await pageB.locator('#unlock-password').fill(PASSWORD);
      await pageB.locator('#unlock-password').press('Enter');
    }, () => undefined);
    await approveOn(pageB, p2);
    await shotB('2-second-colleague-approved');
    // before the fix: committed here, without Anna, and stuck at her gateway
    await stillWaits(p2, 'Second big invoice', 'Ben approved, Anna not yet');
    await shotB('2b-second-colleague-approved-waits-for-owner');
    expect(Object.keys((await row(p2)).approved_by ?? {}), 'Ben\'s decision is on file').toEqual([bob.userId]);
    const check = await callTool(agent, 'check-pending-commitments', { proposal_id: p2 });
    expect(check.text, `the AI is not told it was blocked: ${check.text}`).not.toMatch(/blocked|not executed|cannot be approved/i);
    expect(check.text, 'the AI is told the person must still approve').toMatch(/person must approve it too/i);
    await pageA.goto(`${gwA.url}/approvals`);
    await pageA.locator('#unlock-password').waitFor({ state: 'visible', timeout: 10_000 }).then(async () => {
      await pageA.locator('#unlock-password').fill(PASSWORD);
      await pageA.locator('#unlock-password').press('Enter');
    }, () => undefined);
    await approveOn(pageA, p2);
    await shotA('3-second-owner-approved');
    await ranOnce('Second big invoice');
    await shotA('3b-second-ran');
    expect(await receipts(), 'one ticket, after both decisions').toBe(tickets2 + 1);
    T('4 above the cap, Ben then Anna: ran');
  } finally {
    await agent.close().catch(() => undefined);
    await pageA.context().close().catch(() => undefined);
    await pageB.context().close().catch(() => undefined);
  }
});

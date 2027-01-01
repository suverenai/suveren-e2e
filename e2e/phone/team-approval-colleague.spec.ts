/**
 * Approval by a colleague, end to end (team approval S1): TWO real gateways (control plane + MCP server, each its own data
 * folder and device chain), the real Authority Server (device keys on) and the real records connector, driven through real
 * browsers on the gateway pages.
 *
 * The team is an EXISTING one: the Authority Server holds the members as an older server made them (an invite, a confirmation),
 * with no signed member list. Then:
 *   1. No list: the owner's mandate naming a colleague is refused with its own words (team_list_missing), nothing is signed.
 *   2. The admin starts the list on the Team page (version 1: the admin alone) with one touch / the unlock password.
 *   3. The colleague's Team page shows the compare step; the colleague types the admin's identity code and signs the anchor.
 *   4. The admin's Team page lists the colleague under "not on the list yet", types the colleague's code, adds them (version 2).
 *   5. A person in the team but NOT on the list (a third account) is refused as an approver (approver_not_in_team_list).
 *   6. The owner gives a payment mandate whose team cap puts the colleague in the approver set (review_above_cap); the AI's
 *      action above the cap WAITS (no ticket); the colleague opens the card on THEIR gateway page and approves with their
 *      device key; the Authority Server counts the signed decision and issues the ticket; the owner's gateway runs the tool once.
 *   7. The owner, who proposed the action, cannot approve it as an approver of the same mandate (the Authority Server refuses).
 *
 * The payment-shaped gate is the REAL records connector declared under the `charge` profile by the test (a create_record call
 * with an amount): no payment service is reachable from a test, and a per-transaction bound is what an above-cap approval needs.
 * Seams, as the rest of this suite's gateway journeys: the account-key sign-in and the set-up run through the gateway's API;
 * the enrolment code is a dashboard session row; the mandate is prepared and signed through the page's own routes; the second
 * person's identity code is read from their page by the test (two people reading codes to each other in person).
 *
 *   R3-1: the colleague's gateway does not treat the owner's request as its own (no card read for it); the owner's gateway
 *      does, after the Authority Server's round trip. The request link (`_source`) is what makes each gateway decide. The
 *      connector this test adds has no shipped manifest, so the owner's read finds nothing to read ("unreadable") and
 *      nobody actually reads a record: this pins the decision on two real gateways, not that a colleague's different
 *      record under the same id stays hidden (that is the gateway's unit tests, gateway.test.ts R3-1).
 *
 * Not covered: a phone; Windows Hello; the colleague's refusal after removal (S2).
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
import { e2ePort } from '../../src/helpers/ports';
import { buildEntry, entryHash, rootKeyFromRecoveryCode, signEntry, verifyChain, type ChainEntry } from '@humanagencyp/hap-core/device-keys';
import { assertion, newPhone, type Phone } from '../../src/helpers/phone-passkey';
import { waitForPanelStill } from '../../src/helpers/gateway-ui';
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
const BASE_PORT = e2ePort(19985);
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
  const dataDir = mkdtempSync(join(tmpdir(), `hap-e2e-colleague-${name}-`));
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

/** A second device joins the person's chain by a root-signed `add` (seam, as approve-needs-check.spec.ts does for a phone): root, the phone's own signature, its passkey check. */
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
/**
 * The card of one proposal, opened from the approvals list and STILL THERE: the panel opens by itself on a page load and slides away
 * when the route changes, so a card seen once may be gone a moment later (it was: the click on "Approve" waited for a card that had
 * left). Only a card that is there twice, with the panel standing still in between, is returned.
 */
async function openCard(page: Page, id: string) {
  const card = page.locator(`[data-testid="approval-card"][data-proposal-id="${id}"]`).filter({ visible: true });
  const end = Date.now() + 90_000;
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
    else if (Date.now() - lastNav > 10_000) { lastNav = Date.now(); await goInPage(page, '/approvals'); }   // not on every turn: the list loads while we wait
    await page.waitForTimeout(700);
  }
  throw new Error(`the card of ${id} did not stay on the page`);
}
/** After a page load: the unlock screen shows (a moment later), the password opens it; if the page is open already nothing is done. */
async function unlockIfAsked(page: Page, path: string): Promise<void> {
  const field = page.locator('#unlock-password');
  // Whichever shows first decides: the unlock screen (a moment after the load) or the page itself. Never a fixed wait, never a check
  // that does not wait (that one raced the unlock screen and left the page on it).
  await Promise.race([field.waitFor({ state: 'visible', timeout: 30_000 }), page.locator('.page-title').first().waitFor({ state: 'visible', timeout: 30_000 })]).catch(() => undefined);
  if (await field.isVisible()) {
    await field.fill(PASSWORD);
    await field.press('Enter');
    await expect(page.locator('.page-title').first()).toBeVisible({ timeout: 30_000 });   // the unlock lands on the dashboard
    await goInPage(page, path);
  }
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
  await expect(field, 'the unlock password is asked for where Touch ID would be').toBeVisible({ timeout: 15_000 });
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

test('an existing team: the admin starts the list, a colleague is added, the colleague approves the owner\'s AI on their own gateway page', async ({ browser }, testInfo) => {
  test.setTimeout(Number(process.env.HAP_E2E_COLLEAGUE_TIMEOUT ?? 600_000));
  const t0 = Date.now();
  const T = (label: string) => console.error(`[T +${Math.round((Date.now() - t0) / 1000)}s] ${label}`);
  const alice = await newPerson(stack, 'Anna Admin');
  const bob = await newPerson(stack, 'Ben Colleague');
  const carol = await newPerson(stack, 'Cora Outsider');
  const gwA = await newGateway(alice, 'ta-alice');
  const gwB = await newGateway(bob, 'ta-bob');
  const gwC = await newGateway(carol, 'ta-carol');
  const aliceSetup = await setUp(gwA, alice);
  await setUp(gwB, bob);
  await setUp(gwC, carol);

  T('people and gateways ready');
  // The existing team, the way an older server made it: an invite and the admin's confirmation. No signed list.
  const made = await http(stack.asUrl, 'POST', '/api/groups', { apiKey: alice.apiKey, body: { name: `Muster ${Date.now()}` } });
  expect(made.status, show(made)).toBe(201);
  const teamId = made.json.group.id as string;
  for (const p of [bob, carol]) {
    const join = await http(stack.asUrl, 'POST', '/api/groups/join', { apiKey: p.apiKey, body: { inviteCode: made.json.inviteCode } });
    expect(join.status, show(join)).toBe(202);
    const ok = await http(stack.asUrl, 'POST', `/api/groups/${teamId}/requests/${p.userId}`, { apiKey: alice.apiKey, body: { action: 'confirm' } });
    expect(ok.status, show(ok)).toBe(200);
  }
  // Each gateway page asks its MCP server to learn the new workspace after a team change (the page's own /resync-gates call);
  // this test made the team through the Authority Server's API, so it makes that call itself.
  for (const g of [gwA, gwB, gwC]) {
    const re = await call(g, 'POST', '/resync-gates');
    expect(re.status, showRes(re)).toBe(200);
  }
  const charge = newestProfileId('charge');
  const setTeam = async (approvers: string[]) => {
    const r = await http(stack.asUrl, 'PUT', `/api/groups/${teamId}/profile-config/${encodeURIComponent(charge)}`, {
      apiKey: alice.apiKey, body: { grantors: [alice.userId], approvers, approvals: 1, caps: { amount_max: { value: 5, kind: 'approval' } } },
    });
    expect(r.status, show(r)).toBe(200);
  };
  await setTeam([bob.userId]);

  const REQUEST = {
    profile: 'charge', limits: { read_access: 'unlimited', amount_max: 20, amount_daily_max: 100, amount_monthly_max: 500, charge_daily_max: 5, manage_daily_max: 0 },
    scope: { currency: 'EUR' }, intent: 'Pay the supplier invoices of the team.', mode: 'automatic', ttlSeconds: 3600, title: 'Supplier payments', team: teamId,
  };

  // ── 1. No list: its own refusal, nothing signed ────────────────────────────────────
  const prepared = await call(gwA, 'POST', '/api/mandate/prepare', REQUEST);
  expect(prepared.status, showRes(prepared)).toBe(200);
  expect(prepared.json.blocked?.code, showRes(prepared).slice(-300)).toBe('team_list_missing');
  const refused = await call(gwA, 'POST', '/api/mandate/sign', withCheck({ ...REQUEST, planHash: prepared.json.planHash }));
  expect(refused.status, showRes(refused)).toBe(422);
  expect(refused.json.grantCode, showRes(refused)).toBe('team_list_missing');
  expect((await db.query(`select count(*)::int as n from mandate_grants where user_id = $1`, [alice.userId])).rows[0].n, 'nothing was signed').toBe(0);

  T('1 no list refused');
  const pageA = await (await browser.newContext()).newPage();
  const pageB = await (await browser.newContext()).newPage();
  const shotA = shotter(pageA, 'admin', testInfo);
  const shotB = shotter(pageB, 'colleague', testInfo);
  try {
    // ── 2. The admin starts the list on the Team page ────────────────────────────────
    await openPage(pageA, gwA);
    await goInPage(pageA, '/team');
    // P1: with ONE device that can sign the page explains the one next step (add a second device) and offers no button; the gateway refuses too.
    await expect(pageA.getByTestId('list-need-device')).toBeVisible({ timeout: 30_000 });
    await expect(pageA.getByTestId('list-need-device-text')).toBeVisible();
    await expect(pageA.getByTestId('list-start-sign')).toHaveCount(0);
    await shotA('0-needs-a-second-device');
    const early = await call(gwA, 'POST', `/api/team-join/admin/${teamId}/start`, withCheck({}));
    expect(early.status, showRes(early)).toBe(409);
    expect(early.json?.code, showRes(early)).toBe('second_device_needed');
    expect((await db.query(`select count(*)::int as n from team_member_lists where team_id = $1`, [teamId])).rows[0].n, 'nothing was signed').toBe(0);
    // a second device (a phone) joins the chain: the same page now offers the start
    await admitSecondDevice(alice, aliceSetup.recoveryCode, await newPhone(stack.appUrl));
    const afterAdd = await call(gwA, 'GET', `/api/team-join/admin/${teamId}`);
    expect(afterAdd.json?.signingDevices, `the gateway counts the new device: ${showRes(afterAdd).slice(0, 300)}`).toBe(2);
    await pageA.goto(`${gwA.url}/team`);
    await unlockIfAsked(pageA, '/team');
    await expect(pageA.getByTestId('list-start')).toBeVisible({ timeout: 30_000 });
    await expect(pageA.getByTestId('list-start-name'), 'the name the list will carry is shown before it is signed').toContainText(alice.name);
    await expect(pageA.getByText(/You are now acting in team context/), 'the toast does not stay over the start step').toHaveCount(0, { timeout: 10_000 });
    await shotA('1-start-the-list');
    await giveCheck(pageA.getByTestId('list-start'));
    await pageA.getByTestId('list-start-sign').click();
    await expect(pageA.getByTestId('list-start-result')).toBeVisible({ timeout: 60_000 });
    await expect(pageA.getByTestId('list-start')).toHaveCount(0);
    await shotA('2-list-started');
    const heads = await db.query(`select version from team_member_lists where team_id = $1 order by version`, [teamId]);
    expect(heads.rows.map((r: { version: number }) => r.version)).toEqual([1]);

    T('2 list started');
    // Still refused: the list exists, the colleague is not on it.
    const stillRefused = await call(gwA, 'POST', '/api/mandate/prepare', REQUEST);
    expect(stillRefused.json.blocked?.code, showRes(stillRefused)).toBe('approver_not_in_team_list');

    // ── 3. The colleague's page: compare the admin's code, sign the anchor ──────────
    await openPage(pageB, gwB);
    await goInPage(pageB, '/team');
    const member = pageB.getByTestId('list-member');
    await expect(member).toBeVisible({ timeout: 60_000 });
    const bobsCode = await ownCode(member);
    // the admin's own code, read from the admin's page (the compare card of the colleague opens it)
    await expect(pageA.getByTestId('list-existing-title')).toBeVisible({ timeout: 60_000 });
    await shotA('3-colleagues-not-on-the-list');
    await pageA.getByTestId('join-existing').filter({ hasText: bob.name }).getByTestId('join-open').click();
    // once opened, the row is the compare card of that person
    const row = pageA.getByTestId('join-compare').filter({ hasText: bob.name });
    const annasCode = await ownCode(row);
    expect(annasCode).toHaveLength(24);
    await shotB('1-compare-step');
    // a wrong code first: counted, nothing matched
    await member.getByTestId('join-typed').fill('0000 0000 0000 0000 0000 0000');
    await member.getByTestId('join-check').click();
    await expect(member.getByTestId('join-wrong')).toBeVisible();
    await member.getByTestId('join-typed').fill(annasCode);
    await member.getByTestId('join-check').click();
    await expect(member.getByTestId('join-matched')).toBeVisible({ timeout: 30_000 });
    await giveCheck(member);
    await shotB('2-admin-code-matched');
    await member.getByTestId('join-sign').click();
    await expect(member.getByTestId('join-result')).toBeVisible({ timeout: 60_000 });
    await shotB('3-waiting-for-the-admin');
    const anchors = await db.query(`select user_id from team_anchors where team_id = $1`, [teamId]);
    expect(anchors.rows.map((r: { user_id: string }) => r.user_id)).toContain(bob.userId);

    T('3 colleague anchored');
    // ── 4. The admin compares the colleague's code and adds them (version 2) ─────────
    await row.getByTestId('join-typed').fill(bobsCode);
    await row.getByTestId('join-check').click();
    await expect(row.getByTestId('join-matched')).toBeVisible({ timeout: 30_000 });
    // the gateway verified the colleague's anchor against their own devices before the button opens
    await expect(row.getByTestId('join-anchor')).toContainText(/compared your identity code/, { timeout: 30_000 });
    await expect(row.getByTestId('join-sign')).toBeEnabled({ timeout: 30_000 });
    await shotA('4-colleague-code-matched');
    // (the password field of the add step sits above the compare card, with the id of the person being added)
    if (MODE === 'password') await pageA.locator(`#join-admin-password-${bob.userId}`).fill(PASSWORD);
    await row.getByTestId('join-sign').click();
    await expect(pageA.getByTestId('join-result').first()).toBeVisible({ timeout: 60_000 });
    await shotA('5-colleague-added');
    const heads2 = await db.query(`select version from team_member_lists where team_id = $1 order by version`, [teamId]);
    expect(heads2.rows.map((r: { version: number }) => r.version)).toEqual([1, 2]);
    // the colleague's page learns it from the gateway and says so
    await expect(pageB.getByTestId('list-member-result')).toBeVisible({ timeout: 90_000 });
    await shotB('4-on-the-list');

    T('4 colleague added');
    // No support (gateway #452): a member's message ends "Tell {name}, your team admin." with the name the admin SIGNED in the list
    // this gateway verified, never one from the Authority Server's records. Each gateway says which side it stands on.
    const trustB = await call(gwB, 'GET', '/api/mandate/team-trust?refresh=1');
    expect(trustB.json, showRes(trustB)).toMatchObject({ state: 'verified', self: 'member', adminName: 'Anna Admin' });
    const trustA = await call(gwA, 'GET', '/api/mandate/team-trust?refresh=1');
    expect(trustA.json, showRes(trustA)).toMatchObject({ state: 'verified', self: 'admin' });
    // ── 5. A person in the team but not on the list is refused as an approver ────────
    await setTeam([bob.userId, carol.userId]);
    const outsider = await call(gwA, 'POST', '/api/mandate/prepare', REQUEST);
    expect(outsider.json.blocked?.code, showRes(outsider)).toBe('approver_not_in_team_list');
    expect(JSON.stringify(outsider.json.blocked?.approvers), 'it names the one who is not on the list').toContain(carol.userId);
    expect(JSON.stringify(outsider.json.blocked?.approvers), 'and not the one who is').not.toContain(bob.userId);
    await setTeam([bob.userId]);

    T('5 outsider refused');
    // ── 6. The owner gives the mandate; the AI's action above the cap waits; the colleague approves ──
    const ok = await call(gwA, 'POST', '/api/mandate/prepare', REQUEST);
    expect(ok.status, showRes(ok)).toBe(200);
    expect(ok.json.blocked, showRes(ok)).toBeFalsy();
    const signed = await call(gwA, 'POST', '/api/mandate/sign', withCheck({ ...REQUEST, planHash: ok.json.planHash }));
    expect(signed.status, showRes(signed)).toBe(200);
    const authorizationId = signed.json.authorizationId as string;

    T('6 mandate given');
    const internal = new GatewayClient(gwA.mcpUrl, gwA.stack.secret);
    await internal.addIntegration(PAYMENTS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]);
    await internal.waitForIntegration('payments');
    // R3-1: the colleague's gateway has the same connector, with its own records data folder.
    const internalB = new GatewayClient(gwB.mcpUrl, gwB.stack.secret);
    await internalB.addIntegration(PAYMENTS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]);
    await internalB.waitForIntegration('payments');
    const agent = new Client({ name: 'team-approval-ai', version: '1.0.0' }, { capabilities: {} });
    await agent.connect(new SSEClientTransport(new URL(`${gwA.mcpUrl}/sse`)));
    try {
      await until('the payment mandate is live for the AI', async () => (/charge@/.test((await callTool(agent, 'list-authorizations', {})).text) ? true : undefined), 60_000, 1_000);
      // within the cap: no approval
      const small = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Small invoice', content: 'x', tags: tagsOf(3) });
      expect(small.isError, small.text).toBe(false);
      expect(small.text).not.toMatch(/Proposal ID/);
      // above the cap: waits
      // R3-1: the AI links the request it answers (`_source`), so each gateway must decide whether the card may read for it.
      const big = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Big invoice', content: 'x', tags: tagsOf(12), _source: { connector: 'payments', kind: 'record', id: 'r-1' } });
      const proposalId = /Proposal ID: (\S+?)\./.exec(big.text)?.[1];
      expect(proposalId, big.text).toBeTruthy();
      expect(await recordTitles(gwA.dataDir)).not.toContain('Big invoice');
      const ticketsBefore = (await db.query(`select count(*)::int as n from receipts where authorization_id = $1`, [authorizationId])).rows[0].n as number;

      T('6 ai small + big proposed');
      // the colleague approves on THEIR gateway page
      await goInPage(pageB, '/approvals');
      const card = await openCard(pageB, proposalId!);
      await expect(card.getByTestId('btn-reject')).toBeEnabled({ timeout: 30_000 });
      await shotB('5-the-card-of-the-owners-action');
      // R3-1 (re-check 2026-12-29): the colleague's gateway runs no read for the owner's request. Its connectors hold the COLLEAGUE's
      // records (here: Bob's own records data folder), not the ones the action runs on; the card shows only what is bound.
      const colleagueContext = await call(gwB, 'GET', `/proposal-status/${proposalId}/request-context`);
      expect(colleagueContext.json, showRes(colleagueContext)).toEqual({ request: { status: 'not_this_computer' }, history: { status: 'not_this_computer' } });
      // the owner's own gateway recognises its own filing after the Authority Server's round trip and goes on to its read, which
      // finds no shipped manifest for this test's connector
      const ownerContext = await call(gwA, 'GET', `/proposal-status/${proposalId}/request-context`);
      expect(ownerContext.status, showRes(ownerContext)).toBe(200);
      expect(ownerContext.json, showRes(ownerContext)).toEqual({ request: { status: 'unreadable', reason: 'connector not installed' }, history: { status: 'no_customer_link' } });
      // no preview is declared for this connector on either gateway: the colleague's answer is the ordinary "nothing to read"
      const colleaguePreview = await call(gwB, 'GET', `/proposal-status/${proposalId}/preview`);
      expect(colleaguePreview.json, showRes(colleaguePreview)).toEqual({ status: 'none' });
      // and the colleague's card says so in words, with nothing read from the colleague's connector
      await expect(card.getByTestId('au10-request')).toHaveAttribute('data-request-status', 'unreadable', { timeout: 30_000 });
      await expect(card.getByTestId('au10-request')).toContainText(/not available on this computer/i);
      await expect(card).not.toContainText(/Now \(from|Unchanged in|You approve revision/);
      await giveCheck(card);
      await card.getByTestId('btn-approve').click();
      await until('the colleague\'s decision was counted and the action ran', async () => ((await recordTitles(gwA.dataDir)).includes('Big invoice') ? true : undefined), 120_000, 1_000);
      await shotB('6-approved');
      const ticketsAfter = (await db.query(`select count(*)::int as n from receipts where authorization_id = $1`, [authorizationId])).rows[0].n as number;
      expect(ticketsAfter, 'one more ticket, issued after the approval').toBe(ticketsBefore + 1);
      expect((await recordTitles(gwA.dataDir)).filter((t) => t === 'Big invoice'), 'it ran once').toHaveLength(1);
      const status = await callTool(agent, 'check-pending-commitments', { proposal_id: proposalId });
      expect(status.text).not.toMatch(/awaiting|pending approval/i);

      T('6 colleague approved and ran');
      // ── 7. The owner cannot approve her own action as a colleague ───────────────────
      await setTeam([alice.userId, bob.userId]);
      const own = await call(gwA, 'POST', '/api/mandate/prepare', { ...REQUEST, title: 'Supplier payments (two approvers)' });
      expect(own.json.blocked, `the owner may name herself next to a colleague: ${showRes(own)}`).toBeFalsy();
      const own2 = await call(gwA, 'POST', '/api/mandate/sign', withCheck({ ...REQUEST, title: 'Supplier payments (two approvers)', planHash: own.json.planHash }));
      expect(own2.status, showRes(own2)).toBe(200);
      await until('the second mandate is live', async () => ((await callTool(agent, 'list-authorizations', {})).text.match(/charge@/g)?.length ?? 0) >= 2 ? true : undefined, 60_000, 1_000);
      const again = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Second big invoice', content: 'x', tags: tagsOf(15) });
      const second = /Proposal ID: (\S+?)\./.exec(again.text)?.[1];
      expect(second, again.text).toBeTruthy();
      T('7 second mandate live and proposal');
      // The owner's own gateway page does not offer her own action to her as an approver; the Authority Server, asked directly in her
      // name, refuses her decision (the proposer never counts); nothing ran.
      await goInPage(pageA, '/approvals');
      await pageA.waitForTimeout(2_000);
      await expect(pageA.locator(`[data-testid="approval-row"][data-proposal-id="${second}"]`)).toHaveCount(0);
      await shotA('6-owner-own-action-not-offered');
      // A decision that carries the right content fingerprint, so the refusal is about WHO decides and nothing else.
      const prop = await http(stack.asUrl, 'GET', `/api/proposals/${second}`, { apiKey: alice.apiKey });
      const fingerprint = (prop.json?.proposal?.contentHash ?? prop.json?.contentHash) as string | undefined;
      expect(fingerprint, `the proposal's content fingerprint: ${show(prop).slice(0, 300)}`).toMatch(/^sha256:/);
      const asked = await http(stack.asUrl, 'POST', `/api/proposals/${second}/approve`, { apiKey: alice.apiKey, body: { domain: 'owner', proposalContentHash: fingerprint } });
      expect(asked.status, `the proposer's own approval is refused: ${show(asked)}`).toBeGreaterThanOrEqual(400);
      expect(asked.status).toBeLessThan(500);
      expect(codeOf(asked), `the Authority Server names why: ${show(asked)}`).toBe('DECIDER_INVALID');
      expect(await recordTitles(gwA.dataDir), 'the proposer\'s own approval never ran the action').not.toContain('Second big invoice');
      // the colleague still can
      await goInPage(pageB, '/approvals');
      const seen = await call(gwB, 'GET', '/api/proposals?approver=me');
      T(`bob's list: ${JSON.stringify((seen.json?.proposals ?? seen.json ?? []).map?.((x: { id: string; status?: string }) => `${x.id}:${x.status}`))} wants ${second}`);
      // The earlier card stays open on the colleague's page showing its result; a fresh load of the page starts with what waits now.
      await pageB.goto(`${gwB.url}/approvals`);
      await unlockIfAsked(pageB, '/approvals');
      const card2 = await openCard(pageB, second!);
      await giveCheck(card2);
      await card2.getByTestId('btn-approve').click();
      await until('the second action ran after the colleague approved', async () => ((await recordTitles(gwA.dataDir)).includes('Second big invoice') ? true : undefined), 120_000, 1_000);

      // ── 7b. Review: the colleague's approval above the cap is in, and the owner still approves (0.8 Group roles, rule 7) ──
      // The card on the colleague's page says so in words (independent review 2027-01-01), never "nothing more is needed";
      // the action runs only after the owner approved on her own page. The two automatic mandates end first, so this one is the AI's.
      for (const id of [authorizationId, own2.json.authorizationId as string]) {
        const ended = await call(gwA, 'POST', '/api/mandate/revoke', withCheck({ authorizationId: id }));
        expect(ended.status, showRes(ended)).toBeLessThan(300);
      }
      const REVIEW = { ...REQUEST, mode: 'review', title: 'Supplier payments (review)' };
      const rp = await call(gwA, 'POST', '/api/mandate/prepare', REVIEW);
      expect(rp.json.blocked, showRes(rp)).toBeFalsy();
      expect(rp.json.mode, showRes(rp)).toBe('review');
      const rs = await call(gwA, 'POST', '/api/mandate/sign', withCheck({ ...REVIEW, planHash: rp.json.planHash }));
      expect(rs.status, showRes(rs)).toBe(200);
      // by id: list-authorizations names each mandate's area twice on its line, so a word count says nothing
      const reviewId = rs.json.authorizationId as string;
      const endedIds = [authorizationId, own2.json.authorizationId as string];
      await until('the Review mandate is live for the AI and the ended ones are not', async () => {
        const t = (await callTool(agent, 'list-authorizations', {})).text;
        return t.includes(`Mandate id: ${reviewId}`) && endedIds.every((id) => !t.includes(`Mandate id: ${id}`)) ? true : undefined;
      }, 60_000, 1_000);
      const rev = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Reviewed big invoice', content: 'x', tags: tagsOf(12) });
      const third = /Proposal ID: (\S+?)\./.exec(rev.text)?.[1];
      expect(third, rev.text).toBeTruthy();
      await pageB.goto(`${gwB.url}/approvals`);
      await unlockIfAsked(pageB, '/approvals');
      const card3 = await openCard(pageB, third!);
      await giveCheck(card3);
      await card3.getByTestId('btn-approve').click();
      await expect(card3).toContainText('You approved this request. It runs only after Anna Admin approves it too.', { timeout: 60_000 });
      await expect(card3).not.toContainText(/nothing more is needed/i);
      await shotB('7b-colleague-approved-owner-still-approves');
      await pageA.waitForTimeout(3_000);
      expect(await recordTitles(gwA.dataDir), 'nothing ran on the colleague\'s approval alone').not.toContain('Reviewed big invoice');
      // the owner approves on her page: now it runs, once
      await pageA.goto(`${gwA.url}/approvals`);
      await unlockIfAsked(pageA, '/approvals');
      const ownerCard = await openCard(pageA, third!);
      await giveCheck(ownerCard);
      await ownerCard.getByTestId('btn-approve').click();
      await until('the Review action ran after the owner approved too', async () => ((await recordTitles(gwA.dataDir)).includes('Reviewed big invoice') ? true : undefined), 120_000, 1_000);
      expect((await recordTitles(gwA.dataDir)).filter((t) => t === 'Reviewed big invoice'), 'it ran once').toHaveLength(1);
      T('7b review: colleague, then owner');

      // ── 8. An Authority Server that now says "no list" after this gateway PINNED one must not get a second version 1 ──
      // (a hacked or rolled-back server hiding the list the admin signed): the list rows are removed under the running gateway.
      await db.query(`delete from team_member_lists where team_id = $1`, [teamId]);
      const before = (await db.query(`select count(*)::int as n from team_member_lists where team_id = $1`, [teamId])).rows[0].n as number;
      expect(before).toBe(0);
      const trust = await call(gwA, 'GET', '/api/mandate/team-trust?refresh=1');
      expect(trust.json, showRes(trust)).toMatchObject({ state: 'warning', code: 'team_list_rollback', blocking: true });
      const view = await call(gwA, 'GET', `/api/team-join/admin/${teamId}`);
      expect(view.status, `no start card is offered: ${showRes(view)}`).toBeGreaterThanOrEqual(400);
      expect(view.json?.code, showRes(view)).toBe('trust_unavailable');
      const start = await call(gwA, 'POST', `/api/team-join/admin/${teamId}/start`, withCheck({}));
      expect(start.status, showRes(start)).toBe(409);
      expect(start.json?.code, showRes(start)).toBe('list_exists');
      expect((await db.query(`select count(*)::int as n from team_member_lists where team_id = $1`, [teamId])).rows[0].n, 'nothing was signed').toBe(0);
      await pageA.goto(`${gwA.url}/team`);
      await unlockIfAsked(pageA, '/team');
      await expect(pageA.locator('.page-title').first()).toBeVisible({ timeout: 30_000 });
      await pageA.waitForTimeout(2_000);
      await expect(pageA.getByTestId('list-start'), 'the page offers no second start').toHaveCount(0);
      await shotA('7-no-second-start');
    } finally {
      await agent.close().catch(() => undefined);
    }
  } finally {
    await pageA.context().close().catch(() => undefined);
    await pageB.context().close().catch(() => undefined);
  }
});

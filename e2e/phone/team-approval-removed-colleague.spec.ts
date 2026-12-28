/**
 * A colleague who was removed after the mandate was given no longer counts at the OWNER's gateway (team approval, pilot point P4).
 *
 * Same stack as team-approval-colleague.spec.ts (two real gateways, the real Authority Server with device keys on, the real records
 * connector, real browsers). Here the admin and the owner are one person; the colleague is on the signed member list and named in
 * the owner's mandate. Then:
 *   1. The colleague approves the owner's AI action on their own gateway page; the action runs (the baseline).
 *   2. The AI proposes a second action above the cap; the owner's MCP server is stopped so nothing can run it.
 *   3. The colleague approves it on their own gateway page with a valid device key; the Authority Server holds the decision.
 *   4. THEN the admin removes the colleague with a signed member list (version 3). An honest Authority Server closes the approved
 *      proposal at once (its only approval came from the colleague; asserted). Then it is made to NOT enforce the removal (its
 *      membership row of the colleague is switched back on and the proposal put back as it was), as a hacked or lazy server would.
 *   5. THEN the owner's MCP server starts again, meets the committed proposal and refuses to run it: the colleague is not on the
 *      member list it has verified now. Nothing ran. (Server first: the Authority Server is asked first and, not enforcing the removal,
 *      issues a ticket; the gateway's own check is the last guard and does not use it.)
 *      (Order: decision on file, then removal, then run.)
 *
 * Not covered: the colleague's own gateway after its 5 and 15 minute windows (S2); a phone;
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
// Outside the machine's lanes and the other phone-suite gateways (19985+ belongs to the S1 colleague spec).
const BASE_PORT = e2ePort(19998);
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

test('a colleague removed from the signed member list no longer counts at the owner\'s gateway, even when the Authority Server still counts them', async ({ browser }) => {
  test.setTimeout(Number(process.env.HAP_E2E_COLLEAGUE_TIMEOUT ?? 600_000));
  const alice = await newPerson(stack, 'Anna Admin');
  const bob = await newPerson(stack, 'Ben Colleague');
  const gwA = await newGateway(alice, 'p4-alice');
  const gwB = await newGateway(bob, 'p4-bob');
  const aliceSetup = await setUp(gwA, alice);
  await setUp(gwB, bob);

  const made = await http(stack.asUrl, 'POST', '/api/groups', { apiKey: alice.apiKey, body: { name: `Muster P4 ${Date.now()}` } });
  expect(made.status, show(made)).toBe(201);
  const teamId = made.json.group.id as string;
  const join = await http(stack.asUrl, 'POST', '/api/groups/join', { apiKey: bob.apiKey, body: { inviteCode: made.json.inviteCode } });
  expect(join.status, show(join)).toBe(202);
  const conf = await http(stack.asUrl, 'POST', `/api/groups/${teamId}/requests/${bob.userId}`, { apiKey: alice.apiKey, body: { action: 'confirm' } });
  expect(conf.status, show(conf)).toBe(200);
  for (const g of [gwA, gwB]) expect((await call(g, 'POST', '/resync-gates')).status).toBe(200);
  const charge = newestProfileId('charge');
  const cfg = await http(stack.asUrl, 'PUT', `/api/groups/${teamId}/profile-config/${encodeURIComponent(charge)}`, {
    apiKey: alice.apiKey, body: { grantors: [alice.userId], approvers: [bob.userId], approvals: 1, caps: { amount_max: { value: 5, kind: 'approval' } } },
  });
  expect(cfg.status, show(cfg)).toBe(200);

  const pageA = await (await browser.newContext()).newPage();
  const pageB = await (await browser.newContext()).newPage();
  try {
    // The member list, as in the S1 spec: the admin starts it, the colleague signs the anchor, the admin adds them.
    await openPage(pageA, gwA);
    // P1: the list is started with TWO devices that can sign. A second device (a phone) joins the admin's chain first (seam, as the S1 spec).
    await admitSecondDevice(alice, aliceSetup.recoveryCode, await newPhone(stack.appUrl));
    await pageA.goto(`${gwA.url}/team`);
    await unlockIfAsked(pageA, '/team');
    await expect(pageA.getByTestId('list-start')).toBeVisible({ timeout: 30_000 });
    await giveCheck(pageA.getByTestId('list-start'));
    await pageA.getByTestId('list-start-sign').click();
    await expect(pageA.getByTestId('list-start-result')).toBeVisible({ timeout: 60_000 });
    // As in the S1 spec: the gateway reads and verifies the list once (here through a give that must still be refused).
    const stillRefused = await call(gwA, 'POST', '/api/mandate/prepare', {
      profile: 'charge', limits: { read_access: 'unlimited', amount_max: 20, amount_daily_max: 100, amount_monthly_max: 500, charge_daily_max: 5, manage_daily_max: 0 },
      scope: { currency: 'EUR' }, intent: 'Pay the supplier invoices of the team.', mode: 'automatic', ttlSeconds: 3600, title: 'Supplier payments', team: teamId,
    });
    expect(stillRefused.json.blocked?.code, showRes(stillRefused)).toBe('approver_not_in_team_list');
    await openPage(pageB, gwB);
    await goInPage(pageB, '/team');
    const member = pageB.getByTestId('list-member');
    await expect(member).toBeVisible({ timeout: 60_000 });
    const bobsCode = await ownCode(member);
    await expect(pageA.getByTestId('list-existing-title')).toBeVisible({ timeout: 60_000 });
    await pageA.getByTestId('join-existing').filter({ hasText: bob.name }).getByTestId('join-open').click();
    const row = pageA.getByTestId('join-compare').filter({ hasText: bob.name });
    const annasCode = await ownCode(row);
    await member.getByTestId('join-typed').fill(annasCode);
    await member.getByTestId('join-check').click();
    await expect(member.getByTestId('join-matched')).toBeVisible({ timeout: 30_000 });
    await giveCheck(member);
    await member.getByTestId('join-sign').click();
    await expect(member.getByTestId('join-result')).toBeVisible({ timeout: 60_000 });
    await row.getByTestId('join-typed').fill(bobsCode);
    await row.getByTestId('join-check').click();
    await expect(row.getByTestId('join-matched')).toBeVisible({ timeout: 30_000 });
    await expect(row.getByTestId('join-sign')).toBeEnabled({ timeout: 30_000 });
    // the password field of the add step sits above the compare card, with the id of the person being added
    if (MODE === 'password') await pageA.locator(`#join-admin-password-${bob.userId}`).fill(PASSWORD);
    await row.getByTestId('join-sign').click();
    await expect(pageA.getByTestId('join-result').first()).toBeVisible({ timeout: 60_000 });
    expect((await db.query(`select version from team_member_lists where team_id = $1 order by version`, [teamId])).rows.map((r: { version: number }) => r.version)).toEqual([1, 2]);
    await expect(pageB.getByTestId('list-member-result')).toBeVisible({ timeout: 90_000 });

    // The owner gives the mandate that names the colleague as approver above the cap.
    const REQUEST = {
      profile: 'charge', limits: { read_access: 'unlimited', amount_max: 20, amount_daily_max: 100, amount_monthly_max: 500, charge_daily_max: 5, manage_daily_max: 0 },
      scope: { currency: 'EUR' }, intent: 'Pay the supplier invoices of the team.', mode: 'automatic', ttlSeconds: 3600, title: 'Supplier payments', team: teamId,
    };
    const prepared = await call(gwA, 'POST', '/api/mandate/prepare', REQUEST);
    expect(prepared.status, showRes(prepared)).toBe(200);
    expect(prepared.json.blocked, showRes(prepared)).toBeFalsy();
    const signed = await call(gwA, 'POST', '/api/mandate/sign', withCheck({ ...REQUEST, planHash: prepared.json.planHash }));
    expect(signed.status, showRes(signed)).toBe(200);
    const authorizationId = signed.json.authorizationId as string;

    const internal = new GatewayClient(gwA.mcpUrl, gwA.stack.secret);
    await internal.addIntegration(PAYMENTS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]);
    await internal.waitForIntegration('payments');
    const agent = new Client({ name: 'team-approval-p4-ai', version: '1.0.0' }, { capabilities: {} });
    await agent.connect(new SSEClientTransport(new URL(`${gwA.mcpUrl}/sse`)));
    try {
      await until('the payment mandate is live for the AI', async () => (/charge@/.test((await callTool(agent, 'list-authorizations', {})).text) ? true : undefined), 60_000, 1_000);

      // 1. Baseline: the colleague on the list approves, the action runs.
      const first = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Invoice before removal', content: 'x', tags: tagsOf(12) });
      const firstId = /Proposal ID: (\S+?)\./.exec(first.text)?.[1];
      expect(firstId, first.text).toBeTruthy();
      await goInPage(pageB, '/approvals');
      const card1 = await openCard(pageB, firstId!);
      await expect(card1.getByTestId('btn-reject')).toBeEnabled({ timeout: 30_000 });
      await giveCheck(card1);
      await card1.getByTestId('btn-approve').click();
      await until('the colleague\'s approval ran the first action', async () => ((await recordTitles(gwA.dataDir)).includes('Invoice before removal') ? true : undefined), 120_000, 1_000);

      // 2. A second action waits. The owner's MCP server is stopped, so nothing can run it while the order below happens.
      const ticketsBefore = (await db.query(`select count(*)::int as n from receipts where authorization_id = $1`, [authorizationId])).rows[0].n as number;
      const second = await callTool(agent, 'payments__create_record', { type: 'note', title: 'Invoice after removal', content: 'x', tags: tagsOf(14) });
      const secondId = /Proposal ID: (\S+?)\./.exec(second.text)?.[1];
      expect(secondId, second.text).toBeTruthy();
      await agent.close().catch(() => undefined);
      await pm.stopProcess('p4-alice-mcp');

      // 3. The colleague, still on the list, approves it with a valid device key; the Authority Server holds the decision.
      await pageB.goto(`${gwB.url}/approvals`);
      await unlockIfAsked(pageB, '/approvals');
      const card2 = await openCard(pageB, secondId!);
      await expect(card2.getByTestId('btn-reject')).toBeEnabled({ timeout: 30_000 });
      await giveCheck(card2);
      await card2.getByTestId('btn-approve').click();
      await until('the Authority Server holds the colleague\'s device decision', async () => (
        (await db.query(`select count(*)::int as n from proposal_decisions where proposal_id = $1 and user_id = $2`, [secondId, bob.userId])).rows[0].n > 0 ? true : undefined
      ), 60_000, 1_000);
      expect(await recordTitles(gwA.dataDir), 'the owner\'s MCP server was down: nothing ran yet').not.toContain('Invoice after removal');

      // 4. THEN the admin removes the colleague (signed list version 3), and the Authority Server is made not to enforce it
      // (the colleague's membership row is switched back on, and the approved proposal it closed at the removal is put back as it
      // was): only the owner's gateway can stop what happens next.
      const bobDidOnList = (await call(gwA, 'GET', '/api/mandate/team-trust?refresh=1')).json?.members?.find((m: { name: string }) => m.name === bob.name)?.did as string | undefined;
      expect(bobDidOnList, 'the colleague is on the verified list').toBeTruthy();
      expect((await db.query(`select status from proposals where id = $1`, [secondId])).rows[0].status, 'approved, waiting for the owner\'s gateway').toBe('committed');
      const snapshot = `e2e_p4_${Date.now()}`;
      await db.query(`create table ${snapshot} as select * from proposals where id = $1`, [secondId]);
      const removed = await call(gwA, 'POST', `/api/team-changes/${teamId}/remove`, withCheck({ did: bobDidOnList }));
      expect(removed.status, showRes(removed)).toBe(200);
      expect((await db.query(`select version from team_member_lists where team_id = $1 order by version`, [teamId])).rows.map((r: { version: number }) => r.version)).toEqual([1, 2, 3]);
      // An honest Authority Server closes the approved proposal at the removal: its only approval came from the removed colleague
      // (AS 0.6.x, security review 4b; the approved sentence of the ticket route).
      const closedAtRemoval = (await db.query(`select status, refusal from proposals where id = $1`, [secondId])).rows[0] as { status: string; refusal: { code?: string; message?: string } | null };
      expect(closedAtRemoval.status, 'the honest server closed it at the removal').toBe('refused');
      expect(closedAtRemoval.refusal?.message).toBe('An approval on this action came from someone who is no longer in the team, so it no longer counts. Nothing ran.');
      // The dishonest server: the removal is not applied, the proposal is as it was before it.
      await db.query(`update group_members set status = 'active', disabled_at = null, disabled_by = null where group_id = $1 and user_id = $2`, [teamId, bob.userId]);
      await db.query(`delete from proposals where id = $1`, [secondId]);
      await db.query(`insert into proposals select * from ${snapshot}`);
      await db.query(`drop table ${snapshot}`);
      expect((await db.query(`select status from proposals where id = $1`, [secondId])).rows[0].status).toBe('committed');
      const ownerTrust = await call(gwA, 'GET', '/api/mandate/team-trust?refresh=1');
      expect(JSON.stringify(ownerTrust.json?.members ?? []), 'the owner\'s gateway no longer lists the colleague').not.toContain(bob.name);

      // 5. THEN the owner's MCP server runs again and meets the committed proposal: it does not run it, says why, asks for no ticket.
      await startMcpServer(pm, gwA.stack, 'p4-alice-mcp-2');
      // a fresh MCP server starts locked; the control plane hands it the vault key when the owner unlocks (here: the unlock password)
      const unlocked = await call(gwA, 'POST', '/auth/unlock', { password: PASSWORD });
      expect(unlocked.status, showRes(unlocked)).toBe(200);
      const agent2 = new Client({ name: 'team-approval-p4-ai-2', version: '1.0.0' }, { capabilities: {} });
      await agent2.connect(new SSEClientTransport(new URL(`${gwA.mcpUrl}/sse`)));
      try {
        // Server first: the owner's gateway asks the Authority Server first. This one is made not to enforce the removal, so it issues the
        // ticket and marks the proposal executed (it never reopens it). The gateway's own list check is the last guard: it does not use the
        // ticket and closes its record. The poll loop (every few seconds) does this on its own; wait for the END state, not for a text that
        // can be read before the loop has run (then the answer would be a bare "executed").
        await until('the Authority Server issued its ticket and the proposal is closed there', async () => (
          (await db.query(`select status from proposals where id = $1`, [secondId])).rows[0]?.status === 'executed'
          && (await db.query(`select count(*)::int as n from receipts where authorization_id = $1`, [authorizationId])).rows[0].n === ticketsBefore + 1 ? true : undefined
        ), 120_000, 2_000);
        let lastText = '';
        const reason = await until('the owner\'s gateway says it did not run the proposal and names the removed colleague as the reason', async () => {
          const s = await callTool(agent2, 'check-pending-commitments', { proposal_id: secondId });
          if (s.text !== lastText) { lastText = s.text; console.error(`[P4] check-pending-commitments says: ${s.text.slice(0, 600)}`); }
          return /did not run it/.test(s.text) ? s.text : undefined;
        }, 120_000, 3_000).catch((e) => { throw new Error(`${(e as Error).message}; last answer: ${lastText.slice(0, 600)}`); });
        expect(reason, 'the approved sentence names the reason').toContain("Tell the person: the approver is no longer on the team's member list.");
        expect(reason, 'never read as a success').not.toMatch(/EXECUTED|and executed/);
        await new Promise((r) => setTimeout(r, 8_000));   // longer than the poll interval: nothing changes afterwards
        const second = await callTool(agent2, 'check-pending-commitments', { proposal_id: secondId });
        expect(second.text, 'a second check says the same').toMatch(/did not run it/);
        expect(second.text).not.toMatch(/EXECUTED|and executed/);
        // What the owner's page reads for it (GET /proposal-status/:id/outcome, which feeds the page's outcome box): not run, and never the gateway's
        // internal sentence. The words of the box ("Not run" + the approved text) are asserted in the approval-card unit test: in this harness the
        // owner's page cannot show the box (after the MCP server's restart and API unlock it reports "Could not reach the server" for its reads).
        const outcome = await call(gwA, 'GET', `/proposal-status/${secondId}/outcome`);
        expect(outcome.status, showRes(outcome)).toBe(200);
        expect(outcome.json, 'the page is told: failed, not run, with no internal sentence').toMatchObject({ state: 'failed', outcome: 'not_run' });
        expect((outcome.json as { detail?: unknown }).detail, 'the internal sentence stays on the gateway').toBeUndefined();
        expect(await recordTitles(gwA.dataDir), 'the removed colleague\'s approval did not run the action').not.toContain('Invoice after removal');
        expect((await db.query(`select status from proposals where id = $1`, [secondId])).rows[0].status, 'closed at the Authority Server: never reopened').toBe('executed');
        expect((await db.query(`select count(*)::int as n from receipts where authorization_id = $1`, [authorizationId])).rows[0].n, 'the Authority Server issued one ticket; the gateway did not use it and none was asked for again').toBe(ticketsBefore + 1);
      } finally {
        await agent2.close().catch(() => undefined);
      }
    } finally {
      await agent.close().catch(() => undefined);
    }
  } finally {
    await pageA.context().close().catch(() => undefined);
    await pageB.context().close().catch(() => undefined);
  }
});

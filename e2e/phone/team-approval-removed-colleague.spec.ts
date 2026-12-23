/**
 * A colleague who was removed after the mandate was given no longer counts at the OWNER's gateway (team approval, pilot point P4).
 *
 * Same stack as team-approval-colleague.spec.ts (two real gateways, the real Authority Server with device keys on, the real records
 * connector, real browsers). Here the admin and the owner are one person; the colleague is on the signed member list and named in
 * the owner's mandate. Then:
 *   1. The colleague approves the owner's AI action on their own gateway page; the action runs (the baseline).
 *   2. The AI proposes a second action above the cap; the owner's MCP server is stopped so nothing can run it.
 *   3. The colleague approves it on their own gateway page with a valid device key; the Authority Server holds the decision.
 *   4. THEN the admin removes the colleague with a signed member list (version 3), and the Authority Server is made to NOT enforce
 *      the removal (its membership row of the colleague is switched back on), as a hacked or lazy server would.
 *   5. THEN the owner's MCP server starts again, meets the committed proposal and refuses to run it: the colleague is not on the
 *      member list it has verified now. Nothing ran, no ticket was asked for.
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

async function setUp(gw: Gw, p: Person): Promise<string> {
  const start = await call(gw, 'POST', '/auth/device/setup/start', withCheck({ label: 'Office computer', checkKey: true }));
  expect(start.status, showRes(start)).toBe(200);
  const fin = await call(gw, 'POST', '/auth/device/setup/finish', { setupId: start.json.setupId, enrolmentCode: await enrolmentCode(stack, db, p) });
  expect(fin.status, showRes(fin)).toBe(200);
  expect(fin.json.signedIn, showRes(fin)).toBe(true);
  return start.json.rootDid as string;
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
  await setUp(gwA, alice);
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
    await goInPage(pageA, '/team');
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
    // the admin's unlock-password field sits above the compare card, not inside it (the S1 spec's giveCheck(row) does not find it)
    await giveCheck(pageA.getByTestId('join-requests'));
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
      await pageB.locator('#unlock-password, .page-title').first().waitFor({ timeout: 30_000 });
      if (await pageB.locator('#unlock-password').isVisible().catch(() => false)) {
        await pageB.locator('#unlock-password').fill(PASSWORD);
        await pageB.locator('#unlock-password').press('Enter');
        await expect(pageB.locator('.page-title').first()).toBeVisible({ timeout: 30_000 });
      }
      await pageB.waitForTimeout(2_000);
      const card2 = await openCard(pageB, secondId!);
      await expect(card2.getByTestId('btn-reject')).toBeEnabled({ timeout: 30_000 });
      await giveCheck(card2);
      await card2.getByTestId('btn-approve').click();
      await until('the Authority Server holds the colleague\'s device decision', async () => (
        (await db.query(`select count(*)::int as n from proposal_decisions where proposal_id = $1 and user_id = $2`, [secondId, bob.userId])).rows[0].n > 0 ? true : undefined
      ), 60_000, 1_000);
      expect(await recordTitles(gwA.dataDir), 'the owner\'s MCP server was down: nothing ran yet').not.toContain('Invoice after removal');

      // 4. THEN the admin removes the colleague (signed list version 3), and the Authority Server is made not to enforce it
      // (the colleague's membership row is switched back on): only the owner's gateway can stop what happens next.
      const bobDidOnList = (await call(gwA, 'GET', '/api/mandate/team-trust?refresh=1')).json?.members?.find((m: { name: string }) => m.name === bob.name)?.did as string | undefined;
      expect(bobDidOnList, 'the colleague is on the verified list').toBeTruthy();
      const removed = await call(gwA, 'POST', `/api/team-changes/${teamId}/remove`, withCheck({ did: bobDidOnList }));
      expect(removed.status, showRes(removed)).toBe(200);
      expect((await db.query(`select version from team_member_lists where team_id = $1 order by version`, [teamId])).rows.map((r: { version: number }) => r.version)).toEqual([1, 2, 3]);
      await db.query(`update group_members set status = 'active', disabled_at = null, disabled_by = null where group_id = $1 and user_id = $2`, [teamId, bob.userId]);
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
        let lastText = '';
        const reason = await until('the owner\'s gateway names the removed colleague (not on the team member list) as the reason', async () => {
          const s = await callTool(agent2, 'check-pending-commitments', { proposal_id: secondId });
          if (s.text !== lastText) { lastText = s.text; console.error(`[P4] check-pending-commitments says: ${s.text.slice(0, 600)}`); }
          return /not on the team member list/.test(s.text) ? s.text : undefined;
        }, 120_000, 3_000).catch((e) => { throw new Error(`${(e as Error).message}; last answer: ${lastText.slice(0, 600)}`); });
        expect(reason).toMatch(/not on the team member list this gateway has verified now/);
        expect(reason).not.toMatch(/no team member list it has verified now/);
        await new Promise((r) => setTimeout(r, 5_000));
        expect(await recordTitles(gwA.dataDir), 'the removed colleague\'s approval did not run the action').not.toContain('Invoice after removal');
        expect((await db.query(`select count(*)::int as n from receipts where authorization_id = $1`, [authorizationId])).rows[0].n, 'no ticket was asked for').toBe(ticketsBefore);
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

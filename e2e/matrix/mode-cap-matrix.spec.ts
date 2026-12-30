/**
 * Every commitment mode × with/without the team's cap × personal/team × under/above the cap: where each action ENDS.
 *
 * For every row the AI makes the same three calls under one mandate (a payment of 3, of 12, and of 25 against amount_max 20;
 * the team's approval cap, where there is one, is 5) and the test asserts the end state:
 *   runs      it ran once, no one was asked;
 *   waits     for whom, by name: each one named finds the card on their own page, nobody else gets one, and once all of
 *             them approved it ran once ("nobody waits on a card that does not exist", gateway #434 / AS #67);
 *   refused   with which sentence (the AI's answer), nothing ran, nothing waits;
 *   no give   the mandate itself is refused at signing, with the gateway's sentence.
 *
 * What is expected comes from content/0.8/protocol.md, Group roles rules 4, 5 and 7, and Commitment Modes rules 3–6:
 *   - personal: automatic runs; review waits for the owner; review_above_cap needs approvers other than the owner (rule 4):
 *     not given;
 *   - team without a cap: automatic runs; review waits for the owner; review_above_cap needs the team's approvers (rule 7):
 *     not given;
 *   - team with a cap: automatic is signed review_above_cap (rule 7): below the cap it runs, above it waits for Ben;
 *     review below the cap waits for the owner only, above it for the owner AND Ben (rule 7, second paragraph);
 *     review_above_cap as automatic.
 *
 * Real: the Authority Server (device keys on), three gateways (control plane + MCP server, each its own data folder and device
 * chain), the records connector declared under the charge profile (the number of tags stands for the amount, as in
 * e2e/phone/team-approval-review-mode.spec.ts), the gateway pages in Chromium, the AI as an MCP client. The check is Touch ID
 * (the debug helper) on a Mac, the unlock password elsewhere. Seams: the account-key sign-in, the set-up and the member list
 * through the gateways' own routes; the admin's second device written into her chain.
 *
 * Known red rows are marked with the pull requests that fix them (HAP_E2E_MATRIX_KNOWN_RED, default below); a marked row that
 * passes fails the run, so the marker is removed when the fix lands. Never skipped silently.
 */
import { test, expect, type Page, type Browser } from '@playwright/test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import type pg from 'pg';
import { appendFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ProcessManager } from '../../src/helpers/process-manager';
import { GW_DIR, PROFILES_DIR, RECORDS_INTEGRATION, newSecret, recordTitles, startControlPlane, startMcpServer, type StackOptions } from '../../src/helpers/gateway-stack';
import { GatewayClient } from '../../src/helpers/gateway-client';
import { buildEntry, entryHash, rootKeyFromRecoveryCode, signEntry, verifyChain, type ChainEntry } from '@humanagencyp/hap-core/device-keys';
import { assertion, newPhone } from '../../src/helpers/phone-passkey';
import { waitForPanelStill } from '../../src/helpers/gateway-ui';
import { e2ePort } from '../../src/helpers/ports';
import { connectDb, enrolmentCode, http, newPerson, show, stackFromEnv, until, type PhoneStack, type Person } from '../../src/helpers/phone-app';

const helper = process.env.HAP_E2E_HELPER_APP;
const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
const HAS_PASSWORD_CHECK = existsSync(join(GW_DIR, 'apps', 'control-plane', 'src', 'lib', 'password-check.ts'));
const NO_TOUCH_ID_HERE = process.platform !== 'darwin' || process.arch !== 'arm64';
const CHECK: 'touch' | 'password' | null = helper ? 'touch' : HAS_PASSWORD_CHECK && NO_TOUCH_ID_HERE ? 'password' : null;

test.skip(!!unavailable, `the stack is not available: ${unavailable}`);
test.skip(!CHECK, 'a check key is needed: the password check key (a computer without Touch ID) or the debug unlock helper (HAP_E2E_HELPER_APP)');
test.skip(({ browserName }) => browserName !== 'chromium', 'the gateway page is the same in every browser');
test.use({ launchOptions: { args: ['--disable-blink-features=AutomationControlled'] } });

const PASSWORD = 'correct horse battery staple 42';
// Six ports (three gateways). Outside the machine's lanes and the rest of the suite; HAP_E2E_MATRIX_PORT moves them.
const BASE_PORT = Number(process.env.HAP_E2E_MATRIX_PORT ?? e2ePort(16920));
/** Rows known red today, each with the pull requests that fix it. */
const KNOWN_RED: Record<string, string> = Object.fromEntries(
  (process.env.HAP_E2E_MATRIX_KNOWN_RED ?? 'team-cap/review=suveren-gateway #434 + suveren-authority-server #67 (temp/1.0/review-teamcap-stuck.md)')
    .split(';').map((x) => x.trim()).filter(Boolean).map((x) => { const i = x.indexOf('='); return i < 0 ? [x, 'a fix not merged yet'] : [x.slice(0, i), x.slice(i + 1)]; }),
);

// ─── The stack (three people, three gateways) ───────────────────────────────────────────────────────────────────────────

interface Res { status: number; json: any }
interface Gw { who: string; url: string; mcpUrl: string; stack: StackOptions; headers: Record<string, string>; dataDir: string; person: Person; rootDid: string; recoveryCode: string }
const showRes = (r: Res): string => `${r.status} ${JSON.stringify(r.json).slice(0, 800)}`;
const withCheck = <T extends object>(body: T): T & { password?: string } => (CHECK === 'password' ? { ...body, password: PASSWORD } : body);

let stack: PhoneStack;
let db: pg.Client;
const pm = new ProcessManager();
const dirs: string[] = [];
let nextPort = BASE_PORT;
let anna: Gw; let ben: Gw; let paula: Gw;
let teamId = '';
let charge: { id: string; name: string };

async function call(gw: Gw, method: 'GET' | 'POST', path: string, body?: unknown): Promise<Res> {
  const res = await fetch(`${gw.url}${path}`, { method, headers: gw.headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let json: any = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text.slice(0, 500) }; }
  return { status: res.status, json };
}

async function newGateway(who: string): Promise<Gw> {
  const person = await newPerson(stack, who);
  const dataDir = mkdtempSync(join(tmpdir(), `hap-e2e-matrix-${who.split(' ')[0].toLowerCase()}-`));
  dirs.push(dataDir);
  const ports = { cp: nextPort++, mcp: nextPort++ };
  const so: StackOptions = {
    dataDir, ports, secret: newSecret(), asUrl: stack.asUrl,
    extraEnv: {
      SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_APP_ORIGIN: stack.appUrl, SUVEREN_DEVICE_KEYS: 'on',
      ...(helper ? { SUVEREN_HELPER_APP: helper, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' } : {}),
    },
  };
  const tag = `mx-${who.split(' ')[0].toLowerCase()}`;
  await startControlPlane(pm, so, `${tag}-cp`);
  await startMcpServer(pm, so, `${tag}-mcp`);
  const url = `http://localhost:${ports.cp}`;
  const login = await fetch(`${url}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': person.apiKey }, body: '{}' });
  expect(login.status, await login.clone().text()).toBe(200);
  const set = await fetch(`${url}/auth/password/set`, { method: 'POST', headers: { 'content-type': 'application/json', origin: url, 'x-api-key': person.apiKey }, body: JSON.stringify({ password: PASSWORD }) });
  const body = (await set.json()) as { sessionToken?: string };
  expect(set.status, JSON.stringify(body)).toBe(200);
  const cookie = /suveren_page_session=([^;]+)/.exec(set.headers.get('set-cookie') ?? '')?.[1];
  const gw: Gw = { who, url, mcpUrl: `http://localhost:${ports.mcp}`, stack: so, dataDir, person, rootDid: '', recoveryCode: '', headers: { 'content-type': 'application/json', origin: url, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': body.sessionToken! } };
  const start = await call(gw, 'POST', '/auth/device/setup/start', withCheck({ label: `${who}'s computer`, checkKey: true }));
  expect(start.status, showRes(start)).toBe(200);
  const fin = await call(gw, 'POST', '/auth/device/setup/finish', { setupId: start.json.setupId, enrolmentCode: await enrolmentCode(stack, db, person) });
  expect(fin.status, showRes(fin)).toBe(200);
  gw.rootDid = start.json.rootDid; gw.recoveryCode = start.json.recoveryCode;
  const internal = new GatewayClient(gw.mcpUrl, so.secret);
  await internal.addIntegration(PAYMENTS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]);
  await internal.waitForIntegration('payments');
  return gw;
}

async function admitSecondDevice(g: Gw): Promise<void> {
  const phone = await newPhone(stack.appUrl);
  const root = await rootKeyFromRecoveryCode(g.recoveryCode);
  const entries = (await db.query(`select entry from device_chain_entries where user_id = $1 order by seq`, [g.person.userId])).rows.map((x: { entry: ChainEntry }) => x.entry);
  const state = await verifyChain({ expectedRootDid: root.did, entries });
  const e = buildEntry({ root_did: root.did, seq: state.head.seq + 1, prev: state.head.hash, op: 'add', created_at: Math.floor(Date.now() / 1000), signer: 'root', device: phone.record });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, 'root', root.privateSeed), await signEntry(e, phone.record.key_id, phone.seed)];
  e.checks = [{ by: phone.record.key_id, check: await assertion(phone, h) }];
  const d = e.device!;
  await db.query(`insert into device_chain_entries (user_id, seq, entry_hash, entry, stored_at) values ($1, $2, $3, $4::jsonb, $5)`, [g.person.userId, e.seq, h, JSON.stringify(e), Math.floor(Date.now() / 1000)]);
  await db.query(`insert into devices (key_id, user_id, sign_pub, read_pub, kind, label, "check", added_seq, removed_seq) values ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, null)`,
    [d.key_id, g.person.userId, d.sign_pub, d.read_pub, d.kind, d.label, d.check ? JSON.stringify(d.check) : null, e.seq]);
}

/** The records connector, declared under the charge profile: create_record with N tags is a payment of N EUR. */
const PAYMENTS_INTEGRATION = {
  ...RECORDS_INTEGRATION, id: 'payments', name: 'Payments (the records connector, declared under the charge profile)', profile: 'charge',
  toolGating: {
    default: { executionMapping: {}, staticExecution: { action_type: 'unclassified' } },
    overrides: {
      create_record: { executionMapping: { tags: { field: 'amount', transform: 'length' } }, staticExecution: { action_type: 'charge', currency: 'EUR' } },
      list_records: { category: 'read', boundField: 'read_access', requiredValue: 'unlimited' },
      get_record: { category: 'read', boundField: 'read_access', requiredValue: 'unlimited' },
      search_records: { category: 'read', boundField: 'read_access', requiredValue: 'unlimited' },
      export_records: { category: 'disabled' },
    },
  },
};
const tagsOf = (n: number): string[] => Array.from({ length: n }, (_, i) => `t${i}`);

function newestProfile(area: string): { id: string; name: string } {
  const dir = join(PROFILES_DIR, area);
  const versions = readdirSync(dir).filter((f) => f.endsWith('.profile.json')).map((f) => f.replace('.profile.json', ''));
  versions.sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  const p = JSON.parse(readFileSync(join(dir, `${versions.at(-1)!}.profile.json`), 'utf8')) as { id: string; name?: string };
  return { id: p.id, name: p.name ?? area };
}

test.beforeAll(async () => {
  test.setTimeout(600_000);
  if (unavailable || !CHECK) return;
  if (test.info().workerIndex === 0) rmSync(WAIT_TEXTS, { force: true });
  stack = stackFromEnv();
  db = await connectDb(stack);
  charge = newestProfile('charge');
  anna = await newGateway('Anna Admin');
  ben = await newGateway('Ben Colleague');
  paula = await newGateway('Paula Personal');
  const made = await http(stack.asUrl, 'POST', '/api/groups', { apiKey: anna.person.apiKey, body: { name: `Matrix ${Date.now()}` } });
  expect(made.status, show(made)).toBe(201);
  teamId = made.json.group.id as string;
  const join_ = await http(stack.asUrl, 'POST', '/api/groups/join', { apiKey: ben.person.apiKey, body: { inviteCode: made.json.inviteCode } });
  expect(join_.status, show(join_)).toBe(202);
  const ok = await http(stack.asUrl, 'POST', `/api/groups/${teamId}/requests/${ben.person.userId}`, { apiKey: anna.person.apiKey, body: { action: 'confirm' } });
  expect(ok.status, show(ok)).toBe(200);
  for (const g of [anna, ben]) expect((await call(g, 'POST', '/resync-gates')).status).toBe(200);
  await admitSecondDevice(anna);
  const started = await call(anna, 'POST', `/api/team-join/admin/${teamId}/start`, withCheck({}));
  expect(started.status, showRes(started)).toBe(200);
  const mv = await call(ben, 'GET', `/api/team-join/member/${teamId}`);
  const av = await call(anna, 'GET', `/api/team-join/admin/${teamId}`);
  expect((await call(ben, 'POST', `/api/team-join/member/${teamId}/check`, { code: av.json.yourCode })).json?.match).toBe(true);
  expect((await call(ben, 'POST', `/api/team-join/member/${teamId}/anchor`, withCheck({}))).status).toBe(200);
  expect((await call(anna, 'POST', `/api/team-join/admin/${teamId}/${ben.person.userId}/check`, { code: mv.json.yourCode })).json?.match).toBe(true);
  const added = await call(anna, 'POST', `/api/team-join/admin/${teamId}/${ben.person.userId}/add`, withCheck({}));
  expect(added.status, showRes(added)).toBe(200);
  for (const g of [anna, ben]) expect((await call(g, 'GET', '/api/mandate/team-trust?refresh=1')).json.state).toBe('verified');
});
test.afterAll(async () => {
  await db?.end().catch(() => undefined);
  await pm.killAll();
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

// ─── The rows ────────────────────────────────────────────────────────────────────────────────────────────────────────────

type Mode = 'automatic' | 'review' | 'review_above_cap';
type End = { runs: true } | { waits: Array<'owner' | 'ben'> } | { refused: RegExp };
interface Row { key: string; account: 'personal' | 'team-nocap' | 'team-cap'; mode: Mode; signedMode?: Mode; noGive?: RegExp; under?: End; above?: End }
const OVER: End = { refused: /Value 25 exceeds authorized maximum of 20 for amount_max/ };
/** review_above_cap with no one to approve above a cap (Group roles rules 4 and 7): the Authority Server refuses the mandate. */
const NO_APPROVERS = /requires above_cap_caps and a non-empty above_cap_approvers/;
const ROWS: Row[] = [
  { key: 'personal/automatic', account: 'personal', mode: 'automatic', signedMode: 'automatic', under: { runs: true }, above: { runs: true } },
  { key: 'personal/review', account: 'personal', mode: 'review', signedMode: 'review', under: { waits: ['owner'] }, above: { waits: ['owner'] } },
  { key: 'personal/review_above_cap', account: 'personal', mode: 'review_above_cap', noGive: NO_APPROVERS },
  { key: 'team-nocap/automatic', account: 'team-nocap', mode: 'automatic', signedMode: 'automatic', under: { runs: true }, above: { runs: true } },
  { key: 'team-nocap/review', account: 'team-nocap', mode: 'review', signedMode: 'review', under: { waits: ['owner'] }, above: { waits: ['owner'] } },
  { key: 'team-nocap/review_above_cap', account: 'team-nocap', mode: 'review_above_cap', noGive: NO_APPROVERS },
  { key: 'team-cap/automatic', account: 'team-cap', mode: 'automatic', signedMode: 'review_above_cap', under: { runs: true }, above: { waits: ['ben'] } },
  { key: 'team-cap/review', account: 'team-cap', mode: 'review', signedMode: 'review', under: { waits: ['owner'] }, above: { waits: ['owner', 'ben'] } },
  { key: 'team-cap/review_above_cap', account: 'team-cap', mode: 'review_above_cap', signedMode: 'review_above_cap', under: { runs: true }, above: { waits: ['ben'] } },
];

let lastMandate: { gw: Gw; id: string } | null = null;
/** What the AI was told each time an action waits (checked once, after all rows). */
// On disk, not in memory: a failed row restarts the worker, and the check after all rows must still see every text.
const WAIT_TEXTS = join(tmpdir(), `hap-e2e-matrix-ai-texts-${process.ppid}.jsonl`);
const noteWait = (row: string, text: string): void => appendFileSync(WAIT_TEXTS, `${JSON.stringify({ row, text })}\n`);
let configured: Row['account'] | null = null;

async function configureTeam(account: Row['account']): Promise<void> {
  if (account === 'personal' || configured === account) return;
  const body = account === 'team-cap'
    ? { grantors: [anna.person.userId], approvers: [ben.person.userId], approvals: 1, caps: { amount_max: { value: 5, kind: 'approval' } } }
    : { grantors: [anna.person.userId], approvers: [] };
  const set = await http(stack.asUrl, 'PUT', `/api/groups/${teamId}/profile-config/${encodeURIComponent(charge.id)}`, { apiKey: anna.person.apiKey, body });
  expect(set.status, show(set)).toBe(200);
  for (const g of [anna, ben]) await call(g, 'POST', '/resync-gates');
  configured = account;
}

async function give(row: Row, owner: Gw): Promise<Res & { authorizationId?: string }> {
  if (lastMandate) {
    const r = await call(lastMandate.gw, 'POST', '/api/mandate/revoke', withCheck({ authorizationId: lastMandate.id }));
    expect(r.status, `revoke the row before: ${showRes(r)}`).toBe(200);
    lastMandate = null;
  }
  const request = {
    profile: 'charge', limits: { read_access: 'unlimited', amount_max: 20, amount_daily_max: 500, amount_monthly_max: 2000, charge_daily_max: 50, manage_daily_max: 0 },
    scope: { currency: 'EUR' }, intent: `Matrix row ${row.key}.`, mode: row.mode, ttlSeconds: 3600, title: `Matrix ${row.key}`,
    ...(row.account === 'personal' ? {} : { team: teamId }),
  };
  const prepared = await call(owner, 'POST', '/api/mandate/prepare', request);
  if (prepared.status !== 200 || prepared.json?.blocked) return prepared;
  const signed = await call(owner, 'POST', '/api/mandate/sign', withCheck({ ...request, planHash: prepared.json.planHash }));
  if (signed.status === 200) lastMandate = { gw: owner, id: signed.json.authorizationId };
  return { ...signed, authorizationId: signed.json?.authorizationId };
}

async function goInPage(page: Page, path: string): Promise<void> {
  await page.evaluate((to) => { window.history.pushState({}, '', to); window.dispatchEvent(new PopStateEvent('popstate')); }, path);
}
/** The person's page, unlocked with the password (whichever shows first: the unlock screen a moment after the load, or the page). */
async function openPage(page: Page, gw: Gw): Promise<void> {
  await page.goto(gw.url);
  const field = page.locator('#unlock-password');
  await Promise.race([field.waitFor({ state: 'visible', timeout: 30_000 }), page.locator('.page-title').first().waitFor({ state: 'visible', timeout: 30_000 })]).catch(() => undefined);
  if (await field.isVisible()) { await field.fill(PASSWORD); await field.press('Enter'); }
  await expect(page.locator('.page-title').first()).toBeVisible({ timeout: 30_000 });
  await goInPage(page, '/approvals');
}
/**
 * This proposal on the person's page, opened and STILL THERE (the panel opens by itself and slides away when the route changes;
 * see team-approval-colleague.spec.ts openCard). Earlier rows leave their own cards (revoked mandates), so the card is found by
 * its proposal id: the list row, the strip, or "Next".
 */
async function findCard(page: Page, id: string, ms: number) {
  const card = page.locator(`[data-testid="approval-card"][data-proposal-id="${id}"]`).filter({ visible: true });
  const end = Date.now() + ms;
  let lastNav = Date.now();
  while (Date.now() < end) {
    await waitForPanelStill(page).catch(() => undefined);
    if (await card.isVisible().catch(() => false)) {
      await page.waitForTimeout(800);
      await waitForPanelStill(page).catch(() => undefined);
      if (await card.isVisible().catch(() => false)) return card;
      continue;
    }
    const head = page.locator(`[data-testid="approval-row"][data-proposal-id="${id}"] .appr-item-head`);
    // The panel head comes in two layouts (compact and wide), each with its own "Next": the visible one.
    const strip = page.getByTestId('approval-strip-open').filter({ visible: true }).first();
    const next = page.getByTestId('approval-next').filter({ visible: true }).first();
    // An open panel covers the list behind it: step through the panel first (an earlier row's card may be in front).
    if ((await next.isVisible().catch(() => false)) && (await next.isEnabled().catch(() => false))) await next.click({ timeout: 5_000 }).catch(() => undefined);
    else if (await head.filter({ visible: true }).count()) await head.filter({ visible: true }).first().click({ timeout: 5_000 }).catch(() => undefined);
    else if (await strip.isVisible().catch(() => false)) await strip.click({ timeout: 5_000 }).catch(() => undefined);
    else if (Date.now() - lastNav > 10_000) { lastNav = Date.now(); await goInPage(page, '/'); await page.waitForTimeout(300); await goInPage(page, '/approvals'); }
    await page.waitForTimeout(700);
  }
  return null;
}
async function approveOn(page: Page, id: string, who: string): Promise<void> {
  const card = await findCard(page, id, 60_000);
  expect(card, `${who}: the card of ${id}`).not.toBeNull();
  if (CHECK === 'password') {
    const f = card!.locator('input[type="password"]').first();
    await expect(f, 'the unlock password where Touch ID would be').toBeVisible({ timeout: 30_000 });
    await f.fill(PASSWORD);
  }
  await expect(card!.getByTestId('btn-approve')).toBeEnabled({ timeout: 30_000 });
  await card!.getByTestId('btn-approve').click();
  // The decision is taken: the card says Approved (a colleague's) or leaves the page (the owner's own, once it runs). That the
  // action then runs, once, is what the caller checks.
  await expect(async () => {
    const approved = await card!.getByText('Approved').first().isVisible().catch(() => false);
    const gone = !(await card!.isVisible().catch(() => false));
    expect(approved || gone, `${who}: the card says Approved or has left`).toBe(true);
  }).toPass({ timeout: 60_000 });
}

async function callTool(agent: Client, name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const r = await agent.callTool({ name, arguments: args }, undefined, { timeout: 120_000 });
  const content = (r.content ?? []) as Array<{ type: string; text?: string }>;
  return { text: content.map((x) => x.text ?? '').join('\n'), isError: r.isError === true };
}

async function signedPayload(authorizationId: string): Promise<Record<string, unknown>> {
  const blob = (await db.query(`select blob from authorization_attestations where authorization_id = $1`, [authorizationId])).rows[0]?.blob as string;
  return JSON.parse(Buffer.from(blob, 'base64').toString()).payload as Record<string, unknown>;
}

async function endState(browser: Browser, row: Row, owner: Gw, agent: Client, amount: number, want: End, label: string): Promise<void> {
  const title = `${row.key} ${label} ${amount}`;
  const r = await callTool(agent, 'payments__create_record', { type: 'note', title, content: 'x', tags: tagsOf(amount) });
  test.info().annotations.push({ type: `${label} ${amount}`, description: r.text.slice(0, 600) });
  if ('runs' in want) {
    expect(r.text, `${label}: it runs, no one is asked`).not.toMatch(/Proposal ID:/);
    await until(`"${title}" ran`, async () => ((await recordTitles(owner.dataDir)).includes(title) ? true : undefined), 60_000, 1_000);
    expect((await recordTitles(owner.dataDir)).filter((t) => t === title), 'once').toHaveLength(1);
    return;
  }
  if ('refused' in want) {
    expect(r.text, `${label}: refused, and the AI is told why`).toMatch(want.refused);
    expect(r.text, 'no proposal waits').not.toMatch(/Proposal ID:/);
    await new Promise((res) => setTimeout(res, 3_000));
    expect(await recordTitles(owner.dataDir), 'nothing ran').not.toContain(title);
    return;
  }
  noteWait(`${row.key} ${label}`, r.text);
  const id = /Proposal ID: (\S+?)\./.exec(r.text)?.[1];
  expect(id, `${label}: it waits (a proposal): ${r.text}`).toBeTruthy();
  // Known red rows: the action waits (above), but on the wrong people. Expected to fail from here on, and only from here.
  if (KNOWN_RED[row.key]) test.fail(true, `known red: who it waits for; fixed by ${KNOWN_RED[row.key]}`);
  const waiters = want.waits.map((w) => (w === 'owner' ? owner : ben));
  const others = (row.account === 'personal' ? [] : [anna, ben]).filter((g) => !waiters.includes(g));
  const pages = new Map<Gw, Page>();
  try {
    for (const g of [...waiters, ...others]) {
      const page = await (await browser.newContext()).newPage();
      await openPage(page, g);
      pages.set(g, page);
    }
    for (const g of waiters) expect(await findCard(pages.get(g)!, id!, 60_000), `${label}: ${g.who} is waited on and has the card`).not.toBeNull();
    for (const g of others) expect(await findCard(pages.get(g)!, id!, 10_000), `${label}: ${g.who} is not asked and has no card`).toBeNull();
    for (const [i, g] of waiters.entries()) {
      await approveOn(pages.get(g)!, id!, g.who);
      if (i < waiters.length - 1) {
        await new Promise((res) => setTimeout(res, 8_000));
        expect(await recordTitles(owner.dataDir), `${label}: after ${g.who} alone it does not run`).not.toContain(title);
      }
    }
    await until(`"${title}" ran after ${waiters.map((g) => g.who).join(' and ')}`, async () => ((await recordTitles(owner.dataDir)).includes(title) ? true : undefined), 120_000, 1_000);
    expect((await recordTitles(owner.dataDir)).filter((t) => t === title), 'once').toHaveLength(1);
  } finally {
    for (const p of pages.values()) await p.context().close().catch(() => undefined);
  }
}

for (const row of ROWS) {
  test(`${row.key}: ${row.noGive ? 'not given' : `3 → ${'runs' in row.under! ? 'runs' : `waits`}, 12 → ${'runs' in row.above! ? 'runs' : 'waits'}, 25 → refused`}`, async ({ browser }) => {
    test.setTimeout(600_000);
    const owner = row.account === 'personal' ? paula : anna;
    await configureTeam(row.account);
    const given = await give(row, owner);
    test.info().annotations.push({ type: 'give', description: showRes(given) });
    if (row.noGive) {
      expect(given.status, `not given: ${showRes(given)}`).toBe(422);
      expect(given.json?.error, showRes(given)).toBe('mandate_refused');
      expect(String(given.json?.message ?? ''), 'with the reason').toMatch(row.noGive);
      return;
    }
    expect(given.status, showRes(given)).toBe(200);
    const payload = await signedPayload(given.authorizationId!);
    expect(payload.commitment_mode, 'the signed mode').toBe(row.signedMode);
    if (row.account === 'team-cap') {
      expect(payload.above_cap_caps).toEqual({ amount_max: 5 });
      expect(payload.above_cap_approvers).toEqual([ben.rootDid]);
      expect(payload.above_cap_approvals, 'Mandate Payload: the number of approvals beside the approvers').toBe(1);
    } else {
      expect(payload.above_cap_caps, 'no cap, no above-cap fields').toBeUndefined();
    }
    const agent = new Client({ name: 'matrix-ai', version: '1.0.0' }, { capabilities: {} });
    await agent.connect(new SSEClientTransport(new URL(`${owner.mcpUrl}/sse`)));
    try {
      await until('the mandate is live for the AI', async () => {
        const t = (await callTool(agent, 'list-authorizations', {})).text;
        return t.includes(given.authorizationId!) ? true : undefined;
      }, 60_000, 1_000);
      await endState(browser, row, owner, agent, 3, row.under!, 'under the cap');
      await endState(browser, row, owner, agent, 12, row.above!, 'above the cap');
      await endState(browser, row, owner, agent, 25, OVER, 'over the mandate\'s own limit');
    } finally { await agent.close().catch(() => undefined); }
  });
}

test('what the AI is told while an action waits names the area, never an account id', async () => {
  const waitTexts = existsSync(WAIT_TEXTS) ? readFileSync(WAIT_TEXTS, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l) as { row: string; text: string }) : [];
  expect(waitTexts.length, 'the rows above made actions wait').toBeGreaterThan(0);
  test.info().annotations.push({ type: 'texts', description: waitTexts.map((w) => `${w.row}: ${w.text.split('\n')[0]}`).join(' | ').slice(0, 2000) });
  test.fail(true, 'known red: the AI is told `Awaiting commitment from domain "<account id>"` (tool-proxy.ts); fixed by suveren-gateway #434');
  for (const w of waitTexts) {
    expect(w.text, `${w.row}: no account id`).not.toMatch(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i);
  }
});

/**
 * The gateway page, unlocked with the password, on an account that has no Personal workspace and shares its team with
 * others — the shape every account on a self-hosted Authority Server has (accounts are team only there).
 *
 * Why this exists: after a device-key sign-in the page learns who is signed in from the Authority Server. It read the
 * Personal workspace, or else the first group, and took that group's owner or its only member. A team has no owner and
 * several members, so the page found nobody and the unlock ended in "This did not work. Nothing was changed." The
 * source legs never saw it: there every account registers through POST /api/auth/register and gets a Personal workspace.
 *
 * The account's shape, in both legs, checked through the Authority Server before the gateway is touched:
 *   - image legs: two `create-admin` accounts, both in the company team, neither with a Personal workspace (as made);
 *   - source legs: a hosted server cannot make that account, so the case builds it: the lead makes a team, the member
 *     asks to join with its invite code and the lead confirms (all through the API), then the member's Personal
 *     workspace (its one group row and one member row, as createPersonalWorkspace writes them) is removed from the
 *     throwaway database.
 * Then the member's own gateway (device-keys switch on): account key once, unlock password, set-up; a real browser
 * unlocks with the password and must land on the page signed in as the member (its name in the top bar), not on the
 * error.
 */
import { test, expect } from '@playwright/test';
import type pg from 'pg';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ProcessManager } from '../../src/helpers/process-manager';
import { newSecret, startControlPlane, startMcpServer, type StackOptions } from '../../src/helpers/gateway-stack';
import { AS_IMAGE_MODE } from '../../src/helpers/as-image';
import { connectDb, enrolmentCode, http, newPerson, show, stackFromEnv, type PhoneStack, type Person } from '../../src/helpers/phone-app';

const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
test.skip(!!unavailable, `chain gateway not available: ${unavailable}`);
test.skip(({ browserName }) => browserName !== 'chromium', 'the gateway page is the same in every browser; one engine is enough here');

const PASSWORD = 'correct horse battery staple 42';
// Not used by the rest of the phone suite (19940–19956, 19960–19963).
const PORTS = { cp: Number(process.env.HAP_E2E_TEAMUNLOCK_GW_CP_PORT ?? 19968), mcp: Number(process.env.HAP_E2E_TEAMUNLOCK_GW_MCP_PORT ?? 19969) };

let stack: PhoneStack;
let db: pg.Client;
const pm = new ProcessManager();
let dir: string | undefined;
let gw: string;

test.beforeAll(async () => {
  if (unavailable) return;
  stack = stackFromEnv();
  db = await connectDb(stack);
  dir = mkdtempSync(join(tmpdir(), 'hap-e2e-team-unlock-'));
  const o: StackOptions = {
    dataDir: dir, ports: PORTS, secret: newSecret(), asUrl: stack.asUrl,
    extraEnv: { SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1' },
  };
  await startControlPlane(pm, o, 'team-unlock-cp');
  await startMcpServer(pm, o, 'team-unlock-mcp');
  gw = `http://localhost:${PORTS.cp}`;
});
test.afterAll(async () => {
  await pm.killAll();
  await db?.end().catch(() => undefined);
  if (dir) rmSync(dir, { recursive: true, force: true });
});

type Group = { id: string; name: string; isPersonal?: boolean };

/** Source legs: the lead's team, the member in it by a confirmed join request, and the member's Personal workspace gone. */
async function teamOnlyOnHostedServer(lead: Person, member: Person): Promise<void> {
  const made = await http(stack.asUrl, 'POST', '/api/groups', { apiKey: lead.apiKey, body: { name: `Company ${Date.now()}` } });
  expect(made.status, show(made)).toBe(201);
  const teamId = made.json.group.id as string;
  const join = await http(stack.asUrl, 'POST', '/api/groups/join', { apiKey: member.apiKey, body: { inviteCode: made.json.inviteCode } });
  expect(join.status, show(join)).toBe(202);
  const ok = await http(stack.asUrl, 'POST', `/api/groups/${teamId}/requests/${member.userId}`, { apiKey: lead.apiKey, body: { action: 'confirm' } });
  expect(ok.status, show(ok)).toBe(200);
  await db.query('begin');
  try {
    const personal = await db.query(`select id from groups where is_personal = true and owner_user_id = $1`, [member.userId]);
    expect(personal.rowCount, 'the member registered with one Personal workspace').toBe(1);
    const id = personal.rows[0].id as string;
    await db.query(`delete from group_members where group_id = $1`, [id]);
    await db.query(`delete from groups where id = $1`, [id]);
    await db.query('commit');
  } catch (e) {
    await db.query('rollback').catch(() => undefined);
    throw e;
  }
}

test('an account with no Personal workspace, in a team with others, unlocks the gateway page and is signed in as itself', async ({ page }) => {
  test.setTimeout(180_000);
  const lead = await newPerson(stack, 'Team lead');
  const member = await newPerson(stack, 'Team member');
  if (!AS_IMAGE_MODE) await teamOnlyOnHostedServer(lead, member);

  // The shape, as the Authority Server tells it to the member: no Personal workspace; a team that has the lead too.
  const groups = await http(stack.asUrl, 'GET', '/api/groups', { apiKey: member.apiKey });
  expect(groups.status, show(groups)).toBe(200);
  const list = groups.json.groups as Group[];
  expect(list.filter((g) => g.isPersonal), `no Personal workspace: ${JSON.stringify(list)}`).toHaveLength(0);
  const team = list.find((g) => !g.isPersonal);
  expect(team, `the member is in a team: ${JSON.stringify(list)}`).toBeTruthy();
  const detail = await http(stack.asUrl, 'GET', `/api/groups/${team!.id}`, { apiKey: member.apiKey });
  expect(detail.status, show(detail)).toBe(200);
  const ids = (detail.json.members as Array<{ userId: string }>).map((m) => m.userId);
  expect(ids, 'the team has the member and the lead').toEqual(expect.arrayContaining([member.userId, lead.userId]));

  // The member's gateway: account key once, unlock password, set-up with an enrolment code.
  const login = await fetch(`${gw}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': member.apiKey }, body: '{}' });
  expect(login.status, await login.clone().text()).toBe(200);
  const set = await fetch(`${gw}/auth/password/set`, { method: 'POST', headers: { 'content-type': 'application/json', origin: gw, 'x-api-key': member.apiKey }, body: JSON.stringify({ password: PASSWORD }) });
  const sbody = (await set.json()) as { sessionToken?: string };
  expect(set.status, JSON.stringify(sbody)).toBe(200);
  const cookie = /suveren_page_session=([^;]+)/.exec(set.headers.get('set-cookie') ?? '')?.[1];
  expect(cookie).toBeTruthy();
  const headers = { 'content-type': 'application/json', origin: gw, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': sbody.sessionToken! };
  const start = await fetch(`${gw}/auth/device/setup/start`, { method: 'POST', headers, body: JSON.stringify({ label: 'Office computer', checkKey: false }) });
  const sb = (await start.json()) as { setupId: string };
  expect(start.status, JSON.stringify(sb)).toBe(200);
  const fin = await fetch(`${gw}/auth/device/setup/finish`, { method: 'POST', headers, body: JSON.stringify({ setupId: sb.setupId, enrolmentCode: await enrolmentCode(stack, db, member) }) });
  expect(fin.status, await fin.clone().text()).toBe(200);

  // A fresh browser: unlock with the password; the page opens signed in as the member.
  await page.goto(gw);
  await page.locator('#unlock-password').fill(PASSWORD);
  await page.locator('#unlock-password').press('Enter');
  const failed = page.getByText('This did not work. Nothing was changed.');
  await expect(page.locator('.page-title').first().or(failed)).toBeVisible({ timeout: 30_000 });
  await expect(failed, 'the unlock ended in the generic error').toHaveCount(0);
  await expect(page.locator('.user-chip strong'), 'the top bar names the signed-in person').toHaveText(member.name);
});

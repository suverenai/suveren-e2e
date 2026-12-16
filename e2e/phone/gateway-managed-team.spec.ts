/**
 * IT policy `Team` on the DEVICE-KEY path: Connect and unlock (gateway #305), against the real stack and a real browser.
 *
 * A gateway installed by a company's IT is locked to one team (policy `Team`, here through the test switch
 * SUVEREN_POLICY_FILE, the same file format as the registry / /etc policy). The account-key sign-in has refused another team at
 * once since the policy exists (test/ws-managed-team.test.ts). Connect and the unlock after a restart sign in with the device key
 * instead, and for a while only the 5-minute periodic check caught a wrong team. Now the first session of every unlock is
 * checked before anything is kept.
 *
 * Real: the gateway (control plane + MCP server from the checkout, switch on, a real policy file), the Authority Server of the
 * phone suite with its /connect pages and its email sign-in code, a real browser on both. Three accounts: a team admin, a member
 * of the team, and a person with a Personal workspace only.
 *
 *   1. a Personal account Connects: the Authority Server's page confirms, then the gateway refuses at once; it is locked for
 *      "managed-wrong-team", holds no session and no vault key for its AI (the MCP server answers locked), and its page says
 *      so; nothing is unlocked.
 *   2. the member of the right team Connects and is signed in; the AI's side (the MCP server) holds a session for it.
 *   3. the same gateway restarts and unlocks with the password: still signed in (the right team works at unlock too).
 *   4. the member leaves the team at the Authority Server; the gateway restarts, and the unlock is refused at once and
 *      stays locked (it does not wait for the periodic check): "managed-wrong-team" again.
 *
 * The wrong team's sign-in is refused with the gateway's own sentence; its wording is the maintainer's, so the text is matched
 * loosely. What is asserted exactly is the state: locked, the reason, no session for the AI.
 *
 * Not covered here: an Authority Server that cannot be asked the team at that moment (fail closed; it needs an Authority Server
 * that answers sign-in and then fails the next request, which a real server does not do on demand: the gateway's route tests
 * cover it).
 */
import { test, expect, type BrowserContext, type Page } from '@playwright/test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ProcessManager } from '../../src/helpers/process-manager';
import { GW_DIR, newSecret, startControlPlane, startMcpServer, type StackOptions } from '../../src/helpers/gateway-stack';
import { AS_IMAGE_MODE } from '../../src/helpers/as-image';
import { e2ePort } from '../../src/helpers/ports';
import { http, show, stackFromEnv, type PhoneStack } from '../../src/helpers/phone-app';
import { confirmOnAs, newAccount, type Account } from './connect-flow';

const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
test.skip(!!unavailable, `chain gateway not available: ${unavailable}`);
test.skip(AS_IMAGE_MODE, 'a self-hosted server is team only and has no public registration: the accounts this journey needs cannot be made there');
test.skip(({ browserName }) => browserName !== 'chromium', 'the gateway page is the same in every browser; one engine is enough here');
// The gateway page refuses sign-in in a browser that says it is automated.
test.use({ launchOptions: { args: ['--disable-blink-features=AutomationControlled'] } });

const PASSWORD = 'correct horse battery staple 42';
const CLAIM = 'E2E-CLAIM-TEAM-0001';
// Ports of the gateways this file starts (not in any lane of the machine map, nor the other phone specs').
const PORTS = { cp: e2ePort(19664), mcp: e2ePort(19665) };
const PORTS2 = { cp: e2ePort(19666), mcp: e2ePort(19667) };
const PASSWORD_CHECK = existsSync(join(GW_DIR, 'apps', 'control-plane', 'src', 'lib', 'password-check.ts'))
  && (process.platform !== 'darwin' || process.arch !== 'arm64');

let stack: PhoneStack;
const pm = new ProcessManager();
const dirs: string[] = [];
let lead: Account;
let member: Account;
let outsider: Account;
let teamId = '';

test.beforeAll(async () => {
  if (unavailable) return;
  stack = stackFromEnv();
  lead = await newAccount(stack, 'Team lead');
  member = await newAccount(stack, 'Team member');
  outsider = await newAccount(stack, 'Outsider');
  const made = await http(stack.asUrl, 'POST', '/api/groups', { apiKey: lead.apiKey, body: { name: `Managed ${Date.now()}` } });
  expect(made.status, show(made)).toBe(201);
  teamId = made.json.group.id as string;
  const join = await http(stack.asUrl, 'POST', '/api/groups/join', { apiKey: member.apiKey, body: { inviteCode: made.json.inviteCode } });
  expect(join.status, show(join)).toBe(202);
  const ok = await http(stack.asUrl, 'POST', `/api/groups/${teamId}/requests/${member.userId}`, { apiKey: lead.apiKey, body: { action: 'confirm' } });
  expect(ok.status, show(ok)).toBe(200);
  // What the gateway will be asked, from the member's side and the outsider's.
  const inTeam = await http(stack.asUrl, 'GET', '/api/groups/me', { apiKey: member.apiKey });
  expect(inTeam.json?.group?.id, show(inTeam)).toBe(teamId);
  const personal = await http(stack.asUrl, 'GET', '/api/groups/me', { apiKey: outsider.apiKey });
  expect(personal.json?.group ?? null, show(personal)).toBeNull();
});
test.afterAll(async () => {
  await pm.killAll();
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

interface Gw { url: string; mcpUrl: string; stack: StackOptions; name: string }

/** A gateway nobody has used, locked to the team by a policy file. */
async function managedGateway(name: string, ports: { cp: number; mcp: number }, dataDir?: string): Promise<Gw> {
  const dir = dataDir ?? mkdtempSync(join(tmpdir(), `hap-e2e-managed-team-${name}-`));
  if (!dataDir) dirs.push(dir);
  const policyFile = join(dir, '..', `${name}-policy.json`);
  writeFileSync(policyFile, JSON.stringify({ Team: teamId }));
  dirs.push(policyFile);
  const o: StackOptions = {
    dataDir: dir, ports, secret: newSecret(), asUrl: stack.asUrl,
    extraEnv: { SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_FIRST_START_CLAIM: CLAIM, SUVEREN_POLICY_FILE: policyFile },
  };
  await startControlPlane(pm, o, `${name}-cp`);
  await startMcpServer(pm, o, `${name}-mcp`);
  return { url: `http://localhost:${ports.cp}`, mcpUrl: `http://localhost:${ports.mcp}`, stack: o, name };
}
async function restart(g: Gw): Promise<void> {
  await pm.stopProcess(`${g.name}-mcp`);
  await pm.stopProcess(`${g.name}-cp`, { confirmDownUrl: `${g.url}/health` });
  await startControlPlane(pm, g.stack, `${g.name}-cp`);
  await startMcpServer(pm, g.stack, `${g.name}-mcp`);
}

interface Health { vaultUnlocked: boolean; session: { state: 'active' | 'locked'; lockedReason?: string } }
const healthOf = async (g: Gw): Promise<Health> => (await fetch(`${g.url}/health`)).json() as Promise<Health>;

/** Connect (the Authority Server's page, the email code), the unlock password, and the set-up steps up to the end. */
async function connectAndSetUp(page: Page, context: BrowserContext, g: Gw, who: Account): Promise<void> {
  await page.goto(`${g.url}/login#claim=${CLAIM}`);
  await page.waitForURL((u) => u.pathname === '/start', { timeout: 20_000 });
  const popupP = context.waitForEvent('page');
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  await confirmOnAs(await popupP, who.email);
  await expect(page.getByRole('heading', { name: 'Set an unlock password' })).toBeVisible({ timeout: 30_000 });
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await page.getByLabel('Password again').fill(PASSWORD);
  await page.getByRole('button', { name: 'Set password' }).click();
  if (PASSWORD_CHECK) {
    await page.locator('#setup-password').fill(PASSWORD);
    await page.getByTestId('setup-begin-password').click();
  }
  await expect(page.getByRole('heading', { name: 'Your master code' })).toBeVisible({ timeout: 60_000 });
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Continue', exact: true }).click();
}

/** What the AI is told by the gateway's MCP server right now (its first call, as every AI makes it). */
async function aiIsTold(g: Gw): Promise<string> {
  const agent = new Client({ name: 'managed-team-agent', version: '1.0.0' }, { capabilities: {} });
  await agent.connect(new SSEClientTransport(new URL(`${g.mcpUrl}/sse`)));
  try {
    const r = await agent.callTool({ name: 'list-authorizations', arguments: {} }, undefined, { timeout: 60_000 });
    return ((r.content ?? []) as Array<{ text?: string }>).map((c) => c.text ?? '').join('\n');
  } finally { await agent.close().catch(() => undefined); }
}
const WRONG_TEAM_NOTICE = /set up by IT for one specific team/i;
/** What the page says when the sign-in was refused: the gateway's own words, matched loosely. */
const REFUSED_ON_PAGE = /signing in did not work|did not work|could not be completed/i;

test.describe.configure({ mode: 'serial' });

test('1. a Personal account Connects: the gateway refuses at once, is locked for the wrong team, and gives its AI no session', async ({ page, context }, info) => {
  test.setTimeout(240_000);
  const g = await managedGateway('team-out', PORTS2);
  await connectAndSetUp(page, context, g, outsider);

  await expect(async () => {
    const h = await healthOf(g);
    expect(h.session.state).toBe('locked');
    expect(h.session.lockedReason).toBe('managed-wrong-team');
    expect(h.vaultUnlocked).toBe(false);
  }, 'the gateway is locked for the wrong team').toPass({ timeout: 30_000 });
  await expect(page.getByText(REFUSED_ON_PAGE).first(), 'the page says the sign-in did not go through').toBeVisible({ timeout: 15_000 });
  await expect(page.getByText(/You are signed in/)).toHaveCount(0);
  expect(await aiIsTold(g), 'the AI is told the gateway is locked for its team').toMatch(WRONG_TEAM_NOTICE);
  const shot = info.outputPath('wrong-team.png');
  await page.screenshot({ path: shot, fullPage: true });
  await info.attach('wrong-team', { path: shot, contentType: 'image/png' });
});

// 2–4 share one gateway of the member's: Connect, restart + unlock, then the member leaves the team and the unlock is refused.
let memberGw: Gw;

test('2. the member of the right team Connects and is signed in', async ({ page, context }, info) => {
  test.setTimeout(240_000);
  memberGw = await managedGateway('team-in', PORTS);
  await connectAndSetUp(page, context, memberGw, member);
  await expect(page.getByText(`Connected as ${member.name} (${member.email}). You are signed in.`)).toBeVisible({ timeout: 60_000 });
  const h = await healthOf(memberGw);
  expect(h.session.state).toBe('active');
  expect(h.vaultUnlocked).toBe(true);
  expect(await aiIsTold(memberGw), 'the AI is not told the gateway is locked').not.toMatch(WRONG_TEAM_NOTICE);
  const shot = info.outputPath('right-team.png');
  await page.screenshot({ path: shot, fullPage: true });
  await info.attach('right-team', { path: shot, contentType: 'image/png' });
});

async function unlockWithPassword(page: Page, g: Gw): Promise<void> {
  await page.goto(`${g.url}/login`);
  await expect(page.getByRole('heading', { name: 'Unlock the gateway' })).toBeVisible({ timeout: 30_000 });
  await page.locator('#unlock-password').fill(PASSWORD);
  await page.locator('#unlock-password').press('Enter');
}

test('3. the gateway restarts and the member unlocks with the password (the right team works at unlock too)', async ({ page }) => {
  test.setTimeout(180_000);
  await restart(memberGw);
  await unlockWithPassword(page, memberGw);
  await expect(page.locator('.page-title').first()).toBeVisible({ timeout: 30_000 });
  expect((await healthOf(memberGw)).session.state).toBe('active');
  expect(await aiIsTold(memberGw)).not.toMatch(WRONG_TEAM_NOTICE);
});

test('4. the member left the team at the Authority Server: after a restart the unlock is refused at once, and the AI gets no session', async ({ page }, info) => {
  test.setTimeout(180_000);
  const left = await http(stack.asUrl, 'POST', `/api/groups/${teamId}/leave`, { apiKey: member.apiKey });
  expect(left.status, show(left)).toBeLessThan(300);
  const now = await http(stack.asUrl, 'GET', '/api/groups/me', { apiKey: member.apiKey });
  expect(now.json?.group?.id ?? null, `no longer in the team: ${show(now)}`).not.toBe(teamId);
  // Down and up again before anything could ask the periodic check (every 5 minutes): the refusal is the unlock's own.
  await restart(memberGw);
  await unlockWithPassword(page, memberGw);
  await expect(async () => {
    const h = await healthOf(memberGw);
    expect(h.session.state).toBe('locked');
    expect(h.session.lockedReason).toBe('managed-wrong-team');
    expect(h.vaultUnlocked).toBe(false);
  }, 'the gateway is locked for the wrong team').toPass({ timeout: 30_000 });
  await expect(page.locator('.page-title').first(), 'the gateway page does not open').toHaveCount(0);
  expect(await aiIsTold(memberGw)).toMatch(WRONG_TEAM_NOTICE);
  const shot = info.outputPath('left-team-unlock.png');
  await page.screenshot({ path: shot, fullPage: true });
  await info.attach('left-team-unlock', { path: shot, contentType: 'image/png' });
});

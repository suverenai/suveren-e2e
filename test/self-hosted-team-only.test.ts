/**
 * A self-hosted Authority Server is team only: every account `suveren-as create-admin` makes is in the company team,
 * and an account made that way can give a mandate there and act under it — end to end, with nothing from the harness
 * in between.
 *
 * Runs only with E2E_AS_MODE=image (src/helpers/as-image.ts) and an image that has team-only accounts; an older image
 * (accounts in no workspace) skips the rest loudly after the first case.
 *
 *   - the first account (the administrator the harness made with `create-admin`) leads the company team, named after
 *     the server's company name, and has no Personal workspace;
 *   - a second `create-admin` account is a member of that same team, again with no Personal workspace (the harness's
 *     Personal stand-in stays off for a team-only image);
 *   - the team admin enables a profile for the member; the member's real gateway gives a mandate WITHOUT naming a team
 *     (the sign page's request, POST /api/mandate/sign) and it lands in the company team;
 *   - the member's AI acts under it in the practice CRM and the Authority Server issues the ticket;
 *   - creating, leaving and deleting a team are refused (TEAM_ONLY);
 *   - once the team admin removes the member, its lists answer NO_TEAM (not a 500), and its gateway refuses a new
 *     mandate with the no-workspace sentence.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import { PROFILES_DIR, seedOperator, textOf } from '../src/helpers/gateway-stack.js';
import { AS_IMAGE_MODE, IMAGE_ISSUER_NAME, registerAccount } from '../src/helpers/as-image.js';
import { PROFILE_V07 } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';

// 18470–18472 belong to this file.
const AS_PORT = e2ePort(18470);
const MCP_PORT = e2ePort(18471);
const CP_PORT = e2ePort(18472);
const AS_URL = `http://localhost:${AS_PORT}`;
const CUSTOMERS = PROFILE_V07.customers;

if (!AS_IMAGE_MODE) console.error('[E2E] self-hosted-team-only: SKIPPED — runs only with E2E_AS_MODE=image.');

type Group = { id: string; name: string; isPersonal?: boolean; isAdmin?: boolean };

async function as(apiKey: string, method: string, path: string, body?: unknown) {
  const res = await fetch(`${AS_URL}${path}`, {
    method,
    headers: { 'X-API-Key': apiKey, ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, body: await res.json().catch(() => ({})) as any };
}

async function groupsOf(apiKey: string): Promise<Group[]> {
  const r = await as(apiKey, 'GET', '/api/groups');
  expect(r.status).toBe(200);
  return r.body.groups as Group[];
}

describe.skipIf(!AS_IMAGE_MODE)('self-hosted: accounts are team only, and a create-admin account works in the company team', () => {
  const pm = new ProcessManager();
  const sp = new SPClient(AS_URL);
  let admin: { id: string; apiKey: string; did: string };
  let member: { user: { id: string; did: string }; apiKey: string };
  let team: Group;
  let teamOnly = false;
  let agent: Client | null = null;
  let authorizationId = '';

  beforeAll(async () => {
    pm.buildGateway();
    await pm.startSP(AS_PORT);
    admin = seedOperator(AS_URL);
  }, 180_000);

  afterAll(async () => {
    if (agent) await agent.close().catch(() => {});
    await pm.killAll();
  }, 60_000);

  it('the first create-admin account leads the company team, named after the company, with no Personal workspace', async () => {
    const groups = await groupsOf(admin.apiKey);
    teamOnly = groups.length > 0;
    if (!teamOnly) {
      console.error('[E2E] self-hosted-team-only: this image makes accounts in no workspace (from before team-only accounts); the rest is skipped.');
      return;
    }
    expect(groups).toHaveLength(1);
    team = groups[0];
    expect(team).toMatchObject({ name: IMAGE_ISSUER_NAME, isAdmin: true });
    expect(team.isPersonal).toBeFalsy();
  });

  it('a later create-admin account is a member of that same team, with no Personal workspace', async () => {
    if (!teamOnly) return;
    member = await registerAccount(AS_URL, 'Mia Member', `mia-${Date.now()}@e2e.test`);
    const groups = await groupsOf(member.apiKey);
    expect(groups.map((g) => g.id)).toEqual([team.id]);
    expect(groups[0].isAdmin).toBe(false);
    expect(groups[0].isPersonal).toBeFalsy();
    const me = await as(member.apiKey, 'GET', '/api/groups/me');
    expect(me.body.group?.id).toBe(team.id);
  }, 120_000);

  it('the member\'s gateway gives a mandate without naming a team, and it lands in the company team', async () => {
    if (!teamOnly) return;
    // The team admin lets the member give (and approve) Customers mandates in the team.
    await sp.setProfileConfig(admin.apiKey, team.id, CUSTOMERS, { approvers: [member.user.id] });
    await pm.startGateway({
      simulation: true, // the practice CRM is the downstream system
      port: MCP_PORT, cpPort: CP_PORT, spUrl: AS_URL, spApiKey: member.apiKey, profilesDir: PROFILES_DIR,
    });
    const res = await fetch(`http://localhost:${CP_PORT}/api/mandate/sign`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': member.apiKey },
      body: JSON.stringify({
        profile: CUSTOMERS,
        limits: { read_access: 'unlimited', export_access: 'none', write_daily_max: 5, delete_daily_max: 0, setup_daily_max: 0 },
        scope: { contact_type: 'customer' },
        intent: 'Why — new customers wait for a CRM entry.\n\nGoal — the AI files them the same day.',
        mode: 'automatic', ttlSeconds: 3600, title: 'Team-only e2e', discloseIdentity: false,
      }),
    });
    const body = await res.json() as { authorizationId?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    authorizationId = body.authorizationId!;
    const mine = await as(member.apiKey, 'GET', '/api/mandates/mine');
    const row = (mine.body.mandates as Array<{ authorization_id: string; groupId: string }>).find((m) => m.authorization_id === authorizationId);
    expect(row?.groupId).toBe(team.id);
  }, 180_000);

  it('the member\'s AI acts under it, and the Authority Server issues the ticket', async () => {
    if (!teamOnly) return;
    await new GatewayClient(`http://localhost:${MCP_PORT}`).waitForIntegration('crm');
    agent = new Client({ name: 'self-hosted-team-only-agent', version: '1.0.0' }, { capabilities: {} });
    await agent.connect(new SSEClientTransport(new URL(`http://localhost:${MCP_PORT}/sse`)));
    // The mandate reaches the MCP server shortly after the sign; the first call may still find none.
    const deadline = Date.now() + 30_000;
    let text = '';
    let denied = true;
    while (Date.now() < deadline) {
      const r = await agent.callTool({ name: 'crm__create_contact', arguments: { name: 'Team-only Contact', type: 'customer' } });
      text = textOf(r);
      denied = Boolean((r as { isError?: boolean }).isError);
      if (!denied) break;
      await new Promise((r2) => setTimeout(r2, 1_000));
    }
    expect(denied, text).toBe(false);
    const { tickets } = await sp.getMyTicketsPage(member.apiKey);
    expect(tickets.length, JSON.stringify(tickets)).toBeGreaterThan(0);
  }, 90_000);

  it('creating, leaving and deleting a team are refused with TEAM_ONLY', async () => {
    if (!teamOnly) return;
    const create = await as(member.apiKey, 'POST', '/api/groups', { name: 'Side team' });
    expect(create.status).toBe(403);
    expect(create.body).toEqual({ error: 'This server has one team. Your administrator adds people to it.', code: 'TEAM_ONLY' });
    const leave = await as(member.apiKey, 'POST', `/api/groups/${team.id}/leave`);
    expect(leave.status).toBe(403);
    expect(leave.body).toEqual({ error: 'You cannot leave the team yourself. Ask your administrator to remove your account.', code: 'TEAM_ONLY' });
    const del = await as(admin.apiKey, 'DELETE', `/api/groups/${team.id}`, { confirmation: `Delete team ${team.name}` });
    expect(del.status).toBe(403);
    expect(del.body).toEqual({ error: 'The company team cannot be deleted. Remove accounts one by one instead.', code: 'TEAM_ONLY' });
    // Still one team, the member still in it.
    expect((await groupsOf(member.apiKey)).map((g) => g.id)).toEqual([team.id]);
  });

  it('the team admin removes the member: its lists answer NO_TEAM, and its gateway refuses a new mandate', async () => {
    if (!teamOnly) return;
    const removed = await as(admin.apiKey, 'POST', `/api/groups/${team.id}/members/${member.user.id}/disable`);
    expect(removed.status, JSON.stringify(removed.body)).toBe(200);
    const noTeam = { error: 'Your account is in no team right now. Ask your administrator.', code: 'NO_TEAM' };
    const mine = await as(member.apiKey, 'GET', '/api/mandates/mine');
    expect(mine.status).toBe(403);
    expect(mine.body).toEqual(noTeam);
    const proposals = await as(member.apiKey, 'GET', '/api/proposals?status=committed');
    expect(proposals.status).toBe(403);
    expect(proposals.body).toEqual(noTeam);
    const res = await fetch(`http://localhost:${CP_PORT}/api/mandate/sign`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': member.apiKey },
      body: JSON.stringify({
        profile: CUSTOMERS,
        limits: { read_access: 'unlimited', export_access: 'none', write_daily_max: 1, delete_daily_max: 0, setup_daily_max: 0 },
        scope: { contact_type: 'customer' }, intent: 'Why — after removal.', mode: 'automatic', ttlSeconds: 3600, title: 'After removal',
      }),
    });
    expect(res.status).toBe(422);
    expect(await res.text()).toContain('No workspace found for this account. Ask its administrator to add it to the team.');
  }, 60_000);
});

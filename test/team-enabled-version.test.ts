/**
 * In a team a mandate goes under the newest version the server lists, the gateway ships AND the team enabled.
 *
 * Measured with the released gateways: while a newer version waited for the team's admin, the server still signed the older one, but the
 * gateway offered only the newest, so nobody in the team could give or extend. Now the older one the team enabled stands in, but only
 * when every version after it adds permission and nothing else; otherwise nothing is given until the admin saved.
 *
 * Real Authority Server, two real gateways (the admin's and a member's), the local hap-profiles checkout on both sides. Runs against a
 * server that carries a team's settings over to a newer version and against one that waits for the admin: what the SERVER says for the
 * newest version (its answer for the team's settings) decides what is expected.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { ControlPlaneClient, newSecret, startControlPlane, startMcpServer, textOf, PROFILES_DIR, type StackOptions } from '../src/helpers/gateway-stack.js';
import { loadProfile } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';

const AS_PORT = e2ePort(18575);
const AS_URL = `http://localhost:${AS_PORT}`;
const P = 'github.com/humanagencyprotocol/hap-profiles';
const DAY = 86_400;
// 0.7 differs from 0.6 in one thing: a Setup mandate may last a year instead of 30 days.
const available = existsSync(join(PROFILES_DIR, 'delegation', '0.7.profile.json'));
if (!available) console.warn(`[team-enabled-version] SKIPPED: ${PROFILES_DIR} has no delegation@0.7`);
const SETUP = { limits: { read_access: 'unlimited', brief_daily_max: 0, mandate_daily_max: 9 }, scope: { allowed_profiles: 'purchase,records', allowed_modes: 'review,automatic' }, intent: 'Why — the AI prepares mandates.', mode: 'review', title: 'Setup' };

const pm = new ProcessManager();
const sp = new SPClient(AS_URL);
type Row = { authorization_id: string; profileId: string };
interface Person { name: string; apiKey: string; id: string; stack: StackOptions; cp: ControlPlaneClient; mcp: number }
let team: string;
const TEAM = 'Sales Vienna';

const as = async (who: { apiKey: string }, method: string, path: string, body?: unknown) => {
  const res = await fetch(`${AS_URL}${path}`, { method, headers: { 'X-API-Key': who.apiKey, ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
  return { status: res.status, body: (await res.json().catch(() => ({}))) as Record<string, any> };
};
const page = async (who: Person, method: string, path: string, body?: unknown) => {
  const res = await who.cp.authed(who.apiKey, method, path, body);
  return { status: res.status, body: (await res.json().catch(() => ({}))) as Record<string, any> };
};
const active = async (who: Person): Promise<Row[]> => (await as(who, 'GET', '/api/mandates/mine?status=active')).body.mandates ?? [];
const issued = async (who: Person): Promise<number> => ((await as(who, 'GET', '/api/mandates/mine')).body.mandates ?? []).length;
/** As the admin's Configure form saves it: everyone may give, no approvers. */
const enable = async (admin: Person, id: string) => { const r = await as(admin, 'PUT', `/api/groups/${team}/profile-config/${encodeURIComponent(`${P}/${id}`)}`, { approvers: [], grantors: 'all' }); expect(r.status, JSON.stringify(r.body)).toBe(200); };
const serverHas = async (who: Person, id: string) => (await as(who, 'GET', `/api/groups/${team}/profile-config/${encodeURIComponent(`${P}/${id}`)}`)).status === 200;
const shown = async (who: Person, area: string) => (await page(who, 'GET', `/api/mandate/versions?team=${team}&areas=${area}`)).body.areas[area] as { profileId?: string; waits?: { text: string }; code?: string; message?: string };
const sign = (who: Person, profile: string, over: Record<string, unknown> = {}) => page(who, 'POST', '/api/mandate/sign', { team, profile, ttlSeconds: 3600, ...SETUP, ...over });
/** Active at the server a moment later, and honoured by this gateway. */
async function stays(who: Person, id: string, profile: string): Promise<void> {
  await new Promise((r) => setTimeout(r, 2_500));
  expect((await active(who)).find((m) => m.authorization_id === id)?.profileId).toBe(`${P}/${profile}`);
  const held = (await page(who, 'GET', '/active-authorizations')).body.authorizations as Array<{ authorizationId: string; profileId: string }>;
  expect(held.find((m) => m.authorizationId === id)?.profileId).toBe(`${P}/${profile}`);
}

describe.skipIf(!available)('a team whose admin has not enabled the newest version yet', () => {
  let admin: Person;
  let member: Person;
  const people = () => [member, admin];

  beforeAll(async () => {
    pm.buildGateway();
    await pm.startSP(AS_PORT);
    const start = async (name: string, ports: { cp: number; mcp: number }, account: { apiKey: string; user: { id: string } }): Promise<Person> => {
      const stack: StackOptions = { dataDir: mkdtempSync(join(tmpdir(), `hap-e2e-teamver-${name}-`)), ports, secret: newSecret(), asUrl: AS_URL, extraEnv: { SUVEREN_SIMULATION: '1', SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1' } };
      await startControlPlane(pm, stack, `cp-${name}`);
      await startMcpServer(pm, stack, `mcp-${name}`);
      const cp = new ControlPlaneClient(`http://localhost:${ports.cp}`);
      const login = await cp.login(account.apiKey);
      expect(login.status, JSON.stringify(login.body)).toBe(200);
      return { name, apiKey: account.apiKey, id: account.user.id, stack, cp, mcp: ports.mcp };
    };
    const a = await sp.register('Tom Admin', `tom-${Date.now()}@example.com`);
    const m = await sp.register('Mia Member', `mia-${Date.now()}@example.com`);
    const made = await sp.createGroup(a.apiKey, TEAM);
    team = made.group.id;
    await sp.joinGroup(m.apiKey, made.inviteCode ?? made.group.inviteCode, a.apiKey);
    admin = await start('admin', { cp: e2ePort(18576), mcp: e2ePort(18577) }, a);
    member = await start('member', { cp: e2ePort(18578), mcp: e2ePort(18579) }, m);
    await enable(admin, 'delegation@0.6');
    await enable(admin, 'purchase@0.7');
    await enable(admin, 'calendar@0.6');
  }, 300_000);
  afterAll(async () => {
    await pm.killAll();
    for (const p of [admin, member]) if (p) rmSync(p.stack.dataDir, { recursive: true, force: true });
  }, 30_000);

  it('the newest waits: the one the team enabled is shown, and what waits is said (member and admin)', async () => {
    expect(await serverHas(admin, 'delegation@0.7'), 'this server waits for the admin here').toBe(false);
    for (const who of people()) {
      expect(await shown(who, 'delegation')).toMatchObject({ profileId: `${P}/delegation@0.6`, waits: { text: `Setup 0.7 is available. An admin of "${TEAM}" has to enable it first.` } });
    }
  });

  it('a new mandate: signed under the version shown, with its longest duration, and it stays; the newest is refused, not switched', async () => {
    for (const who of people()) {
      const before = await issued(who);
      const long = await sign(who, 'delegation', { ttlSeconds: 60 * DAY });
      expect(long.status).toBe(422);
      expect(long.body.message).toBe('This mandate can last at most 30 days. Choose 30 days or less.');
      const newest = await sign(who, `${P}/delegation@0.7`);
      expect(newest.status).toBe(422);
      expect(newest.body.code).toBe('version_changed');
      expect(await issued(who), 'nothing was signed').toBe(before);
      const ok = await sign(who, `${P}/delegation@0.6`, { ttlSeconds: 20 * DAY });
      expect(ok.status, JSON.stringify(ok.body)).toBe(200);
      await stays(who, ok.body.authorizationId, 'delegation@0.6');
      // extended on its own version (a computer without device keys renews the mandate itself; with them: e2e/phone)
      const again = await page(who, 'POST', '/api/mandate/renew', { authorizationId: ok.body.authorizationId, profileId: `${P}/delegation@0.6`, groupId: team, bounds: { profile: `${P}/delegation@0.6`, ...SETUP.limits }, context: SETUP.scope, intent: SETUP.intent, mode: 'review', domain: who.id, ttlSeconds: 29 * DAY });
      expect(again.status, JSON.stringify(again.body)).toBe(200);
      await stays(who, ok.body.authorizationId, 'delegation@0.6');
    }
  }, 90_000);

  it('the AI: its proposal goes under the version the person is shown', async () => {
    const expected = (await serverHas(member, 'purchase@0.8')) ? 'purchase@0.8' : 'purchase@0.7';
    expect((await shown(member, 'purchase')).profileId).toBe(`${P}/${expected}`);
    const agent = new Client({ name: 'team-version', version: '1.0.0' }, { capabilities: {} });
    await agent.connect(new SSEClientTransport(new URL(`http://localhost:${member.mcp}/sse`)));
    try {
      const fields = loadProfile(`${P}/${expected}`, PROFILES_DIR) as { boundsSchema: { fields: Record<string, { type: string; default?: unknown; boundType?: { values?: string[] } }> }; scopeSchema: { fields: Record<string, { enum?: string[] }> } };
      const limits = Object.fromEntries(Object.entries(fields.boundsSchema.fields).filter(([k]) => k !== 'profile').map(([k, f]) => [k, f.default ?? f.boundType?.values?.[0] ?? 1]));
      const scope = Object.fromEntries(Object.entries(fields.scopeSchema.fields).flatMap(([k, f]) => (f.enum ? [[k, f.enum[0]]] : [])));
      const propose = async (): Promise<string> => {
        const answer = textOf(await agent.callTool({ name: 'setup__create_mandate', arguments: { profile: 'purchase', limits, scope, intent: 'Why — buy paper.', mode: 'review', duration_hours: 2, title: 'Paper' } }));
        const id = /Proposal ID: ([a-f0-9-]+)/.exec(answer)?.[1];
        expect(id, answer).toBeTruthy();
        return id!;
      };
      const approve = async (proposal: string): Promise<void> => {
        const row = ((await as(member, 'GET', `/api/proposals?domain=${member.id}`)).body.proposals as Array<{ id: string; content: { hash: string } }>).find((p) => p.id === proposal);
        const done = await as(member, 'POST', `/api/proposals/${proposal}/resolve`, { action: 'commit', domain: member.id, proposalContentHash: row?.content.hash });
        expect(done.status, JSON.stringify(done.body)).toBeLessThan(300);
      };
      const before = (await active(member)).map((m) => m.authorization_id);
      await approve(await propose());
      let made: Row | undefined;
      for (let i = 0; i < 60 && !made; i++) { await new Promise((r) => setTimeout(r, 500)); made = (await active(member)).find((m) => !before.includes(m.authorization_id)); }
      expect(made?.profileId).toBe(`${P}/${expected}`);

      // The admin enables the newest between the proposal and the approval: the approval gives nothing, never another version than shown.
      if (expected !== 'purchase@0.8') {
        const waiting = await propose();
        const count = await issued(member);
        await enable(admin, 'purchase@0.8');
        await approve(waiting);
        const told = async () => textOf(await agent.callTool({ name: 'check-pending-commitments', arguments: { proposal_id: waiting } }));
        let text = '';
        for (let i = 0; i < 40 && !/Propose the mandate again/.test(text); i++) { await new Promise((r) => setTimeout(r, 500)); text = await told(); }
        expect(text).toContain('Your team uses Purchasing 0.8 now, so this proposal no longer fits. Nothing was given. Propose the mandate again.');
        expect(await issued(member), 'nothing was signed').toBe(count);
      }
    } finally { await agent.close().catch(() => {}); }
  }, 120_000);

  it('a newer version that restricts something: the older one never stands in, and nothing is signed until the admin saved', async () => {
    expect(await serverHas(admin, 'calendar@0.7')).toBe(false);
    for (const who of people()) {
      const before = await issued(who);
      expect(await shown(who, 'calendar')).toMatchObject({ code: 'profile_not_enabled', version: '0.7', enabledVersion: '0.6' });
      for (const profile of ['calendar', `${P}/calendar@0.6`]) {
        const r = await sign(who, profile, { limits: {}, scope: {} });
        expect(r.status).toBe(422);
        expect(r.body.message).toBe(`Calendar 0.7 is not enabled in "${TEAM}". Ask an admin of "${TEAM}" to enable Calendar 0.7 and name who may give its mandates.`);
      }
      expect(await issued(who), 'nothing was signed').toBe(before);
    }
  });

  it('the admin enables the newest: from then on it is used, with its own longest duration, and nothing waits', async () => {
    await enable(admin, 'delegation@0.7');
    for (const who of people()) {
      const now = await shown(who, 'delegation');
      expect(now.profileId).toBe(`${P}/delegation@0.7`);
      expect(now.waits).toBeUndefined();
      expect((await sign(who, `${P}/delegation@0.6`)).body.code, 'a page still open on 0.6').toBe('version_changed');
      const ok = await sign(who, now.profileId!, { ttlSeconds: 365 * DAY });
      expect(ok.status, JSON.stringify(ok.body)).toBe(200);
      await stays(who, ok.body.authorizationId, 'delegation@0.7');
    }
  }, 60_000);

  it('a member the newest settings no longer name cannot extend, although the older settings still name everyone', async () => {
    const old = (await active(member)).find((m) => m.profileId === `${P}/delegation@0.6`)!;
    const renew = (who: Person, id: string) => page(who, 'POST', '/api/mandate/renew', { authorizationId: id, profileId: `${P}/delegation@0.6`, groupId: team, bounds: { profile: `${P}/delegation@0.6`, ...SETUP.limits }, context: SETUP.scope, intent: SETUP.intent, mode: 'review', domain: who.id, ttlSeconds: 30 * DAY });
    expect((await renew(member, old.authorization_id)).status, 'the newer version only adds: its own version goes on').toBe(200);
    const put = await as(admin, 'PUT', `/api/groups/${team}/profile-config/${encodeURIComponent(`${P}/delegation@0.7`)}`, { approvers: [], grantors: [admin.id] });
    expect(put.status, JSON.stringify(put.body)).toBe(200);
    const count = await issued(member);
    const r = await renew(member, old.authorization_id);
    expect(r.status).toBe(422);
    expect(r.body).toMatchObject({ code: 'not_a_grantor', message: 'Only the people your team named for Setup can give this mandate. Ask a team admin to add you.' });
    expect(await issued(member)).toBe(count);
    const admins = (await active(admin)).find((m) => m.profileId === `${P}/delegation@0.6`)!;
    expect((await renew(admin, admins.authorization_id)).status).toBe(200);
  }, 60_000);
});

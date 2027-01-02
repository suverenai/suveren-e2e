/**
 * A gateway gives mandates only under profile versions it ships itself, also when the Authority Server lists a newer one.
 *
 * Measured with gateway 0.58.0: the server listed a version the gateway did not ship, the gateway took it as the newest, and its MCP
 * server, which checks a mandate against the profiles in its own package, could not check it: the mandate was revoked right after the
 * person signed it.
 *
 * Real Authority Server (every version of the local hap-profiles checkout), real gateway (control plane + MCP server) with an OLDER set
 * of the same profiles: the newest `customers` is missing, and every version of `records`. No mocks. The page's calls are the ones the
 * page makes; the page itself, with device keys, is e2e/phone/touch-id-only-shipped-versions.spec.ts.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { ControlPlaneClient, newSecret, startControlPlane, startMcpServer, textOf, PROFILES_DIR, type StackOptions } from '../src/helpers/gateway-stack.js';
import { changeProfileCopy, profilesDirWithout } from '../src/helpers/local-profiles.js';
import { newestProfileId } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';

const AS_PORT = e2ePort(18570);
const PORTS = { cp: e2ePort(18571), mcp: e2ePort(18572) };
const AS_URL = `http://localhost:${AS_PORT}`;
const NEWER = newestProfileId('customers', PROFILES_DIR); // listed by the server only
const OLDER_DIR = profilesDirWithout(PROFILES_DIR, (id) => id === NEWER || /\/records@/.test(id));
const SHIPPED = newestProfileId('customers', OLDER_DIR);
/** The same version on both sides, one word different in the gateway's copy. */
const DIFFERS = newestProfileId('calendar', OLDER_DIR);
changeProfileCopy(OLDER_DIR, DIFFERS);
/** The shipped version before it: where a mandate given some time ago still is. */
const BEFORE = newestProfileId('customers', profilesDirWithout(OLDER_DIR, (id) => id === SHIPPED));
const KNOWN = Object.keys((JSON.parse(readFileSync(join(OLDER_DIR, 'index.json'), 'utf8')) as { profiles: Record<string, string> }).profiles);

const LIMITS = { read_access: 'unlimited', export_access: 'none', write_daily_max: 5, delete_daily_max: 0, setup_daily_max: 0 };
const GIVE = { team: 'personal', limits: LIMITS, scope: { contact_type: 'customer' }, intent: 'Why — handle new contacts.', mode: 'review', ttlSeconds: 3600, title: 'Contacts' };

const pm = new ProcessManager();
const sp = new SPClient(AS_URL);
let stack: StackOptions;
let cp: ControlPlaneClient;
let agent: Client;
let apiKey: string;

type Row = { authorization_id: string; profileId: string };
const as = async (method: string, path: string, body?: unknown) => {
  const res = await fetch(`${AS_URL}${path}`, { method, headers: { 'X-API-Key': apiKey, ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
  return { status: res.status, body: (await res.json().catch(() => ({}))) as Record<string, any> };
};
const active = async (): Promise<Row[]> => (await as('GET', '/api/mandates/mine?status=active')).body.mandates ?? [];
/** Every mandate the server ever issued to this person, ended ones too: "nothing was signed" is counted here. */
const issued = async (): Promise<number> => ((await as('GET', '/api/mandates/mine')).body.mandates ?? []).length;
const page = async (method: string, path: string, body?: unknown) => {
  const res = await cp.authed(apiKey, method, path, body);
  return { status: res.status, body: (await res.json().catch(() => ({}))) as Record<string, any> };
};
/** The person approves; the decision carries the fingerprint of the sealed content, as the approval card's does. */
async function approve(proposal: string): Promise<void> {
  const row = ((await as('GET', '/api/proposals?domain=owner')).body.proposals as Array<{ id: string; content: { hash: string } }>).find((p) => p.id === proposal);
  const ok = await as('POST', `/api/proposals/${proposal}/resolve`, { action: 'commit', domain: 'owner', proposalContentHash: row?.content.hash });
  expect(ok.status, JSON.stringify(ok.body)).toBeLessThan(300);
}
/** The mandate that appeared after `before`. */
async function appeared(before: string[]): Promise<Row | undefined> {
  for (let i = 0; i < 60; i++) {
    await new Promise((r) => setTimeout(r, 500));
    const made = (await active()).find((m) => !before.includes(m.authorization_id));
    if (made) return made;
  }
  return undefined;
}

/** The mandate is still active at the server a moment later, and this gateway honours it (its own list of mandates in force). */
async function staysUsable(id: string, profile: string): Promise<void> {
  await new Promise((r) => setTimeout(r, 3_000));
  expect((await active()).find((m) => m.authorization_id === id)?.profileId).toBe(profile);
  const held = (await page('GET', '/active-authorizations')).body.authorizations as Array<{ authorizationId: string; profileId: string }>;
  expect(held.find((m) => m.authorizationId === id)?.profileId, JSON.stringify(held).slice(0, 300)).toBe(profile);
}

describe('only profile versions this gateway ships (an older gateway, a newer server)', () => {
  beforeAll(async () => {
    pm.buildGateway();
    await pm.startSP(AS_PORT);
    stack = {
      dataDir: mkdtempSync(join(tmpdir(), 'hap-e2e-shipped-')), ports: PORTS, secret: newSecret(), asUrl: AS_URL,
      extraEnv: { SUVEREN_SIMULATION: '1', SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_PROFILES_DIR: OLDER_DIR },
    };
    await startControlPlane(pm, stack);
    await startMcpServer(pm, stack);
    cp = new ControlPlaneClient(`http://localhost:${PORTS.cp}`);
    apiKey = (await sp.register('Gerda Garten', `gerda-${Date.now()}@example.com`)).apiKey;
    const login = await cp.login(apiKey);
    expect(login.status, JSON.stringify(login.body)).toBe(200);
    agent = new Client({ name: 'only-shipped', version: '1.0.0' }, { capabilities: {} });
    await agent.connect(new SSEClientTransport(new URL(`http://localhost:${PORTS.mcp}/sse`)));
  }, 300_000);
  afterAll(async () => {
    await agent?.close().catch(() => {});
    await pm.killAll();
    if (stack) rmSync(stack.dataDir, { recursive: true, force: true });
    rmSync(OLDER_DIR, { recursive: true, force: true });
  }, 30_000);

  it('the server lists the newer version, and the page gets it apart from the ones it may offer', async () => {
    expect(NEWER).not.toBe(SHIPPED);
    expect((await as('GET', '/api/profiles')).body.profiles.map((p: { id: string }) => p.id)).toContain(NEWER);
    const list = await page('GET', '/api/profiles');
    expect(list.status).toBe(200);
    const ids = list.body.profiles.map((p: { id: string }) => p.id);
    expect(ids).toContain(SHIPPED);
    expect(ids.filter((id: string) => !KNOWN.includes(id)), 'only versions the gateway ships').toEqual([]);
    expect(list.body.notShipped.map((p: { id: string }) => p.id)).toContain(NEWER);
  });

  it('a new mandate goes under the newest shipped version, is signed by the server although a newer one exists, and stays', async () => {
    const r = await page('POST', '/api/mandate/sign', { ...GIVE, profile: 'customers' });
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    await staysUsable(r.body.authorizationId, SHIPPED);
  }, 60_000);

  it('the newer version asked for by name is refused before anything is signed, and the sentence says what to do', async () => {
    const before = await issued();
    const r = await page('POST', '/api/mandate/sign', { ...GIVE, profile: NEWER });
    expect(r.status, JSON.stringify(r.body)).toBe(422);
    expect(r.body.code).toBe('gateway_outdated');
    expect(r.body.message).toMatch(/^\w+ [\d.]+ needs a newer gateway\. Update the gateway, then try again\.$/);
    expect(await issued(), 'nothing was signed').toBe(before);
  });

  it('an area with no version in common: one sentence, nothing signed', async () => {
    const before = await issued();
    const r = await page('POST', '/api/mandate/sign', { ...GIVE, profile: 'records', limits: {}, scope: {} });
    expect(r.status, JSON.stringify(r.body)).toBe(422);
    expect(r.body.message).toMatch(/^\w+ needs a newer gateway\. Update the gateway, then try again\.$/);
    expect(await issued(), 'nothing was signed').toBe(before);
  });

  it('the server and the gateway hold different copies of one version: refused, nothing signed, and the other areas still work', async () => {
    const before = await issued();
    for (const profile of ['calendar', DIFFERS]) {
      const r = await page('POST', '/api/mandate/sign', { ...GIVE, profile, limits: {}, scope: {} });
      expect(r.status, JSON.stringify(r.body)).toBe(422);
      expect(r.body.code).toBe('profile_differs');
      expect(r.body.message).toMatch(/^\w+ [\d.]+ on your Authority Server and on this gateway are not the same\. Nothing was given\. Ask your administrator to look at it\.$/);
    }
    expect(await issued(), 'nothing was signed').toBe(before);
  });

  it('the AI proposes a mandate, the person approves it: the same version, and it stays', async () => {
    const setup = await page('POST', '/api/mandate/sign', {
      team: 'personal', profile: 'delegation', limits: { read_access: 'unlimited', brief_daily_max: 0, mandate_daily_max: 5 }, scope: { allowed_profiles: 'customers', allowed_modes: 'review,automatic' },
      intent: 'Why — let the AI propose mandates.', mode: 'review', ttlSeconds: 3600, title: 'Setup',
    });
    expect(setup.status, JSON.stringify(setup.body)).toBe(200);
    const before = (await active()).map((m) => m.authorization_id);
    const answer = textOf(await agent.callTool({ name: 'setup__create_mandate', arguments: {
      profile: 'customers', limits: LIMITS, scope: GIVE.scope, intent: GIVE.intent, mode: 'automatic', duration_hours: 2, title: 'Contacts by the AI',
    } }));
    const proposal = /Proposal ID: ([a-f0-9-]+)/.exec(answer)?.[1];
    expect(proposal, answer).toBeTruthy();
    await approve(proposal!);
    const made = await appeared(before);
    expect(made?.profileId).toBe(SHIPPED);
    await staysUsable(made!.authorization_id, SHIPPED);
  }, 90_000);

  it('the AI proposes a change of a mandate on an older version: it moves to the newest shipped version, not the newest listed', async () => {
    const given = await page('POST', '/api/mandate/sign', { ...GIVE, profile: BEFORE, title: 'On an older version' });
    expect(given.status, JSON.stringify(given.body)).toBe(200);
    await staysUsable(given.body.authorizationId, BEFORE);
    const before = (await active()).map((m) => m.authorization_id);
    const answer = textOf(await agent.callTool({ name: 'setup__change_mandate', arguments: { mandate_id: given.body.authorizationId, limits: { write_daily_max: 7 } } }));
    const proposal = /Proposal ID: ([a-f0-9-]+)/.exec(answer)?.[1];
    expect(proposal, answer).toBeTruthy();
    await approve(proposal!);
    const made = await appeared(before);
    expect(made?.profileId).toBe(SHIPPED);
    await staysUsable(made!.authorization_id, SHIPPED);
  }, 90_000);

  it('a team whose admin enabled only the newer version: update the gateway, not "ask an admin"', async () => {
    const team = await as('POST', '/api/groups', { name: `Garten ${Date.now()}` });
    expect(team.status, JSON.stringify(team.body)).toBeLessThan(300);
    const groupId = team.body.group.id as string;
    const put = await as('PUT', `/api/groups/${groupId}/profile-config/${encodeURIComponent(NEWER)}`, { approvers: [], grantors: 'all' });
    expect(put.status, JSON.stringify(put.body)).toBe(200);
    const before = await issued();
    const r = await page('POST', '/api/mandate/sign', { ...GIVE, team: groupId, profile: 'customers' });
    expect(r.status, JSON.stringify(r.body)).toBe(422);
    expect(r.body.code).toBe('gateway_outdated');
    expect(r.body.message).toMatch(new RegExp(`^Your team uses \\w+ ${NEWER.split('@')[1].replace('.', '\\.')}, which needs a newer gateway\\. Update the gateway, then try again\\.$`));
    expect(await issued(), 'nothing was signed').toBe(before);
  });

  it('the MCP server is down: no list of areas instead of an unchecked one, and nothing is given', async () => {
    const before = await issued();
    await pm.stopProcess('mcp', { confirmDownUrl: `http://localhost:${PORTS.mcp}/health` });
    const list = await page('GET', '/api/profiles');
    expect(list.status).toBe(503);
    expect(list.body).toEqual({ error: 'shipped_profiles_unreadable', code: 'shipped_profiles_unreadable', message: 'The gateway could not read its areas. Try again in a moment.' });
    const r = await page('POST', '/api/mandate/sign', { ...GIVE, profile: 'customers' });
    expect(r.status, JSON.stringify(r.body)).toBe(422);
    expect(r.body.message).toBe('The gateway could not read its areas. Nothing was given. Try again in a moment.');
    expect(await issued(), 'nothing was signed').toBe(before);
  }, 60_000);
});

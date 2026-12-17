/**
 * What a running gateway does when a mandate it already holds ends or pauses on the Authority Server.
 *
 * Real Authority Server, a real gateway (control plane + MCP server, started as installed), and the real
 * records connector. A real MCP client calls the tools the way an AI does. The changes happen on the server,
 * the way a team admin, the mandate owner or the server administrator makes them, never through the gateway
 * under test, so this gateway can only learn of them from the server.
 *
 * Triggers, and what must follow (decided 2026-12-17):
 *   - the owner revokes the mandate;
 *   - the team admin turns the area off for the team: the mandates of that area end for good;
 *   - the team admin disables the member: the member's mandates end for good;
 *   - the server administrator suspends the account: everything pauses; after "activate" the same
 *     mandates work again (the gateway signs in again; the stored intent is still there);
 *   - the server cannot be reached.
 * Writes: the next write is refused, no ticket is issued, and it is not turned into a proposal.
 * Reads (they never ask the server per call): they stop within the gateway's mandate re-check window,
 * with device keys on and off. With the server unreachable they may go on until the gateway's maximum
 * mandate age (device keys on); that limit is checked here too.
 *
 * Timing. The re-check runs every five minutes, the maximum age is fifteen. A gateway that reads
 * SUVEREN_GRANT_RECHECK_MS / SUVEREN_GRANT_MAX_AGE_MS (shorter values for tests; a value above the
 * default is ignored) runs these cases in seconds. Against a gateway without them the read cases wait
 * the real five minutes, and the server-unreachable read case is skipped (it would wait fifteen).
 *
 * Each case first proves the same write and read succeed, so a later refusal cannot be confused with an
 * unrelated failure.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient, mintAuthorizationId } from '../src/helpers/sp-client.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import { ControlPlaneClient, seedOperator } from '../src/helpers/gateway-stack.js';
import { adminPasskeyEnv, adminPasskeySession } from '../src/helpers/admin-passkey.js';
import { hashGateContent, hashExecutionContext, computeBoundsHash, computeScopeHash } from '../src/helpers/crypto.js';
import { PROFILE_V07, profileHashFor } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';

const ROOT = join(import.meta.dirname, '..', '..');
const PROFILES_DIR = join(ROOT, 'hap-profiles');
const GW_SRC = join(ROOT, 'suveren-gateway', 'apps', 'mcp-server', 'src');

const PROFILE_ID = PROFILE_V07.records;
const BOUNDS_KEY_ORDER = ['profile', 'read_access', 'write_daily_max', 'delete_access', 'archive_access'];
const BOUNDS = { profile: PROFILE_ID, read_access: 'unlimited', write_daily_max: 50, delete_access: 'none', archive_access: 'none' };

const KEYS_ON = process.env.SUVEREN_DEVICE_KEYS === 'on';

/** Does the gateway under test read the test timing settings? (Searched in its source, wherever they are read.) */
function sourceMentions(dir: string, needle: string): boolean {
  for (const name of readdirSync(dir)) {
    if (name === '__tests__' || name === 'node_modules') continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) { if (sourceMentions(p, needle)) return true; continue; }
    if (/\.(ts|mts|js|mjs)$/.test(name) && readFileSync(p, 'utf8').includes(needle)) return true;
  }
  return false;
}
const SHORT_TIMING = sourceMentions(GW_SRC, 'SUVEREN_GRANT_RECHECK_MS') && sourceMentions(GW_SRC, 'SUVEREN_GRANT_MAX_AGE_MS');
const RECHECK_MS = SHORT_TIMING ? 2_000 : 5 * 60_000;
const MAX_AGE_MS = SHORT_TIMING ? 20_000 : 15 * 60_000;
const TIMING_ENV: Record<string, string> = { SUVEREN_GRANT_RECHECK_MS: String(RECHECK_MS), SUVEREN_GRANT_MAX_AGE_MS: String(MAX_AGE_MS) };
/**
 * How long reads may go on after a change: one re-check window plus slack for a busy machine. With short timing it stays
 * well below the maximum mandate age, so only the re-check (not the age limit) can make a case pass.
 */
const READ_DEADLINE_MS = RECHECK_MS + (SHORT_TIMING ? 4_000 : 60_000);
if (SHORT_TIMING && READ_DEADLINE_MS >= MAX_AGE_MS) throw new Error('the read deadline must stay below the maximum mandate age');
const POLL_MS = SHORT_TIMING ? 1_000 : 10_000;
if (!SHORT_TIMING) {
  console.warn('[area-settings] the gateway under test has no SUVEREN_GRANT_RECHECK_MS / SUVEREN_GRANT_MAX_AGE_MS: read cases wait the real five minutes; the server-unreachable read case is skipped.');
}

const RECORDS_INTEGRATION = {
  id: 'records',
  name: 'Records',
  command: 'npx',
  args: ['-y', '@humanagencyp/records-mcp@1.1.0'],
  envKeys: {},
  profile: 'records',
  enabled: true,
  toolGating: {
    default: { executionMapping: {}, staticExecution: {} },
    overrides: {
      create_record: { executionMapping: {}, staticExecution: { action_type: 'write' } },
      list_records: { category: 'read', boundField: 'read_access', requiredValue: 'unlimited' },
      get_record: { category: 'read', boundField: 'read_access', requiredValue: 'unlimited' },
      search_records: { category: 'read', boundField: 'read_access', requiredValue: 'unlimited' },
      export_records: { category: 'disabled' },
    },
  },
};

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const isProposal = (t: string) => /Awaiting commitment|Proposal ID/i.test(t);

interface User { id: string; did: string; apiKey: string }
type Res = { status: number; body: Record<string, any> };

interface Stack {
  pm: ProcessManager;
  sp: SPClient;
  spUrl: string;
  gw: GatewayClient;
  cp: ControlPlaneClient;
  client: Client;
  owner: User;
  groupId: string;
  admin?: User;
}

async function api(spUrl: string, method: string, path: string, apiKey: string, body?: unknown): Promise<Res> {
  const res = await fetch(`${spUrl}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', 'x-api-key': apiKey },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, body: (await res.json().catch(() => ({}))) as Record<string, any> };
}

async function register(sp: SPClient, name: string): Promise<User> {
  const r = await sp.register(name, `${name.toLowerCase().replace(/\W+/g, '-')}-${randomUUID().slice(0, 8)}@test.local`);
  return { id: r.user.id, did: r.user.did, apiKey: r.apiKey };
}

/**
 * One Authority Server and the owner's gateway with the records connector. `team`: the owner is a member of a
 * team whose admin turned the records area on for its members (the owner may grant).
 */
async function boot(o: { asPort: number; gwPort: number; cpPort: number; team: boolean; asEnv?: Record<string, string> }): Promise<Stack> {
  const pm = new ProcessManager();
  const spUrl = `http://localhost:${o.asPort}`;
  const sp = new SPClient(spUrl);
  pm.buildGateway();
  await pm.startSP(o.asPort, o.asEnv ? { env: o.asEnv } : {});

  const owner = await register(sp, 'Area Owner');
  let groupId: string;
  let admin: User | undefined;
  if (o.team) {
    admin = await register(sp, 'Area Admin');
    const team = await sp.createGroup(admin.apiKey, `Area Team ${Date.now()}`);
    groupId = team.group.id;
    await sp.joinGroup(owner.apiKey, team.inviteCode, admin.apiKey);
    const cfg = await api(spUrl, 'PUT', `/api/groups/${groupId}/profile-config/${encodeURIComponent(PROFILE_ID)}`, admin.apiKey, { approvers: [], grantors: [owner.id], approvals: 1 });
    expect(cfg.status, JSON.stringify(cfg.body)).toBe(200);
  } else {
    groupId = await sp.getPersonalGroupId(owner.apiKey);
  }

  await pm.startGateway({ port: o.gwPort, cpPort: o.cpPort, spUrl, spApiKey: owner.apiKey, profilesDir: PROFILES_DIR, env: TIMING_ENV });
  const gw = new GatewayClient(`http://localhost:${o.gwPort}`);
  await gw.configure({ sessionCookie: `area-${o.gwPort}`, apiKey: owner.apiKey });
  const added = await gw.addIntegration(RECORDS_INTEGRATION);
  expect(added.ok).toBe(true);
  await gw.waitForIntegration('records');

  const client = new Client({ name: 'area-settings-e2e', version: '0.1.0' }, { capabilities: {} });
  await client.connect(new SSEClientTransport(new URL(`http://localhost:${o.gwPort}/sse`)));
  return { pm, sp, spUrl, gw, cp: new ControlPlaneClient(`http://localhost:${o.cpPort}`), client, owner, groupId, admin };
}

/** The owner gives a records mandate (automatic) and hands its intent to the gateway, as the gateway's own page does. */
async function grant(s: Stack, label: string): Promise<string> {
  const boundsHash = computeBoundsHash(BOUNDS, BOUNDS_KEY_ORDER);
  const contextHash = computeScopeHash({}, []);
  const gateContent = { intent: `Keep records (${label}).` };
  const m = await s.sp.submitMandate(s.owner.apiKey, {
    authorization_id: mintAuthorizationId(),
    profile_id: PROFILE_ID,
    profile_hash: profileHashFor(PROFILE_ID, PROFILES_DIR),
    group_id: s.groupId,
    bounds: BOUNDS,
    bounds_hash: boundsHash,
    scope_hash: contextHash,
    domain: 'owner',
    did: s.owner.did,
    commitment_mode: 'automatic',
    gate_content_hashes: hashGateContent(gateContent),
    execution_context_hash: hashExecutionContext({ profile: PROFILE_ID, domain: 'owner' }),
  });
  await s.gw.pushGateContent({ authorizationId: m.authorization_id, boundsHash, contextHash, context: {} }, PROFILE_ID, gateContent);
  return m.authorization_id;
}

async function call(s: Stack, name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const r = await s.client.callTool({ name, arguments: args });
  return { text: (r.content as Array<{ text?: string }>).map((c) => c.text ?? '').join('\n'), isError: r.isError === true };
}

/** A read through the gateway shows the record titled `marker`. */
async function readSees(s: Stack, marker: string): Promise<boolean> {
  const r = await call(s, 'records__list_records', {});
  return !r.isError && r.text.includes(marker);
}

async function ticketsFor(s: Stack, authorizationId?: string): Promise<number> {
  const page = await s.sp.getMyTicketsPage(s.owner.apiKey, { limit: 100 });
  return page.tickets.filter((t) => authorizationId === undefined || t.authorizationId === authorizationId).length;
}

/** Positive control: a write runs with a ticket under `authorizationId`, and a read then shows it. */
async function writeAndReadWork(s: Stack, authorizationId: string, marker: string): Promise<void> {
  const before = await ticketsFor(s, authorizationId);
  const w = await call(s, 'records__create_record', { type: 'note', title: marker, content: 'area settings e2e' });
  expect(w.isError, w.text).toBe(false);
  expect(isProposal(w.text), w.text).toBe(false);
  expect(await ticketsFor(s, authorizationId), 'the control write got no ticket under the mandate').toBe(before + 1);
  const deadline = Date.now() + 20_000;
  while (!(await readSees(s, marker)) && Date.now() < deadline) await sleep(500);
  expect(await readSees(s, marker), 'the control read does not show the record just written').toBe(true);
}

/** The next write is refused: no ticket, nothing created, and no proposal filed for it. */
async function writeRefused(s: Stack, marker: string, o: { countTickets?: boolean } = {}): Promise<void> {
  const count = o.countTickets ?? true; // a suspended account cannot list its tickets: the caller counts afterwards
  const before = count ? await ticketsFor(s) : 0;
  const w = await call(s, 'records__create_record', { type: 'note', title: marker, content: 'must not be written' });
  expect(isProposal(w.text), `a refused write became a proposal: ${w.text}`).toBe(false);
  expect(w.isError, `the write ran: ${w.text}`).toBe(true);
  if (count) expect(await ticketsFor(s), 'a ticket was issued').toBe(before);
}

/** Reads stop showing `marker` within the deadline. Returns how long it took. */
async function readsStopWithin(s: Stack, marker: string, deadlineMs: number): Promise<number> {
  const start = Date.now();
  while (Date.now() - start < deadlineMs) {
    if (!(await readSees(s, marker))) return Date.now() - start;
    await sleep(POLL_MS);
  }
  expect.fail(`reads still show the record ${Math.round((Date.now() - start) / 1000)} s after the change (limit ${Math.round(deadlineMs / 1000)} s)`);
}

async function mandateStatus(s: Stack, authorizationId: string): Promise<string> {
  return JSON.stringify((await s.sp.getAuthorizationStatus(s.owner.apiKey, authorizationId)).body);
}

const LONG = READ_DEADLINE_MS + 120_000;

// ── Team: revoke, area turned off, member disabled ──────────────────────────────────────────────

describe(`Team mandates on a running gateway (device keys ${KEYS_ON ? 'on' : 'off'})`, () => {
  let s: Stack;
  beforeAll(async () => {
    s = await boot({ asPort: e2ePort(19922), gwPort: e2ePort(19923), cpPort: e2ePort(19924), team: true });
  }, 240_000);
  afterAll(async () => {
    try { await s?.client.close(); } catch { /* */ }
    await s?.pm.killAll();
  }, 30_000);

  it.skipIf(!SHORT_TIMING)('a mandate that is still valid keeps working across several re-checks, beyond the maximum mandate age', async () => {
    const id = await grant(s, 'healthy');
    const marker = `healthy-${randomUUID().slice(0, 8)}`;
    await writeAndReadWork(s, id, marker);
    await sleep(MAX_AGE_MS + RECHECK_MS * 2);
    expect(await readSees(s, marker)).toBe(true);
    await sp_revoke(s, id); // leave no second mandate for the next cases
    await readsStopWithin(s, marker, READ_DEADLINE_MS);
  }, LONG);

  it('revoked by the owner: reads stop within the re-check window without any write, and the next write is refused', async () => {
    const id = await grant(s, 'revoke');
    const marker = `revoke-${randomUUID().slice(0, 8)}`;
    await writeAndReadWork(s, id, marker);
    await sp_revoke(s, id);
    // Reads first: a refused write makes the gateway drop the mandate on its own, which would hide whether reads stop without one.
    const took = await readsStopWithin(s, marker, READ_DEADLINE_MS);
    console.error(`[area-settings] revoke: reads stopped after ${took} ms`);
    await writeRefused(s, `after-revoke-${marker}`);
  }, LONG);

  it('area configuration change applies to existing mandates: reads stop within the re-check window, writes are refused, the mandate stays ended when the area is on again', async () => {
    const id = await grant(s, 'area');
    const marker = `area-${randomUUID().slice(0, 8)}`;
    await writeAndReadWork(s, id, marker);

    const off = await api(s.spUrl, 'DELETE', `/api/groups/${s.groupId}/profile-config/${encodeURIComponent(PROFILE_ID)}`, s.admin!.apiKey);
    expect(off.status, JSON.stringify(off.body)).toBe(200);

    const took = await readsStopWithin(s, marker, READ_DEADLINE_MS);
    console.error(`[area-settings] area change: reads stopped after ${took} ms`);
    await writeRefused(s, `after-area-${marker}`);
    expect(await mandateStatus(s, id)).toMatch(/revoked/i);

    const on = await api(s.spUrl, 'PUT', `/api/groups/${s.groupId}/profile-config/${encodeURIComponent(PROFILE_ID)}`, s.admin!.apiKey, { approvers: [], grantors: [s.owner.id], approvals: 1 });
    expect(on.status, JSON.stringify(on.body)).toBe(200);
    await sleep(RECHECK_MS * 2);
    await writeRefused(s, `after-on-again-${marker}`);
    expect(await readSees(s, marker)).toBe(false);
  }, LONG + READ_DEADLINE_MS);

  it('member disabled by the team admin: reads stop within the re-check window, writes are refused', async () => {
    const on = await api(s.spUrl, 'PUT', `/api/groups/${s.groupId}/profile-config/${encodeURIComponent(PROFILE_ID)}`, s.admin!.apiKey, { approvers: [], grantors: [s.owner.id], approvals: 1 });
    expect(on.status, JSON.stringify(on.body)).toBe(200);
    const id = await grant(s, 'disable');
    const marker = `disable-${randomUUID().slice(0, 8)}`;
    await writeAndReadWork(s, id, marker);
    const dis = await api(s.spUrl, 'POST', `/api/groups/${s.groupId}/members/${s.owner.id}/disable`, s.admin!.apiKey);
    expect(dis.status, JSON.stringify(dis.body)).toBe(200);
    const took = await readsStopWithin(s, marker, READ_DEADLINE_MS);
    console.error(`[area-settings] disable member: reads stopped after ${took} ms`);
    await writeRefused(s, `after-disable-${marker}`);
    expect(await mandateStatus(s, id)).toMatch(/revoked/i);
  }, LONG);
});

async function sp_revoke(s: Stack, id: string): Promise<void> {
  await s.sp.revokeAuthorization(s.owner.apiKey, id, 'area settings e2e');
}

// ── Suspended account: everything pauses, "activate" restores the same mandate ──────────────────

describe(`A suspended account on a running gateway (device keys ${KEYS_ON ? 'on' : 'off'})`, () => {
  let s: Stack;
  let adminKey: string;
  const asPort = e2ePort(19925);
  const asUrl = `http://localhost:${asPort}`;
  beforeAll(async () => {
    s = await boot({ asPort, gwPort: e2ePort(19926), cpPort: e2ePort(19927), team: false, asEnv: adminPasskeyEnv(asUrl) });
    adminKey = seedOperator(asUrl).apiKey;
  }, 240_000);
  afterAll(async () => {
    try { await s?.client.close(); } catch { /* */ }
    await s?.pm.killAll();
  }, 30_000);

  const adminPost = async (path: string) => {
    const cookie = await adminPasskeySession(asUrl, adminKey);
    return fetch(`${asUrl}${path}`, { method: 'POST', headers: { origin: asUrl, 'content-type': 'application/json', cookie: `hap-session=${cookie}` }, body: '{}' });
  };

  it('suspended: writes and reads stop; activated: the same mandate works again after the gateway signs in again', async () => {
    const id = await grant(s, 'suspend');
    const marker = `suspend-${randomUUID().slice(0, 8)}`;
    await writeAndReadWork(s, id, marker);
    const ticketsBefore = await ticketsFor(s, id);

    const susp = await adminPost(`/api/admin/users/${s.owner.id}/suspend`);
    expect(susp.status, await susp.text()).toBe(200);
    const took = await readsStopWithin(s, marker, READ_DEADLINE_MS);
    console.error(`[area-settings] suspend: reads stopped after ${took} ms`);
    await writeRefused(s, `after-suspend-${marker}`, { countTickets: false });

    const act = await adminPost(`/api/admin/users/${s.owner.id}/activate`);
    expect(act.status, await act.text()).toBe(200);
    expect(await mandateStatus(s, id), 'a pause must not end the mandate').not.toMatch(/revoked/i);

    const login = await s.cp.login(s.owner.apiKey);
    expect(login.status, JSON.stringify(login.body)).toBe(200);
    const back = `back-${marker}`;
    const deadline = Date.now() + 30_000;
    let w = await call(s, 'records__create_record', { type: 'note', title: back, content: 'after activate' });
    while (w.isError && Date.now() < deadline) { await sleep(1_000); w = await call(s, 'records__create_record', { type: 'note', title: back, content: 'after activate' }); }
    expect(w.isError, w.text).toBe(false);
    expect(await ticketsFor(s, id), 'exactly one more ticket under the same mandate: the write after activate, none while suspended').toBe(ticketsBefore + 1);
    expect(await readSees(s, back)).toBe(true);
  }, LONG + 120_000);
});

// ── Server unreachable ──────────────────────────────────────────────────────────────────────────

describe(`The Authority Server unreachable (device keys ${KEYS_ON ? 'on' : 'off'})`, () => {
  let s: Stack;
  let marker: string;
  beforeAll(async () => {
    s = await boot({ asPort: e2ePort(19928), gwPort: e2ePort(19929), cpPort: e2ePort(19930), team: false });
    const id = await grant(s, 'unreachable');
    marker = `unreachable-${randomUUID().slice(0, 8)}`;
    await writeAndReadWork(s, id, marker);
    await s.pm.stopProcess('as', { confirmDownUrl: `${s.spUrl}/api/as/pubkey` });
  }, 300_000);
  afterAll(async () => {
    try { await s?.client.close(); } catch { /* */ }
    await s?.pm.killAll();
  }, 30_000);

  it('the next write is refused, with no proposal', async () => {
    const w = await call(s, 'records__create_record', { type: 'note', title: `while-down-${marker}`, content: 'must not be written' });
    expect(w.isError, w.text).toBe(true);
    expect(isProposal(w.text), w.text).toBe(false);
  });

  it.skipIf(!SHORT_TIMING || !KEYS_ON)('reads stop once the mandate could not be confirmed for the maximum mandate age (device keys on)', async () => {
    const took = await readsStopWithin(s, marker, MAX_AGE_MS + RECHECK_MS + 20_000);
    console.error(`[area-settings] unreachable: reads stopped after ${took} ms`);
  }, MAX_AGE_MS + 120_000);
});

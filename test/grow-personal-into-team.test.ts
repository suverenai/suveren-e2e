/**
 * Option B (owner decision 2026-12-10): "Create a team" turns the person's own Personal workspace into the team,
 * in place, on an Authority Server with SUVEREN_GROW_PERSONAL=on. Real stack: the Authority Server over HTTP and the
 * whole gateway (control plane + MCP server + the records connector) — whichever gateway this run checked out. On
 * CI with `gateway_ref` left at main that is the released line, so the gateway half doubles as the released-gateway
 * compatibility check: the AS changes no response shape a gateway reads.
 *
 *   grow: same group id, the person is admin, mandates stay and keep working; a new Personal row exists (R1);
 *         a new mandate follows the team settings; v0.7 mandates are flagged "sign again".
 *   join ANOTHER team: every Personal mandate ends, as before.
 *   handover: the new admin sees the earlier mandates and ends one; the gateway can no longer act on it.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient, mintAuthorizationId } from '../src/helpers/sp-client.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import { AS_DIR } from '../src/helpers/as-dir.js';
import { hashGateContent, hashExecutionContext, computeScopeHash } from '../src/helpers/crypto.js';
import { profileHashFor } from '../src/helpers/profiles.js';
import {
  ControlPlaneClient, PROFILES_DIR, RECORDS_DIST, RECORDS_INTEGRATION, RECORDS_PROFILE_ID,
  grantRecordsMandate, newSecret, startControlPlane, startMcpServer, textOf, type StackOptions,
} from '../src/helpers/gateway-stack.js';
import { e2ePort } from '../src/helpers/ports.js';

const AS_PORT = e2ePort(18960);
const CP_PORT = e2ePort(18961);
const MCP_PORT = e2ePort(18962);
const AS_URL = `http://localhost:${AS_PORT}`;
/** Only meaningful against an Authority Server that has option B. */
const available = existsSync(RECORDS_DIST)
  && existsSync(join(AS_DIR, 'src', 'app', 'api', 'groups', '[id]', 'earlier-rules', 'route.ts'));

const pm = new ProcessManager();
const sp = new SPClient(AS_URL);
const dataDir = mkdtempSync(join(tmpdir(), 'hap-e2e-grow-'));
const stack: StackOptions = {
  dataDir, ports: { cp: CP_PORT, mcp: MCP_PORT }, secret: newSecret(), asUrl: AS_URL,
  extraEnv: { SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1' },
};
const cp = new ControlPlaneClient(`http://localhost:${CP_PORT}`);
const mcpInternal = new GatewayClient(`http://localhost:${MCP_PORT}`, stack.secret);

type User = { apiKey: string; user: { id: string; did: string } };
let kim: User; // grows her Personal workspace into a team; her gateway runs here
let omar: User; // joins Kim's team, later its admin
let pia: User; // Personal, joins another team
let other: User; // runs that other team
let personalId: string;
let kept: string; // Kim's v0.7 records mandate from before the team
let inviteCode: string;
let agent: Client;
const TEAM = `Grow Team ${Date.now()}`;

async function as(u: User, method: string, path: string, body?: unknown) {
  const res = await fetch(`${AS_URL}${path}`, {
    method, headers: { 'X-API-Key': u.apiKey, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, body: await res.json().catch(() => ({})) as any };
}

async function writeRecord(title: string) {
  const r = await agent.callTool({ name: 'records__create_record', arguments: { type: 'note', title, content: title } });
  return { denied: r.isError === true, text: textOf(r) };
}

/** A records mandate under Kim's account id as domain (team mode), v0.7. */
function teamRecordsMandate(u: User, groupId: string, writeDailyMax: number) {
  return as(u, 'POST', '/api/as/mandate', {
    authorization_id: mintAuthorizationId(),
    supported_versions: ['0.7'],
    profile_id: RECORDS_PROFILE_ID,
    profile_hash: profileHashFor(RECORDS_PROFILE_ID, PROFILES_DIR),
    group_id: groupId,
    domain: u.user.id,
    scope_hash: computeScopeHash({}, []),
    did: u.user.did,
    commitment_mode: 'automatic',
    gate_content_hashes: hashGateContent({ intent: 'E2E: team notes.' }),
    execution_context_hash: hashExecutionContext({ action_type: 'write' }),
    bounds: { profile: RECORDS_PROFILE_ID, read_access: 'unlimited', write_daily_max: writeDailyMax, delete_access: 'none', archive_access: 'none' },
  });
}

describe.skipIf(!available)('grow a Personal workspace into a team (SUVEREN_GROW_PERSONAL=on, real stack)', () => {
  beforeAll(async () => {
    pm.buildGateway();
    await pm.startSP(AS_PORT, { env: { SUVEREN_GROW_PERSONAL: 'on' } });
    const t = Date.now();
    kim = await sp.register('Kim Grow', `grow-kim-${t}@test.local`);
    omar = await sp.register('Omar Grow', `grow-omar-${t}@test.local`);
    pia = await sp.register('Pia Grow', `grow-pia-${t}@test.local`);
    other = await sp.register('Otto Grow', `grow-otto-${t}@test.local`);
    personalId = await sp.getPersonalGroupId(kim.apiKey);

    await startControlPlane(pm, stack);
    await startMcpServer(pm, stack);
    expect((await cp.login(kim.apiKey)).status).toBe(200);
    await mcpInternal.addIntegration(RECORDS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]);
    await mcpInternal.waitForIntegration('records');
    const g = await grantRecordsMandate(sp, { apiKey: kim.apiKey, did: kim.user.did, intent: 'E2E: my notes.', mode: 'automatic' });
    kept = g.authorizationId;
    await mcpInternal.pushGateContent({ authorizationId: g.authorizationId, boundsHash: g.boundsHash, contextHash: g.scopeHash, context: {} }, RECORDS_PROFILE_ID, g.gateContent);
    await new Promise((r) => setTimeout(r, 1_500));
    agent = new Client({ name: 'grow-agent', version: '1.0.0' }, { capabilities: {} });
    await agent.connect(new SSEClientTransport(new URL(`http://localhost:${MCP_PORT}/sse`)));
  }, 300_000);

  afterAll(async () => {
    if (agent) await agent.close().catch(() => {});
    await pm.killAll();
    rmSync(dataDir, { recursive: true, force: true });
  }, 30_000);

  it('before: the Personal mandate works', async () => {
    const r = await writeRecord(`before ${Date.now()}`);
    expect(r.denied, r.text).toBe(false);
  }, 60_000);

  it('the create preview says nothing ends and flags the v0.7 mandate', async () => {
    const p = await as(kim, 'GET', '/api/groups/create/preview');
    expect(p.status).toBe(200);
    expect(p.body.personalMandates).toEqual([]);
    expect(p.body.pendingPersonalProposals).toBe(0);
    expect(p.body.growsInPlace).toBe(true);
    expect(p.body.keptMandates.map((m: { id: string }) => m.id)).toEqual([kept]);
    expect(p.body.signAgain).toBe(1);
  }, 30_000);

  it('grow: same id, Kim is admin, nothing ends, a new paused Personal row exists', async () => {
    const r = await as(kim, 'POST', '/api/groups', { name: TEAM });
    expect(r.status, JSON.stringify(r.body)).toBe(201);
    expect(r.body.group.id).toBe(personalId);
    expect(r.body.ended).toEqual({ mandates: 0, proposals: 0 });
    expect(r.body.grown).toEqual({ keptMandates: 1 });
    inviteCode = r.body.inviteCode;

    const me = await as(kim, 'GET', '/api/groups/me');
    expect(me.body.group.id).toBe(personalId);
    expect(me.body.group.name).toBe(TEAM);
    const groups = await as(kim, 'GET', '/api/groups');
    const team = groups.body.groups.find((g: { id: string }) => g.id === personalId);
    expect(team).toMatchObject({ isAdmin: true, myDomains: ['owner'] });
    expect(team.isPersonal).toBeUndefined();
    const fresh = groups.body.groups.filter((g: { isPersonal?: boolean }) => g.isPersonal === true);
    expect(fresh).toHaveLength(1);
    expect(fresh[0].id).not.toBe(personalId);

    const status = await as(kim, 'GET', `/api/mandates?authorization_id=${kept}`);
    expect(status.body.revoked).toBe(false);
  }, 60_000);

  it('the gateway keeps acting on the kept mandate, now in team mode', async () => {
    const r = await writeRecord(`after grow ${Date.now()}`);
    expect(r.denied, r.text).toBe(false);
  }, 60_000);

  it('a new mandate follows the team settings: refused until the admin switches records on, then capped by them', async () => {
    const before = await teamRecordsMandate(kim, personalId, 3);
    expect(before.status).toBe(403);
    expect(before.body.errors?.[0]?.code ?? before.body.error).toBe('PROFILE_NOT_ENABLED_FOR_GROUP');

    const cfg = await as(kim, 'PUT', `/api/groups/${personalId}/profile-config/${encodeURIComponent(RECORDS_PROFILE_ID)}`, {
      approvers: [], grantors: 'all', caps: { write_daily_max: { value: 5, kind: 'hard' } },
    });
    expect(cfg.status, JSON.stringify(cfg.body)).toBe(200);
    const above = await teamRecordsMandate(kim, personalId, 20);
    expect(above.status).toBe(422);
    expect(above.body.errors?.[0]?.code).toBe('cap_exceeded');
    const within = await teamRecordsMandate(kim, personalId, 3);
    expect(within.status, JSON.stringify(within.body)).toBe(201);

    // The kept mandate is from before the team: listed for review and flagged "sign again"; the new one is not.
    const e = await as(kim, 'GET', `/api/groups/${personalId}/earlier-rules`);
    expect(e.status).toBe(200);
    expect(e.body.notice).toMatchObject({ kind: 'grown' });
    const ids = e.body.mandates.map((m: { authorizationId: string }) => m.authorizationId);
    expect(ids).toContain(kept);
    expect(ids).not.toContain(within.body.authorization_id);
    expect(e.body.mandates.find((m: { authorizationId: string }) => m.authorizationId === kept)).toMatchObject({ version: '0.7', signAgain: true });
  }, 60_000);

  it('joining ANOTHER team still ends every Personal mandate', async () => {
    const g = await grantRecordsMandate(sp, { apiKey: pia.apiKey, did: pia.user.did, intent: 'E2E: Pia notes.', mode: 'automatic' });
    const team = await sp.createGroup(other.apiKey, `Other ${Date.now()}`);
    const preview = await as(pia, 'GET', `/api/groups/join/preview?inviteCode=${team.inviteCode}`);
    expect(preview.body.personalMandates.map((m: { id: string }) => m.id)).toEqual([g.authorizationId]);
    const req = await as(pia, 'POST', '/api/groups/join', { inviteCode: team.inviteCode });
    expect(req.status).toBe(202);
    const c = await as(other, 'POST', `/api/groups/${team.group.id}/requests/${pia.user.id}`, { action: 'confirm' });
    expect(c.status, JSON.stringify(c.body)).toBe(200);
    expect(c.body.ended).toEqual({ mandates: 1, proposals: 0 });
    expect((await as(pia, 'GET', `/api/mandates?authorization_id=${g.authorizationId}`)).body.revoked).toBe(true);
  }, 60_000);

  it('handover: the new admin sees the earlier mandates, ends the kept one, and the gateway can no longer act on it', async () => {
    const req = await as(omar, 'POST', '/api/groups/join', { inviteCode });
    expect(req.status).toBe(202);
    expect((await as(kim, 'POST', `/api/groups/${personalId}/requests/${omar.user.id}`, { action: 'confirm' })).status).toBe(200);
    // A member sees nothing of Kim's.
    expect((await as(omar, 'GET', `/api/groups/${personalId}/earlier-rules`)).body).toEqual({ role: 'member', notice: null, mandates: [] });

    expect((await as(kim, 'GET', '/api/groups/me')).body.group.isAdmin).toBe(true);
    expect((await as(omar, 'GET', '/api/groups/me')).body.group.isAdmin).toBe(false);
    const t = await as(kim, 'POST', `/api/groups/${personalId}/admin-transfer`, { newAdminUserId: omar.user.id });
    expect(t.status, JSON.stringify(t.body)).toBe(200);
    expect((await as(omar, 'GET', '/api/groups/me')).body.group.isAdmin).toBe(true);
    const e = await as(omar, 'GET', `/api/groups/${personalId}/earlier-rules`);
    expect(e.body.notice).toMatchObject({ kind: 'handover' });
    expect(e.body.mandates.map((m: { authorizationId: string }) => m.authorizationId)).toContain(kept);
    // Kim, now a member, still sees her own mandate flagged.
    const own = await as(kim, 'GET', `/api/groups/${personalId}/earlier-rules`);
    expect(own.body.mandates.map((m: { authorizationId: string }) => m.authorizationId)).toEqual([kept]);

    const end = await as(omar, 'POST', `/api/authorizations/${kept}/revoke`, { reason: "Ended in the admin's review" });
    expect(end.status, JSON.stringify(end.body)).toBe(201);
    expect((await as(omar, 'POST', `/api/groups/${personalId}/earlier-rules/dismiss`)).body).toEqual({ dismissed: true });
    expect((await as(omar, 'GET', `/api/groups/${personalId}/earlier-rules`)).body.notice).toBeNull();

    await new Promise((r) => setTimeout(r, 1_500));
    const w = await writeRecord(`after end ${Date.now()}`);
    expect(w.denied, w.text).toBe(true);
  }, 90_000);
});

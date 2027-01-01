/**
 * A team's area settings apply to the mandates its members already hold — at the Authority Server.
 *
 * A team admin turns an area (a profile) off for the team by removing the team's settings for it
 * (DELETE /api/groups/:id/profile-config/:profileId). What must follow, decided 2026-12-17:
 *   - every mandate of the team in that area ends for good, server side (the same state a revoke
 *     leaves), for every version of the area, not only the version whose settings were removed;
 *   - no ticket is issued under such a mandate any more: not for an automatic action, not for a
 *     proposal approved before the change, not for a proposal still waiting, not for a proposal its
 *     own proposer approves;
 *   - the refusal is a ticket refusal, never "approval needed" (released gateways turn a 409 into a
 *     new proposal for the approvers);
 *   - turning the area on again does not bring those mandates back; a new mandate can be given.
 *
 * Only the Authority Server is needed: the subject (which tickets it issues, which mandates it
 * reports as ended) lives entirely at its HTTP surface. What a running gateway does with the change
 * (writes and reads through the real gateway) is in area-settings-existing-mandates.test.ts.
 *
 * Real users, a real team, real signed mandates and tickets; nothing mocked.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { join } from 'node:path';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient, mintAuthorizationId } from '../src/helpers/sp-client.js';
import { hashGateContent, hashExecutionContext, computeScopeHash } from '../src/helpers/crypto.js';
import { PROFILE_V07, profileHashFor } from '../src/helpers/profiles.js';
import { V07_ONLY } from '../src/helpers/hap-version.js';
import { e2ePort } from '../src/helpers/ports.js';

const SP_PORT = e2ePort(19920);
const SP_URL = `http://localhost:${SP_PORT}`;
const PROFILES_DIR = join(process.cwd(), '..', 'hap-profiles');

const CHARGE_ID = PROFILE_V07.charge;
const AREA_BASE = 'github.com/humanagencyprotocol/hap-profiles/customers';
const AREA_OLD = `${AREA_BASE}@0.11`;
const AREA_NEW = `${AREA_BASE}@0.12`;

const pm = new ProcessManager();
const sp = new SPClient(SP_URL);

interface User { id: string; did: string; apiKey: string }
let admin: User; // created the team; approver
let member: User; // grantor: holds the mandates
let approver: User; // second approver
let teamId: string;

type Res = { status: number; body: Record<string, any> };
async function api(method: string, path: string, apiKey: string, body?: unknown): Promise<Res> {
  const res = await fetch(`${SP_URL}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', 'x-api-key': apiKey },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, body: (await res.json().catch(() => ({}))) as Record<string, any> };
}
const show = (r: Res) => `${r.status} ${JSON.stringify(r.body)}`;
const codeOf = (r: Res): string | undefined => (r.body.errors as Array<{ code?: string }> | undefined)?.[0]?.code ?? r.body.code;

const putConfig = (profileId: string, config: Record<string, unknown>) =>
  api('PUT', `/api/groups/${teamId}/profile-config/${encodeURIComponent(profileId)}`, admin.apiKey, config);
const removeConfig = (profileId: string) =>
  api('DELETE', `/api/groups/${teamId}/profile-config/${encodeURIComponent(profileId)}`, admin.apiKey);

/** The answer for a refused ticket: no ticket, and not the "approval needed" answer a gateway files a proposal for. */
function expectRefusedTicket(r: Res): void {
  expect(r.status, show(r)).not.toBe(200);
  expect(r.status, show(r)).not.toBe(201);
  expect(r.status, `${show(r)} — must not read as "approval needed"`).not.toBe(409);
  expect(codeOf(r), show(r)).not.toBe('APPROVAL_REQUIRED');
  expect(r.body.ticket, show(r)).toBeUndefined();
}

async function expectEnded(authorizationId: string): Promise<void> {
  const st = await sp.getAuthorizationStatus(member.apiKey, authorizationId);
  expect(JSON.stringify(st.body), `mandate ${authorizationId} should be ended: ${JSON.stringify(st)}`).toMatch(/revoked/i);
}

beforeAll(async () => {
  await pm.startSP(SP_PORT);
  const reg = async (name: string): Promise<User> => {
    const r = await sp.register(name, `${name.toLowerCase().replace(/\W+/g, '-')}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}@test.local`);
    return { id: r.user.id, did: r.user.did, apiKey: r.apiKey };
  };
  admin = await reg('Area Admin');
  member = await reg('Area Member');
  approver = await reg('Area Approver');
  const team = await sp.createGroup(admin.apiKey, `Area Team ${Date.now()}`);
  teamId = team.group.id;
  await sp.joinGroup(member.apiKey, team.inviteCode, admin.apiKey);
  await sp.joinGroup(approver.apiKey, team.inviteCode, admin.apiKey);
}, 120_000);

afterAll(async () => { await pm.killAll(); }, 30_000);

// ── Payments: automatic actions, approved / waiting / self-approved proposals ────────────────────

describe('v0.7 mandates: an area configuration change applies to existing mandates and proposals (charge)', () => {
  const SCOPE = computeScopeHash({ currency: 'EUR', action_type: 'charge' }, ['currency', 'action_type']);
  const CONFIG = {
    approvers: [] as string[], grantors: [] as string[], approvals: 2,
    caps: { amount_max: { value: 100, kind: 'approval' } },
  };
  let mandateId = '';
  const TOOL_ARGS = { amount: { value: '250.00', currency: 'EUR' }, description: 'Above the team cap' };
  const ctx = (amount: number) => ({ amount, currency: 'EUR', action_type: 'charge' });
  const charge = (id: string, amount: number, extra: Record<string, unknown> = {}) =>
    sp.postTicket(member.apiKey, { authorizationId: id, profileId: CHARGE_ID, action: 'charge', actionType: 'charge', amount, executionContext: ctx(amount), ...extra });
  const grant = () => api('POST', '/api/as/mandate', member.apiKey, {
    authorization_id: mintAuthorizationId(),
    supported_versions: V07_ONLY,
    profile_id: CHARGE_ID,
    profile_hash: profileHashFor(CHARGE_ID, PROFILES_DIR),
    group_id: teamId,
    domain: 'ignored-for-teams',
    scope_hash: SCOPE,
    did: member.did,
    commitment_mode: 'automatic',
    gate_content_hashes: hashGateContent({ intent: "Take payments on the team's behalf." }),
    execution_context_hash: hashExecutionContext({ action_type: 'charge', amount: 5000, currency: 'EUR' }),
    bounds: { profile: CHARGE_ID, amount_max: 5000, amount_daily_max: 50_000, amount_monthly_max: 500_000, transaction_count_daily_max: 50 },
  });
  const propose = (id: string, approvers: string[]) => api('POST', '/api/proposals', member.apiKey, {
    authorization_id: id, profile_id: CHARGE_ID,
    tool: 'mollie__CreatePaymentLink', tool_args: TOOL_ARGS,
    execution_context: ctx(250),
    pending_approvers: approvers,
  });

  let approvedBefore = ''; // approved by both approvers before the change, not executed yet
  let waiting = ''; // created before the change, nobody approved yet

  beforeAll(async () => {
    CONFIG.approvers = [admin.id, approver.id];
    CONFIG.grantors = [member.id];
    const cfg = await putConfig(CHARGE_ID, CONFIG);
    expect(cfg.status, show(cfg)).toBe(200);
    const m = await grant();
    expect(m.status, show(m)).toBe(201);
    mandateId = m.body.authorization_id;

    const p1 = await propose(mandateId, [admin.id, approver.id]);
    expect(p1.status, show(p1)).toBe(201);
    approvedBefore = p1.body.proposal.id;
    for (const who of [admin, approver]) {
      const a = await api('POST', `/api/proposals/${approvedBefore}/approve`, who.apiKey);
      expect(a.status, show(a)).toBe(200);
    }
    const p2 = await propose(mandateId, [admin.id, approver.id]);
    expect(p2.status, show(p2)).toBe(201);
    waiting = p2.body.proposal.id;
  }, 60_000);

  it('before the change: a payment within the team cap gets a ticket, and the proposer may not approve their own proposal', async () => {
    const ok = await charge(mandateId, 50);
    expect(ok.status, show(ok)).toBe(201);
    const p = await propose(mandateId, [admin.id, approver.id]);
    expect(p.status, show(p)).toBe(201);
    const self = await api('POST', `/api/proposals/${p.body.proposal.id}/approve`, member.apiKey);
    expect(self.status, show(self)).toBe(403);
  });

  it('after the area is turned off for the team: a payment within the old cap gets no ticket', async () => {
    const off = await removeConfig(CHARGE_ID);
    expect(off.status, show(off)).toBe(200);
    expectRefusedTicket(await charge(mandateId, 50));
  });

  it('a payment above the old team cap gets no ticket either (the team cap does not vanish into the mandate bound)', async () => {
    expectRefusedTicket(await charge(mandateId, 4000));
  });

  it('the mandate is reported as ended', async () => {
    await expectEnded(mandateId);
  });

  it('a proposal approved before the change gets no ticket', async () => {
    expectRefusedTicket(await charge(mandateId, 250, { action: 'mollie__CreatePaymentLink', proposalId: approvedBefore, toolArgs: TOOL_ARGS }));
  });

  it('a proposal waiting at the change cannot be approved into a ticket', async () => {
    const approvals = [
      await api('POST', `/api/proposals/${waiting}/approve`, admin.apiKey),
      await api('POST', `/api/proposals/${waiting}/approve`, approver.apiKey),
    ];
    for (const a of approvals) expect(a.body.status, show(a)).not.toBe('committed');
    expectRefusedTicket(await charge(mandateId, 250, { action: 'mollie__CreatePaymentLink', proposalId: waiting, toolArgs: TOOL_ARGS }));
  });

  it('the proposer cannot approve a new proposal of their own into a ticket', async () => {
    const p = await propose(mandateId, [member.id]);
    if (p.status === 201) {
      const self = await api('POST', `/api/proposals/${p.body.proposal.id}/approve`, member.apiKey);
      expect(self.body.status, show(self)).not.toBe('committed');
      expectRefusedTicket(await charge(mandateId, 250, { action: 'mollie__CreatePaymentLink', proposalId: p.body.proposal.id, toolArgs: TOOL_ARGS }));
    } else {
      expect(p.status, show(p)).toBeGreaterThanOrEqual(400);
    }
  });

  it('a new mandate in the area is refused while it is off', async () => {
    const m = await grant();
    expect(m.status, show(m)).toBe(403);
  });

  it('turning the area on again does not bring the old mandate back; a new mandate works', async () => {
    const on = await putConfig(CHARGE_ID, CONFIG);
    expect(on.status, show(on)).toBe(200);
    expectRefusedTicket(await charge(mandateId, 50));
    await expectEnded(mandateId);
    const fresh = await grant();
    expect(fresh.status, show(fresh)).toBe(201);
    const ok = await charge(fresh.body.authorization_id, 50);
    expect(ok.status, show(ok)).toBe(201);
  });
});

// ── Every version of the area ────────────────────────────────────────────────────────────────────

describe('v0.7 mandates: an area configuration change covers every version of the area (customers)', () => {
  const BOUNDS = (id: string) => ({ profile: id, read_access: 'unlimited', export_access: 'none', write_daily_max: 20, delete_daily_max: 0, setup_daily_max: 0 });
  const grant = (profileId: string) => api('POST', '/api/as/mandate', member.apiKey, {
    authorization_id: mintAuthorizationId(),
    supported_versions: V07_ONLY,
    profile_id: profileId,
    profile_hash: profileHashFor(profileId, PROFILES_DIR),
    group_id: teamId,
    domain: 'ignored-for-teams',
    scope_hash: computeScopeHash({ contact_type: 'customer' }, ['contact_type']),
    did: member.did,
    commitment_mode: 'automatic',
    gate_content_hashes: hashGateContent({ intent: 'Keep the team customer list.' }),
    execution_context_hash: hashExecutionContext({ contact_type: 'customer', action_type: 'write' }),
    bounds: BOUNDS(profileId),
  });
  const write = (id: string, profileId: string) =>
    sp.postTicket(member.apiKey, { authorizationId: id, profileId, action: 'crm__create_contact', actionType: 'write', executionContext: { contact_type: 'customer', action_type: 'write' } });

  let onNew = '';
  let onOld = '';

  beforeAll(async () => {
    for (const id of [AREA_OLD, AREA_NEW]) {
      const cfg = await putConfig(id, { approvers: [], grantors: [member.id], approvals: 1 });
      expect(cfg.status, `${id}: ${show(cfg)}`).toBe(200);
    }
    const a = await grant(AREA_NEW);
    expect(a.status, show(a)).toBe(201);
    onNew = a.body.authorization_id;
    const b = await grant(AREA_OLD);
    expect(b.status, show(b)).toBe(201);
    onOld = b.body.authorization_id;
  }, 60_000);

  it('before the change: both mandates get tickets', async () => {
    const a = await write(onNew, AREA_NEW);
    expect(a.status, show(a)).toBe(201);
    const b = await write(onOld, AREA_OLD);
    expect(b.status, show(b)).toBe(201);
  });

  it('turning off the newer version while the older version keeps its settings: the mandate on the newer version gets no ticket', async () => {
    const off = await removeConfig(AREA_NEW);
    expect(off.status, show(off)).toBe(200);
    expectRefusedTicket(await write(onNew, AREA_NEW));
    await expectEnded(onNew);
  });

  it('the mandate on the older version of the same area gets no ticket either', async () => {
    expectRefusedTicket(await write(onOld, AREA_OLD));
    await expectEnded(onOld);
  });
});

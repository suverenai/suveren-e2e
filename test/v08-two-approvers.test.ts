/**
 * Two approvers (four-eyes) under a v0.8 mandate, with three real people at a real Authority Server: the owner who proposes, and
 * two colleagues of whom BOTH must approve (`above_cap_approvals: 2`, content/0.8/protocol.md → Group roles, rule 7).
 *
 * What the people in this test are, and what is counted:
 *   O  the Mandate Owner (also the account that files the proposal). Never counts as an approver of her own action.
 *   A, B  the team's two approvers. Two DIFFERENT signed deciders are needed; one is not enough, the same one twice is not two.
 *   N  a member of the team who is not an approver.
 *
 * Written from the protocol's rules, not from the code. Only the Authority Server is started: the sealing of the proposal (the
 * gateway's part) is covered in v08-proposal-readers.test.ts, the gateway's own count of verified device decisions in the
 * gateway's mcp-server test/device-decisions.test.ts ("two signed approvers are needed"), so this file holds the Authority
 * Server's side to the rule on the wire.
 *
 *  1. The signed mandate names both approvers by DID and the count 2.
 *  2. A request above the cap is APPROVAL_REQUIRED naming both signed approvers.
 *  3. One approval does not commit it; the same approver again, the owner and a non-approver are refused; the second DIFFERENT
 *     approver commits it; then the ticket is issued and carries both approvals.
 *  4. A ticket asked for after only one approval is refused (nothing runs on one of two).
 *  5. The count is the SIGNED count: the team raising its setting afterwards changes nothing for a mandate already given (a
 *     proposal of the mandate that two approved is cleared, not asked a third time), and lowering it changes nothing either.
 *
 * Needs: SUVEREN_DB_URL, sibling ../suveren-authority-server and ../hap-profiles. Run: npx vitest run test/v08-two-approvers.test.ts
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { canonicalize } from '@humanagencyp/hap-core';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient, mintAuthorizationId } from '../src/helpers/sp-client.js';
import { hashGateContent, computeBoundsHash, computeScopeHash, computeExecutionContextHash, sha256Hash } from '../src/helpers/crypto.js';
import { PROFILE_V07, profileHashFor, loadProfile } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';

const SP_PORT = e2ePort(19640);
const SP_URL = `http://localhost:${SP_PORT}`;
const PROFILES_DIR = join(process.cwd(), '..', 'hap-profiles');
const CHARGE = PROFILE_V07.charge;
const KEY_ORDER = ['profile', 'amount_max', 'amount_daily_max', 'amount_monthly_max', 'transaction_count_daily_max'];

const pm = new ProcessManager();
const sp = new SPClient(SP_URL);

interface User { id: string; did: string; apiKey: string }
const codeOf = (b: Record<string, any>): string | undefined => b.errors?.[0]?.code ?? b.code ?? b.error?.code;

async function api(method: string, path: string, apiKey: string, body?: unknown) {
  const res = await fetch(`${SP_URL}${path}`, { method, headers: { 'Content-Type': 'application/json', 'x-api-key': apiKey }, body: body !== undefined ? JSON.stringify(body) : undefined });
  return { status: res.status, body: (await res.json().catch(() => ({}))) as Record<string, any> };
}
const decodeBlob = (blob: string): { payload: Record<string, any> } => JSON.parse(Buffer.from(blob, 'base64url').toString('utf8'));
const register = async (name: string): Promise<User> => {
  const u = await sp.register(name, `${name.toLowerCase().replace(/\W+/g, '-')}-${Date.now()}@test.local`);
  return { id: u.user.id, did: u.user.did, apiKey: u.apiKey };
};
/** Well-formed, never decrypted by the AS (see v08-wire.test.ts). */
const envelope = (readers: string[]) => ({
  ciphertext: Buffer.from(randomUUID() + randomUUID()).toString('base64url'),
  encrypted_keys: Object.fromEntries(readers.map((d) => [d, { ct: Buffer.alloc(48, 1).toString('base64url'), enc: Buffer.alloc(32, 2).toString('base64url') }])),
  readers, unreadable: [],
});

let O: User; let A: User; let B: User; let N: User;
let teamId = '';

beforeAll(async () => {
  await pm.startSP(SP_PORT);
  [O, A, B, N] = [await register('Two Owner'), await register('Two Approver A'), await register('Two Approver B'), await register('Two Member N')];
  const team = await sp.createGroup(O.apiKey, `Two Team ${Date.now()}`);
  teamId = team.group.id;
  for (const u of [A, B, N]) await sp.joinGroup(u.apiKey, team.inviteCode, O.apiKey);
}, 300_000);
afterAll(async () => { await pm.killAll(); }, 30_000);

const setTeam = (approvals: number) => api('PUT', `/api/groups/${teamId}/profile-config/${encodeURIComponent(CHARGE)}`, O.apiKey, {
  grantors: [O.id], approvers: [A.id, B.id], approvals, caps: { amount_max: { value: 100, kind: 'approval' } },
});

/** A mandate given by O under the team's current setting, and a proposal of 250 under it, ready to be decided. */
async function giveMandateAndPropose(args: Record<string, unknown>) {
  const bounds = { profile: CHARGE, amount_max: 500, amount_daily_max: 5000, amount_monthly_max: 50_000, transaction_count_daily_max: 50 };
  const r = await sp.submitMandateRaw(O.apiKey, {
    authorization_id: mintAuthorizationId(), profile_id: CHARGE, profile_hash: profileHashFor(CHARGE, PROFILES_DIR), group_id: teamId,
    bounds, bounds_hash: computeBoundsHash(bounds, KEY_ORDER), scope_hash: computeScopeHash({ currency: 'EUR', action_type: 'charge' }, ['currency', 'action_type']),
    domain: 'owner', did: O.did, commitment_mode: 'automatic', gate_content_hashes: hashGateContent({ intent: 'Two approvers.' }),
    execution_context_hash: computeExecutionContextHash(loadProfile(CHARGE, PROFILES_DIR) as { executionContextSchema?: unknown }),
    supported_versions: ['0.8', '0.7'],
  });
  expect(r.status, JSON.stringify(r.body)).toBeLessThan(300);
  const authorizationId = r.body.authorization_id as string;
  const mandate = decodeBlob(r.body.blob as string).payload;
  const fingerprint = sha256Hash(canonicalize(args));
  const ticketBody = (extra: Record<string, unknown> = {}) => ({
    authorizationId, boundsHash: mandate.bounds_hash, mandateId: mandate.mandate_id, profileId: CHARGE, action: 'create_payment_link', actionType: 'charge',
    executionContext: { amount: 250 }, ...extra,
  });
  const created = await api('POST', '/api/proposals', O.apiKey, {
    authorization_id: authorizationId, mandateId: mandate.mandate_id, boundsHash: mandate.bounds_hash, profile_id: CHARGE,
    tool: 'create_payment_link', action: 'create_payment_link', actionType: 'charge', execution_context: { amount: 250 }, executionContext: { amount: 250 },
    content: envelope([O.did, A.did, B.did]), proposalContentHash: fingerprint, pending_approvers: [A.id, B.id],
  });
  expect(created.status, JSON.stringify(created.body)).toBe(201);
  const proposalId = (created.body.proposal as { id: string }).id;
  const decide = (u: User) => api('POST', `/api/proposals/${proposalId}/approve`, u.apiKey, { proposalContentHash: fingerprint });
  const ticket = (extra: Record<string, unknown> = {}) => api('POST', '/api/as/ticket', O.apiKey, ticketBody({ proposalId, proposalContentHash: fingerprint, ...extra }));
  return { authorizationId, mandate, proposalId, decide, ticket, ticketBody };
}

describe('v0.8 — two approvers must both approve (above_cap_approvals: 2)', () => {
  let w: Awaited<ReturnType<typeof giveMandateAndPropose>>;
  const args = { amount: 250, description: 'Annual licence', customer_id: 'cus_1' };

  beforeAll(async () => {
    expect((await setTeam(2)).status).toBe(200);
    w = await giveMandateAndPropose(args);
  }, 120_000);

  it('the signed mandate names both approvers by DID and the count 2', () => {
    expect(w.mandate.version).toBe('0.8');
    expect(w.mandate.commitment_mode).toBe('review_above_cap');
    expect([...w.mandate.above_cap_approvers].sort()).toEqual([A.did, B.did].sort());
    expect(w.mandate.above_cap_approvals).toBe(2);
  });

  it('a request above the cap is APPROVAL_REQUIRED, naming both signed approvers', async () => {
    const r = await api('POST', '/api/as/ticket', O.apiKey, w.ticketBody({ idempotencyKey: `v08-${randomUUID()}` }));
    expect(codeOf(r.body)).toBe('APPROVAL_REQUIRED');
    expect([...(r.body.errors[0].approvers as string[])].sort()).toEqual([A.did, B.did].sort());
  });

  it('the owner, and a member who is not an approver, cannot decide: DECIDER_INVALID, and nothing is counted', async () => {
    expect(codeOf((await w.decide(O)).body)).toBe('DECIDER_INVALID');
    expect(codeOf((await w.decide(N)).body)).toBe('DECIDER_INVALID');
    const p = await api('GET', `/api/proposals/${w.proposalId}`, A.apiKey);
    expect(Object.keys(p.body.proposal.approvedBy ?? {})).toEqual([]);
  });

  it('one approval does not commit it, says 1 of 2, and no ticket is issued on it', async () => {
    const first = await w.decide(A);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expect(first.body.status).toBe('pending');
    expect(first.body.approvedCount).toBe(1);
    expect(first.body.requiredApprovals).toBe(2);
    const early = await w.ticket();
    expect(early.status, JSON.stringify(early.body)).not.toBe(201);
    expect(early.body.ticket).toBeUndefined();
  });

  it('the same approver again is not a second approval: PROPOSAL_ALREADY_DECIDED, still pending', async () => {
    const again = await w.decide(A);
    expect(codeOf(again.body)).toBe('PROPOSAL_ALREADY_DECIDED');
    const p = await api('GET', `/api/proposals/${w.proposalId}`, B.apiKey);
    expect(p.body.proposal.status).toBe('pending');
  });

  it('the second DIFFERENT approver commits it, and then the ticket is issued', async () => {
    const second = await w.decide(B);
    expect(second.status, JSON.stringify(second.body)).toBe(200);
    expect(second.body.status).toBe('committed');
    expect(second.body.approvedCount).toBe(2);
    const t = await w.ticket();
    expect(t.status, JSON.stringify(t.body)).toBeLessThan(300);
    const ticket = t.body.ticket as Record<string, any>;
    expect(ticket.proposalId).toBe(w.proposalId);
    expect(ticket.proposalContentHash).toBe(sha256Hash(canonicalize(args)));
  });
});

describe('v0.8 — the count is the one the owner signed, not the team\'s setting of the day', () => {
  it('the team raises approvals to 3 after the mandate was given with 2: two approvals still clear the proposal at the ticket', async () => {
    expect((await setTeam(2)).status).toBe(200);
    const w = await giveMandateAndPropose({ amount: 250, description: 'Raised later', customer_id: 'cus_2' });
    expect(w.mandate.above_cap_approvals).toBe(2);
    expect((await setTeam(3)).status).toBe(200);
    expect((await w.decide(A)).body.status).toBe('pending');
    const second = await w.decide(B);
    expect(second.body.status, JSON.stringify(second.body)).toBe('committed');
    const t = await w.ticket();
    expect(t.status, JSON.stringify(t.body)).toBeLessThan(300);
    expect((t.body.ticket as Record<string, unknown>).proposalId).toBe(w.proposalId);
  });

  it('the team lowers approvals to 1 after the mandate was given with 2: one approval is still not enough', async () => {
    expect((await setTeam(2)).status).toBe(200);
    const w = await giveMandateAndPropose({ amount: 250, description: 'Lowered later', customer_id: 'cus_3' });
    expect((await setTeam(1)).status).toBe(200);
    const first = await w.decide(A);
    expect(first.body.status).toBe('pending');
    expect(first.body.requiredApprovals, 'the answer says the count the owner signed, not the setting of the day').toBe(2);
    const early = await w.ticket();
    expect(early.status).not.toBe(201);
    expect(early.body.ticket).toBeUndefined();
    expect((await w.decide(B)).body.status).toBe('committed');
    expect((await w.ticket()).status).toBeLessThan(300);
  });
});

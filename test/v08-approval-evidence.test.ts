/**
 * What proves that a person approved an action, under a v0.8 mandate, when the people have device keys.
 *
 * The signed ticket carries no approval signature (known gap, pinned in test/v08-wire.test.ts). The evidence is the approver's
 * device decision: an object signed by the approver's device that names the proposal, the mandate, the action and the fingerprint
 * of the content. The Authority Server checks it before the approval counts, keeps it, and serves it to the mandate's owner
 * (GET /api/proposals/:id/decisions). This suite reads it back as the OWNER would and checks it without trusting the server:
 *   mandate (signed approver DID) → the approver's device chain, verified from that DID → the device's key → the signature over the
 *   decision (Ed25519 by node:crypto over the JCS bytes, not by the library that signed it) → the fingerprint of the arguments → the
 *   fingerprint in the signed ticket.
 * And what must not pass: an approval with no device signature, one changed after signing, one over other content, one signed by
 * another person's key; and a stored decision changed in any member.
 *
 * Real Authority Server with device keys on and API key retirement switched on, as in production (whatever the leg), no gateway and no connector: the subject is the server and the
 * evidence. The devices are the test's (real keys, src/helpers/device-chain.ts). One seam: the email-link session that fetches an
 * enrolment code is a database row, because the test has no mailbox (as in test/step17-retention-passkey.test.ts).
 *
 * Needs SUVEREN_DB_URL (the run stops without it).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { createPublicKey, randomUUID, verify as verifySignature } from 'node:crypto';
import pg from 'pg';
import { canonicalize, decodeMandateBlob, verifyMandateSignature, verifyTicketSignature, type MandatePayload } from '@humanagencyp/hap-core';
import { b64uEncode, buildDecision, randomBytes, signObject, verifyChain, type ChainEntry, type Decision } from '@humanagencyp/hap-core/device-keys';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient, mintAuthorizationId } from '../src/helpers/sp-client.js';
import { hashGateContent, computeBoundsHash, computeScopeHash, computeExecutionContextHash, sha256Hash } from '../src/helpers/crypto.js';
import { PROFILE_V07, profileHashFor, loadProfile } from '../src/helpers/profiles.js';
import { PROFILES_DIR } from '../src/helpers/gateway-stack.js';
import { genesisEntry, headOf, newDevice, newRoot, signinBody, type Device, type Root } from '../src/helpers/device-chain.js';
import { grantMembersOf, newMandateId, signedGrant } from '../src/helpers/mandate-grant.js';
import { e2ePort } from '../src/helpers/ports.js';

const AS_PORT = e2ePort(19512); // beside test/v08-wire.test.ts (19510, 19511)
const AS_URL = `http://localhost:${AS_PORT}`;
const CHARGE = PROFILE_V07.charge;
const TOOL = 'create_payment_link';

const pm = new ProcessManager();
const sp = new SPClient(AS_URL);
let db: pg.Client;

interface Res { status: number; json: any }
async function as(method: string, path: string, o: { token?: string; apiKey?: string; cookie?: string; body?: unknown } = {}): Promise<Res> {
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (o.token) headers.authorization = `Bearer ${o.token}`;
  if (o.apiKey) headers['x-api-key'] = o.apiKey;
  if (o.cookie) headers.cookie = o.cookie;
  const res = await fetch(`${AS_URL}${path}`, { method, headers, body: o.body === undefined ? undefined : JSON.stringify(o.body) });
  return { status: res.status, json: await res.json().catch(() => null) };
}
const show = (r: Res) => JSON.stringify(r.json);
const code = (r: Res): string | undefined => r.json?.errors?.[0]?.code ?? r.json?.code;
const now = () => Math.floor(Date.now() / 1000);

interface Person { id: string; apiKey: string; root: Root; dev: Device; head: { seq: number; hash: string }; token: string }

/** Give a registered person a device chain with one device, and sign that device in. */
async function enrol(u: { id: string; apiKey: string }): Promise<Person> {
  const session = randomUUID();
  await db.query(`insert into sessions (token, user_id, kind, created_at, expires_at) values ($1, $2, 'email-link', $3, $4)`, [session, u.id, now(), now() + 3600]);
  const enrolment = await as('POST', '/api/enrolment-codes', { cookie: `hap-session=${session}` });
  expect(enrolment.status, show(enrolment)).toBe(201);
  const root = await newRoot();
  const dev = await newDevice();
  const genesis = await genesisEntry(root, dev);
  const chain = await as('POST', '/api/devices/chain', { body: { entry: genesis, enrolment_code: enrolment.json.code } });
  expect(chain.status, show(chain)).toBe(201);
  const head = await headOf(genesis);
  const challenge = await as('POST', '/api/devices/challenge', { body: { key_id: dev.record.key_id } });
  expect(challenge.status, show(challenge)).toBe(200);
  const signin = await as('POST', '/api/devices/session', { body: await signinBody(root, dev, head, challenge.json) });
  expect(signin.status, show(signin)).toBe(200);
  return { ...u, root, dev, head, token: signin.json.token };
}

const args = { amount: 250, description: 'Annual licence', customer_id: 'cus_1' };
const fingerprint = sha256Hash(canonicalize(args));
const OTHER_CONTENT = sha256Hash(canonicalize({ ...args, amount: 2500 }));

/** Is `sig` an Ed25519 signature of this decision under this key? node:crypto over the JCS bytes, independent of hap-core's verifier. */
function signedBy(signPub: string, decision: Decision, sig: string): boolean {
  const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: signPub }, format: 'jwk' });
  return verifySignature(null, Buffer.from(canonicalize(decision), 'utf8'), key, Buffer.from(sig, 'base64url'));
}

describe('v0.8 approval evidence: the approver\'s device decision (real Authority Server, device keys on)', () => {
  let owner: Person;
  let approver: Person;
  let mandate: MandatePayload & Record<string, any>;
  let authorizationId: string;

  async function propose(): Promise<string> {
    const readers = [owner.root.did, approver.root.did];
    // The Authority Server never decrypts: the envelope only has to be well-formed.
    const wrap = () => ({ ct: b64uEncode(randomBytes(48)), enc: b64uEncode(randomBytes(32)) });
    const r = await as('POST', '/api/proposals', {
      token: owner.token,
      body: {
        authorization_id: authorizationId, mandateId: mandate.mandate_id, boundsHash: mandate.bounds_hash,
        profile_id: CHARGE, tool: TOOL, action: TOOL, actionType: 'charge', execution_context: { amount: 250 }, executionContext: { amount: 250 },
        content: { ciphertext: b64uEncode(randomBytes(64)), encrypted_keys: Object.fromEntries(readers.map((d) => [d, wrap()])), readers, unreadable: [] },
        proposalContentHash: fingerprint, pending_approvers: [approver.id],
      },
    });
    expect(r.status, show(r)).toBe(201);
    return r.json.proposal.id as string;
  }

  /** The approver's decision on the proposal, signed by `signer` (the approver's own device unless a case says otherwise). */
  async function signed(proposalId: string, over: Partial<Decision> = {}, signer: Device = approver.dev) {
    const decision = buildDecision({
      approver_did: approver.root.did, key_id: approver.dev.record.key_id, chain_seq: approver.head.seq, chain_head: approver.head.hash,
      proposal_id: proposalId, mandate_id: mandate.mandate_id!, action: TOOL, action_type: 'charge', decision: 'commit',
      content_hash: fingerprint, proposal_content_hash: fingerprint, decided_at: now(), nonce: b64uEncode(randomBytes(16)), ...over,
    });
    return { decision, sig: await signObject(decision, signer.seed) };
  }
  const approve = (proposalId: string, device_decision: unknown, as_: { token?: string; apiKey?: string } = { token: approver.token }) =>
    as('POST', `/api/proposals/${proposalId}/approve`, { ...as_, body: { proposalContentHash: fingerprint, device_decision } });
  const decisionsOn = async (proposalId: string) => {
    const r = await as('GET', `/api/proposals/${proposalId}/decisions`, { token: owner.token });
    expect(r.status, show(r)).toBe(200);
    return r.json.decisions as Array<{ user_id: string; key_id: string; decision: Decision; sig: string }>;
  };
  const ticket = (proposalId: string) => as('POST', '/api/as/ticket', {
    token: owner.token,
    body: {
      authorizationId, boundsHash: mandate.bounds_hash, mandateId: mandate.mandate_id, profileId: CHARGE, action: TOOL, actionType: 'charge',
      executionContext: { amount: 250 }, proposalId, proposalContentHash: fingerprint,
    },
  });

  beforeAll(async () => {
    await pm.startSP(AS_PORT, { name: 'as-evidence', env: { SUVEREN_DEVICE_KEYS: 'on', SUVEREN_API_KEY_RETIRE: 'on' } }); // as in production
    db = new pg.Client({ connectionString: pm.asDatabaseUrl()! });
    await db.connect();
    const reg = async (name: string) => {
      const u = await sp.register(name, `${name.toLowerCase()}-${randomUUID().slice(0, 8)}@test.local`);
      return { id: u.user.id, apiKey: u.apiKey };
    };
    const [o, a] = [await reg('EvidenceOwner'), await reg('EvidenceApprover')];
    // The team first, while nobody has a chain. Above 100 per payment a colleague approves.
    const team = await sp.createGroup(o.apiKey, `Evidence Team ${Date.now()}`);
    await sp.joinGroup(a.apiKey, team.inviteCode, o.apiKey);
    const cfg = await as('PUT', `/api/groups/${team.group.id}/profile-config/${encodeURIComponent(CHARGE)}`, {
      apiKey: o.apiKey, body: { grantors: [o.id], approvers: [a.id], approvals: 1, caps: { amount_max: { value: 100, kind: 'approval' } } },
    });
    expect(cfg.status, show(cfg)).toBeLessThan(300);
    owner = await enrol(o);
    approver = await enrol(a);

    // The mandate: granted on the owner's device first, then issued.
    const bounds = { profile: CHARGE, amount_max: 500, amount_daily_max: 5000, amount_monthly_max: 50_000, transaction_count_daily_max: 50 };
    const request = {
      profile_id: CHARGE, profile_hash: profileHashFor(CHARGE, PROFILES_DIR),
      bounds_hash: computeBoundsHash(bounds, ['profile', 'amount_max', 'amount_daily_max', 'amount_monthly_max', 'transaction_count_daily_max']),
      scope_hash: computeScopeHash({ currency: 'EUR', action_type: 'charge' }, ['currency', 'action_type']),
      execution_context_hash: computeExecutionContextHash(loadProfile(CHARGE, PROFILES_DIR) as { executionContextSchema?: unknown }),
      gate_content_hashes: hashGateContent({ intent: 'Approval evidence e2e.' }),
      mandate_owners: [{ did: owner.root.did }],
      commitment_mode: 'review_above_cap', above_cap_caps: { amount_max: 100 }, above_cap_approvers: [approver.root.did], above_cap_approvals: 1,
      expires_at: now() + 86_400,
    };
    const mandateId = newMandateId();
    const authorization = mintAuthorizationId();
    const grant = await as('POST', `/api/mandates/${encodeURIComponent(mandateId)}/grants`, {
      token: owner.token,
      body: await signedGrant({
        dev: owner.dev, ownerDid: owner.root.did, head: owner.head, mandateId, version: 1,
        members: grantMembersOf(
          { ...request, mandate_id: mandateId, version: '0.8', issuer: 'did:key:z', issued_at: now() } as unknown as MandatePayload,
          { authorizationId: authorization, groupId: team.group.id, replaces: null, chainDids: [owner.root.did, approver.root.did] },
        ),
      }),
    });
    expect(grant.status, show(grant)).toBe(201);
    const m = await as('POST', '/api/as/mandate', {
      token: owner.token,
      body: {
        ...request, bounds, group_id: team.group.id, domain: 'owner', did: owner.root.did, authorization_id: authorization,
        mandate_id: mandateId, mandate_version: 1, supported_versions: ['0.8', '0.7'],
      },
    });
    expect(m.status, show(m)).toBeLessThan(300);
    authorizationId = m.json.authorization_id;
    const signedMandate = decodeMandateBlob(m.json.blob);
    await verifyMandateSignature(signedMandate);
    mandate = signedMandate.payload;
    expect(mandate.version).toBe('0.8');
    expect(mandate.above_cap_approvers).toEqual([approver.root.did]);
  }, 300_000);

  afterAll(async () => {
    await db?.end().catch(() => undefined);
    await pm.killAll();
  }, 60_000);

  describe('an approval the approver\'s device did not sign over this content does not count', () => {
    let proposalId: string;
    beforeAll(async () => { proposalId = await propose(); });

    const cases: Array<[string, () => Promise<Res>, number, string]> = [
      ['no device signature, signed in with the API key', () => approve(proposalId, undefined, { apiKey: approver.apiKey }), 400, 'DEVICE_DECISION_REQUIRED'],
      ['no device signature, signed in on the device', () => approve(proposalId, undefined), 400, 'DEVICE_DECISION_REQUIRED'],
      ['signed over other content, then changed to this one', async () => {
        const d = await signed(proposalId, { proposal_content_hash: OTHER_CONTENT });
        return approve(proposalId, { decision: { ...d.decision, proposal_content_hash: fingerprint }, sig: d.sig });
      }, 403, 'BAD_SIGNATURE'],
      ['correctly signed, but over other content', async () => approve(proposalId, await signed(proposalId, { proposal_content_hash: OTHER_CONTENT })), 409, 'PROPOSAL_MISMATCH'],
      ['signed by the owner\'s device in the approver\'s name', async () => approve(proposalId, await signed(proposalId, {}, owner.dev)), 403, 'BAD_SIGNATURE'],
    ];
    it.each(cases)('%s → refused, nothing kept, still waiting, no ticket', async (_what, send, status, refusal) => {
      const r = await send();
      expect([r.status, code(r)], show(r)).toEqual([status, refusal]);
      expect(await decisionsOn(proposalId)).toEqual([]);
      const p = await as('GET', `/api/proposals/${proposalId}`, { token: owner.token });
      expect(p.json.proposal.status).toBe('pending');
      const t = await ticket(proposalId);
      expect(t.status, show(t)).toBeGreaterThanOrEqual(400);
      expect(t.json.ticket).toBeUndefined();
    });
  });

  describe('a real approval', () => {
    let proposalId: string;
    let sent: { decision: Decision; sig: string };
    let kept: Awaited<ReturnType<typeof decisionsOn>>[number];
    /** The approver's signing key, from the chain of the DID the mandate signs; never from the decision or the server's word. */
    let approverKey: string;

    beforeAll(async () => {
      proposalId = await propose();
      sent = await signed(proposalId);
      const ok = await approve(proposalId, sent);
      expect(ok.status, show(ok)).toBe(200);
      expect(ok.json.status).toBe('committed');
      const decisions = await decisionsOn(proposalId);
      expect(decisions).toHaveLength(1);
      kept = decisions[0];

      const [did] = mandate.above_cap_approvers as string[];
      const served = await as('GET', `/api/devices/chain?did=${encodeURIComponent(did)}`, { token: owner.token });
      expect(served.status, show(served)).toBe(200);
      const chain = await verifyChain({ expectedRootDid: did, entries: served.json.entries as ChainEntry[] } as Parameters<typeof verifyChain>[0]);
      const device = chain.devices[kept.decision.key_id];
      expect(device, 'the signing key is a device of the approver').toBeDefined();
      approverKey = device.sign_pub;
    });

    it('the owner reads the decision back exactly as the approver signed it', () => {
      expect(kept.user_id).toBe(approver.id);
      expect(kept.key_id).toBe(approver.dev.record.key_id);
      expect(kept.decision).toEqual(sent.decision);
      expect(kept.sig).toBe(sent.sig);
    });

    it('its signature verifies under the approver\'s device key, and it names this approver, proposal, mandate and content', () => {
      expect(signedBy(approverKey, kept.decision, kept.sig)).toBe(true);
      expect(kept.decision).toMatchObject({
        approver_did: mandate.above_cap_approvers![0], proposal_id: proposalId, mandate_id: mandate.mandate_id,
        action: TOOL, action_type: 'charge', decision: 'commit', proposal_content_hash: fingerprint,
      });
    });

    it('changed in any member, or under another key, it no longer verifies', () => {
      for (const member of Object.keys(kept.decision) as Array<keyof Decision>) {
        const v = kept.decision[member];
        const changed = { ...kept.decision, [member]: typeof v === 'number' ? v + 1 : `${v}x` } as Decision;
        expect(signedBy(approverKey, changed, kept.sig), member).toBe(false);
      }
      expect(signedBy(approverKey, { ...kept.decision, proposal_content_hash: OTHER_CONTENT }, kept.sig)).toBe(false);
      expect(signedBy(owner.dev.record.sign_pub, kept.decision, kept.sig)).toBe(false);
    });

    it('the ticket names the same proposal, mandate, action and content as the decision, and carries no approval signature itself', async () => {
      const r = await ticket(proposalId);
      expect(r.status, show(r)).toBeLessThan(300);
      const t = r.json.ticket;
      const trustedIssuers = [mandate.issuer];
      await verifyTicketSignature(t, { trustedIssuers });
      await expect(verifyTicketSignature({ ...t, proposalContentHash: OTHER_CONTENT }, { trustedIssuers })).rejects.toThrow();
      expect(t.version).toBe('0.8');
      expect(t.proposalId).toBe(kept.decision.proposal_id);
      expect(t.mandateId).toBe(kept.decision.mandate_id);
      expect(t.proposalContentHash).toBe(kept.decision.proposal_content_hash);
      expect(t.action).toBe(kept.decision.action);
      expect(t.actionType).toBe(kept.decision.action_type);
      // Known gap. The day the Authority Server puts the approver's signature into the ticket, this fails on purpose: then replace it
      // (and its twin in test/v08-wire.test.ts) by a check that verifies the signature.
      expect(t).not.toHaveProperty('approvalSignature');
      expect(t).not.toHaveProperty('approvalSignatures');
      // The decision outlives the ticket: the content is deleted with it, the evidence is not.
      expect(await decisionsOn(proposalId)).toEqual([kept]);
    });
  });
});

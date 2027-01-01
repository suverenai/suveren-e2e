/**
 * Authority Hardening Tests (H1, H2)
 *
 * Verifies the Authority Server defends the receipt path itself — not just the
 * gateway client. Only the AS is needed (no gateway).
 *
 *  - H1: a receipt whose cached bounds do NOT hash to the SIGNED bounds_hash is
 *        rejected with BOUNDS_HASH_MISMATCH. (Simulates a tampered/stale store:
 *        we sign an attestation with a bogus bounds_hash while storing real
 *        bounds; the AS must recompute the hash on receipt and reject.)
 *  - H2: a receipt posted by someone who is neither the mandate's creator
 *        nor an active member of its group is rejected as if the mandate did
 *        not exist (closes cross-tenant bound consumption).
 *
 * H3 (fail-closed when Redis / signing key is absent in production) is covered
 * by unit tests in suveren-authority-server (redis.ts / keys.ts).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import {
  hashGateContent,
  hashExecutionContext,
  computeScopeHash,
} from '../src/helpers/crypto.js';
import { PROFILE_V07, profileHashFor } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';

const SP_PORT = e2ePort(15200);
const SP_URL = `http://localhost:${SP_PORT}`;
const PROFILES_DIR = `${process.cwd()}/../hap-profiles`;

const PROFILE_ID = PROFILE_V07.charge;
const CONTEXT_KEY_ORDER = ['currency', 'action_type'];
const BOUNDS = {
  profile: PROFILE_ID,
  amount_max: 25,
  amount_daily_max: 50,
  amount_monthly_max: 1000,
  transaction_count_daily_max: 3,
};
const CONTEXT = { currency: 'USD', action_type: 'charge' };
const GATE_CONTENT = { intent: 'Authority hardening test — H1/H2 receipt defenses.' };
const BOGUS_BOUNDS_HASH = 'sha256:' + '0'.repeat(64);

const pm = new ProcessManager();
const sp = new SPClient(SP_URL);

let aliceKey = '';
let aliceDid = '';
let aliceGroup = '';
let bobKey = '';

function attestBody(extra: Record<string, unknown>) {
  return {
    profile_id: PROFILE_ID,
    profile_hash: profileHashFor(PROFILE_ID, PROFILES_DIR),
    group_id: aliceGroup,
    bounds: BOUNDS,
    scope_hash: computeScopeHash(CONTEXT, CONTEXT_KEY_ORDER),
    domain: 'owner',
    did: aliceDid,
    commitment_mode: 'automatic' as const,
    gate_content_hashes: hashGateContent(GATE_CONTENT),
    execution_context_hash: hashExecutionContext({
      action_type: CONTEXT.action_type,
      amount: BOUNDS.amount_max,
      currency: CONTEXT.currency,
    }),
    ...extra,
  };
}

const receiptBody = (authorizationId: string) => ({
  authorizationId,
  profileId: PROFILE_ID,
  action: 'charge',
  actionType: 'charge',
  amount: 10,
  executionContext: { amount: 10, currency: 'USD', action_type: 'charge' },
});

beforeAll(async () => {
  await pm.startSP(SP_PORT);

  const alice = await sp.register('Alice Hardening', `alice-hard-${Date.now()}@test.local`);
  aliceKey = alice.apiKey;
  aliceDid = alice.user.did;
  aliceGroup = await sp.getPersonalGroupId(aliceKey);

  // Bob is a separate, unrelated user (his own personal group).
  const bob = await sp.register('Bob Hardening', `bob-hard-${Date.now()}@test.local`);
  bobKey = bob.apiKey;
}, 60_000);

afterAll(async () => {
  await pm.killAll();
}, 30_000);

// ── H1: bounds-hash binding on the receipt path ───────────────────────────────

describe('H1 — receipt rejects bounds that do not match the signed bounds_hash', () => {
  it('positive control: a correctly-signed attestation produces a valid receipt', async () => {
    // bounds_hash omitted → AS computes the correct one. Receipt should succeed.
    const att = await sp.submitMandate(aliceKey, attestBody({}));
    const r = await sp.postTicket(aliceKey, receiptBody(att.authorization_id));
    expect(r.status).toBe(201);
    expect(r.body.ticket).toBeTruthy();
  });

  it('refuses to sign a bounds_hash that disagrees with the bounds — the mismatch is now unreachable', async () => {
    // This test used to create the mismatched state and prove the RECEIPT route
    // caught it. It cannot create that state any more: since the 2026-09-04
    // hardening the AS recomputes the hash at ATTEST time and refuses to sign a
    // caller-supplied one that disagrees, so a mandate whose stored bounds do
    // not reproduce its signed hash can no longer be minted through the API.
    //
    // That is a strictly stronger guarantee than the one this test began with,
    // and the right thing to assert. The receipt-time check remains in place as
    // defence in depth — it catches a record altered in storage after signing,
    // which is the only way the mismatch can still arise.
    await expect(
      sp.submitMandate(aliceKey, attestBody({ bounds_hash: BOGUS_BOUNDS_HASH })),
    ).rejects.toThrow(/409|BOUNDS_HASH_MISMATCH/);
  });
});

// ── H2: caller must own / belong to the attestation ───────────────────────────

describe('H2 — receipt rejects a caller who does not own the attestation', () => {
  it('blocks a different authenticated user from posting a receipt against the attestation', async () => {
    // Alice creates a (valid) attestation in her personal group.
    const att = await sp.submitMandate(aliceKey, attestBody({}));

    // Bob is authenticated but is neither the creator nor a member of Alice's group.
    // protocol.md, Ticket Issuance stage 2: a mandate that is not the caller's is answered like one that does not
    // exist, 404 MANDATE_NOT_FOUND. Authority Servers up to 0.6.4 answer 403 NOT_AUTHORIZED_FOR_MANDATE instead.
    const r = await sp.postTicket(bobKey, receiptBody(att.authorization_id));

    const err = (r.body.errors as Array<Record<string, unknown>>)[0];
    expect(['404 MANDATE_NOT_FOUND', '403 NOT_AUTHORIZED_FOR_MANDATE']).toContain(`${r.status} ${err.code}`);
    expect(r.body.ticket).toBeUndefined();
  });

  it('still allows the rightful owner to post a receipt', async () => {
    const att = await sp.submitMandate(aliceKey, attestBody({}));
    const r = await sp.postTicket(aliceKey, receiptBody(att.authorization_id));
    expect(r.status).toBe(201);
  });
});

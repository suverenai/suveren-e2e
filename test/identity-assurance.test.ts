/**
 * Identity Assurance (v0.6) — AS chain against a real Authority Server.
 *
 * Operator verifies an account (as_vouched) → an attestation created with
 * disclose_identity carries a SIGNED `subjects` block → the verified name renders
 * in the footer line, and tampering with the name breaks the attestation signature.
 * (Footer rendering itself is unit-covered in the gateway; this proves the AS end.)
 *
 * Verifying is an admin change: the administrator signs in with a passkey first (helpers/admin-passkey.ts); the API key
 * alone is refused. So this server runs with device keys on and its own address as the dashboard address.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { seedOperator } from '../src/helpers/gateway-stack.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { hashGateContent, hashExecutionContext, computeBoundsHash, computeScopeHash } from '../src/helpers/crypto.js';
import {
  decodeMandateBlob, encodeMandateBlob, deriveIdentityLine, verifyMandateSignature, encodeDidKey,
} from '@humanagencyp/hap-core';
import { PROFILE_V07, profileHashFor } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';
import { adminPasskeyEnv, adminVerify as adminVerifyAt } from '../src/helpers/admin-passkey.js';

const SP_PORT = e2ePort(17131);
const SP_URL = `http://localhost:${SP_PORT}`;
/** The server's administrator (ADMIN_USER_IDS): the seeded local-admin from source, create-admin's in image mode. */
let ADMIN_KEY = '';
const PROFILES_DIR = `${process.cwd()}/../hap-profiles`;

const PROFILE_ID = PROFILE_V07.publish;
const BOUNDS_KEY_ORDER = ['profile', 'post_daily_max', 'post_monthly_max'];
const BOUNDS = { profile: PROFILE_ID, post_daily_max: 10, post_monthly_max: 50 };
const CONTEXT_KEY_ORDER = ['allowed_platforms', 'content_type', 'audience'];
const CONTEXT = { allowed_platforms: 'linkedin', content_type: 'text', audience: 'public' };
const GATE = { intent: 'E2E identity assurance — bounded public publishing.' };

const pm = new ProcessManager();
const sp = new SPClient(SP_URL);
let agent: { id: string; did: string; apiKey: string };
let groupId: string;
let spPubkey: string;

beforeAll(async () => {
  await pm.startSP(SP_PORT, { env: adminPasskeyEnv(SP_URL) });
  ADMIN_KEY = seedOperator(SP_URL).apiKey;
  const r = await sp.register('Identity Agent', `id-${Date.now()}@test.local`);
  agent = { id: r.user.id, did: r.user.did, apiKey: r.apiKey };
  groupId = await sp.getPersonalGroupId(agent.apiKey);
  spPubkey = (await (await fetch(`${SP_URL}/api/as/pubkey`)).json()).publicKey;
}, 120_000);

afterAll(async () => { await pm.killAll(); }, 30_000);

function adminVerify(userId: string, name: string) {
  return adminVerifyAt(SP_URL, ADMIN_KEY, userId, name);
}

function attest(extra: Record<string, unknown> = {}) {
  return sp.submitMandate(agent.apiKey, {
    profile_id: PROFILE_ID,
    profile_hash: profileHashFor(PROFILE_ID, PROFILES_DIR),
    group_id: groupId,
    bounds: BOUNDS,
    bounds_hash: computeBoundsHash(BOUNDS, BOUNDS_KEY_ORDER),
    scope_hash: computeScopeHash(CONTEXT, CONTEXT_KEY_ORDER),
    domain: 'owner',
    did: agent.did,
    commitment_mode: 'automatic',
    gate_content_hashes: hashGateContent(GATE),
    execution_context_hash: hashExecutionContext({
      allowed_platforms: 'linkedin', content_type: 'text', audience: 'public',
      post_count_daily: 10, post_count_monthly: 50,
    }),
    ...extra,
  } as Parameters<typeof sp.submitMandate>[1]);
}

describe('Identity Assurance — operator verification → signed subject', () => {
  it('unverified account: no subjects even with disclose_identity', async () => {
    const r = await attest({ disclose_identity: true });
    expect(decodeMandateBlob(r.blob).payload.subjects).toBeUndefined();
  });

  it('rejects a non-admin caller of the verify endpoint', async () => {
    const res = await fetch(`${SP_URL}/api/admin/users/${agent.id}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': agent.apiKey },
      body: JSON.stringify({ name: 'x' }),
    });
    expect(res.status).toBe(403);
  });

  it('refuses the administrator\'s API key alone: verifying needs the passkey sign-in', async () => {
    const res = await fetch(`${SP_URL}/api/admin/users/${agent.id}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': ADMIN_KEY },
      body: JSON.stringify({ name: 'x' }),
    });
    expect(res.status).toBe(403);
    expect((await res.json()).code).toBe('ADMIN_SIGNIN_REQUIRED');
    const r = await attest({ disclose_identity: true });
    expect(decodeMandateBlob(r.blob).payload.subjects).toBeUndefined();
  });

  it('operator verifies the account (admin only, signed in with a passkey)', async () => {
    const res = await adminVerify(agent.id, 'Andreas Schadauer');
    expect(res.status).toBe(200);
    expect((await res.json()).identity).toMatchObject({
      verified_name: 'Andreas Schadauer', method: 'as_vouched', trust_root: 'as',
    });
  });

  it('verified + disclose: attestation carries a signed high/as_vouched subject', async () => {
    const r = await attest({ disclose_identity: true });
    const att = decodeMandateBlob(r.blob);
    expect(att.payload.subjects).toHaveLength(1);
    expect(att.payload.subjects![0]).toMatchObject({
      assurance: 'high', method: 'as_vouched', trust_root: 'as', disclose: { name: 'Andreas Schadauer' },
    });
    expect(deriveIdentityLine(att.payload.subjects![0], { operatorName: 'Suveren' }))
      .toBe("Sent by Andreas Schadauer's AI agent, verified by Suveren");
    // the subject is INSIDE the signed payload
    await expect(verifyMandateSignature(att, { trustedIssuers: [encodeDidKey(Buffer.from(spPubkey, 'hex'))] })).resolves.toBeUndefined();
  });

  it('verified but NOT disclosing: no subjects', async () => {
    const r = await attest({});
    expect(decodeMandateBlob(r.blob).payload.subjects).toBeUndefined();
  });

  it('tamper: swapping disclose.name breaks the attestation signature', async () => {
    const r = await attest({ disclose_identity: true });
    const att = decodeMandateBlob(r.blob);
    att.payload.subjects![0].disclose!.name = 'Mallory';
    const tampered = decodeMandateBlob(encodeMandateBlob(att));
    await expect(verifyMandateSignature(tampered, { trustedIssuers: [encodeDidKey(Buffer.from(spPubkey, 'hex'))] })).rejects.toThrow(/INVALID_SIGNATURE/);
  });
});

/**
 * Public receipt endpoint — GET /api/as/public-receipt/:id.
 *
 * The public, unauthenticated lookup that backs the /r/:id verify page (the
 * target of "Verified by Suveren" links). Pins the two guarantees against a
 * REAL signed receipt issued by a running AS:
 *   1. Redaction — only the whitelisted public fields are returned; no userId,
 *      groupId, cumulativeState, limits, executionContext, or signature.
 *   2. Signature is re-verified server-side (signatureValid:true for a genuine
 *      receipt); unknown ids 404.
 *
 * Only the AS is needed (no gateway) — a ticket is minted via postTicket, so
 * this runs without any OAuth integration.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { hashGateContent, hashExecutionContext, computeScopeHash } from '../src/helpers/crypto.js';
import { PROFILE_V07, profileHashFor } from '../src/helpers/profiles.js';
import { AS_IMAGE_MODE } from '../src/helpers/as-image.js';
import { e2ePort } from '../src/helpers/ports.js';

const SP_PORT = e2ePort(15410);
const SP_URL = `http://localhost:${SP_PORT}`;
const PROFILES_DIR = `${process.cwd()}/../hap-profiles`;
const PROFILE_ID = PROFILE_V07.charge;

const PUBLIC_FIELDS = [
  'id', 'profileId', 'actionType', 'action', 'timestamp', 'boundsHashShort', 'issuer', 'signatureValid',
  // v0.5 Content Provenance — null on receipts whose profile declares no content_binding.
  'contentHash', 'contentBinding',
  // v0.6 Identity Assurance — the disclosed verified identity; null when pseudonymous.
  'identity',
].sort();
const PRIVATE_FIELDS = ['userId', 'groupId', 'cumulativeState', 'limits', 'executionContext', 'path', 'signature'];

const pm = new ProcessManager();
const sp = new SPClient(SP_URL);

let did = '';
let groupId = '';
let receiptId = '';

async function getPublicReceipt(id: string) {
  const res = await fetch(`${SP_URL}/api/as/public-receipt/${id}`);
  return { status: res.status, raw: await res.text() };
}

beforeAll(async () => {
  await pm.startSP(SP_PORT);

  const user = await sp.register('Public Receipt', `public-receipt-${Date.now()}@test.local`);
  did = user.user.did;
  groupId = await sp.getPersonalGroupId(user.apiKey);

  const att = await sp.submitMandate(user.apiKey, {
    profile_id: PROFILE_ID,
    profile_hash: profileHashFor(PROFILE_ID, PROFILES_DIR),
    group_id: groupId,
    bounds: { profile: PROFILE_ID, amount_max: 100, amount_daily_max: 500, amount_monthly_max: 5000, transaction_count_daily_max: 20 },
    scope_hash: computeScopeHash({ currency: 'USD', action_type: 'charge' }, ['currency', 'action_type']),
    domain: 'owner',
    did,
    commitment_mode: 'automatic',
    gate_content_hashes: hashGateContent({ intent: 'Public receipt endpoint test.' }),
    execution_context_hash: hashExecutionContext({ action_type: 'charge', amount: 20, currency: 'USD' }),
  });

  const r = await sp.postTicket(user.apiKey, {
    authorizationId: att.authorization_id,
    profileId: PROFILE_ID,
    action: 'charge',
    actionType: 'charge',
    amount: 20,
    executionContext: { amount: 20, currency: 'USD', action_type: 'charge' },
  });
  expect(r.status).toBe(201);
  receiptId = (r.body.ticket as { id: string }).id;
  expect(receiptId).toBeTruthy();
}, 60_000);

afterAll(async () => {
  await pm.killAll();
}, 30_000);

describe('GET /api/as/public-receipt/:id', () => {
  // E2E_AS_MODE=image: skipped. It expects the hosted issuer name ('suveren.ai'); a self-hosted server signs as the
  // company it is configured with (SUVEREN_ISSUER_NAME), by design. test/self-hosted-image.test.ts checks that name.
  it.skipIf(AS_IMAGE_MODE)('returns a redacted, signature-verified projection for a real receipt', async () => {
    const { status, raw } = await getPublicReceipt(receiptId);
    expect(status).toBe(200);
    const view = JSON.parse(raw) as Record<string, unknown>;

    expect(Object.keys(view).sort()).toEqual(PUBLIC_FIELDS);
    expect(view.signatureValid).toBe(true);
    expect(view.issuer).toBe('suveren.ai');
    expect(view.profileId).toBe(PROFILE_ID);
    expect(typeof view.boundsHashShort).toBe('string');
    expect((view.boundsHashShort as string).length).toBeGreaterThan(0);
  });

  it('never leaks private fields or values', async () => {
    const { raw } = await getPublicReceipt(receiptId);
    const view = JSON.parse(raw) as Record<string, unknown>;
    for (const f of PRIVATE_FIELDS) expect(view[f]).toBeUndefined();
    // value-level: the response must not contain the user's did or group id
    expect(raw).not.toContain(did);
    expect(raw).not.toContain(groupId);
  });

  it('404s for an unknown receipt id', async () => {
    const { status } = await getPublicReceipt('does-not-exist-xyz');
    expect(status).toBe(404);
  });
});

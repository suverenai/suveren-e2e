/**
 * A profile can restrict the commitment modes its mandates are signed with
 * (`commitment_modes`, e.g. review only). The Authority Server is the place
 * that holds: signing an `automatic` mandate on a review-only profile is
 * refused by the AS itself — a direct API call, not a screen that hides a
 * button. Profiles without the field keep both modes.
 *
 * Uses throwaway fixture profiles served from a configured profile source (as
 * per-transaction-required-for.test.ts does), so no published profile has to
 * change for the test. No gateway needed: the subject is the AS's refusal.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { randomUUID } from 'node:crypto';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { hashGateContent, hashExecutionContext, computeBoundsHash, computeScopeHash, computeProfileHash } from '../src/helpers/crypto.js';
import { e2ePort } from '../src/helpers/ports.js';
import { PROFILES_DIR } from '../src/helpers/gateway-stack.js';
import { localProfilesForAs, profilesDirWithFixtures } from '../src/helpers/local-profiles.js';

const SP_PORT = e2ePort(18300);
const SP_URL = `http://localhost:${SP_PORT}`;
const BOUNDS_KEY_ORDER = ['profile', 'write_daily_max'];
const GATE_CONTENT = { intent: 'E2E fixture: commitment_modes coverage.' };

function testProfile(id: string, commitment_modes?: string[]) {
  return {
    id,
    name: 'E2E commitment_modes fixture',
    version: '1.0',
    description: 'Throwaway fixture profile for commitment_modes coverage. Not a published hap-profiles profile.',
    ...(commitment_modes ? { commitment_modes } : {}),
    boundsSchema: {
      actionTypes: ['write'],
      keyOrder: BOUNDS_KEY_ORDER,
      fields: {
        profile: { type: 'string', required: true },
        write_daily_max: {
          type: 'number', required: true, displayName: 'Writes per day', description: 'Test fixture.',
          unit: 'count', boundType: { kind: 'cumulative_count', window: 'daily' }, appliesTo: ['write'],
        },
      },
    },
    scopeSchema: { keyOrder: [], fields: {} },
    executionContextSchema: {
      fields: {
        action_type: { source: 'declared', description: 'write', required: true, constraint: { type: 'string', enforceable: ['enum'] } },
      },
    },
    requiredGates: ['intent'],
    ttl: { default: 3600, max: 86400 },
  };
}

const pm = new ProcessManager();
const sp = new SPClient(SP_URL);
let apiKey: string;
let did: string;
let groupId: string;

function attest(profileId: string, commitment_mode: string, profileDoc?: Record<string, unknown>) {
  const bounds = { profile: profileId, write_daily_max: 5 };
  return sp.submitMandateRaw(apiKey, {
    authorization_id: `authz_${randomUUID()}`,
    profile_id: profileId,
    ...(profileDoc ? { profile_hash: computeProfileHash({ ...profileDoc, id: profileId }) } : {}),
    group_id: groupId, bounds,
    bounds_hash: computeBoundsHash(bounds, BOUNDS_KEY_ORDER),
    scope_hash: computeScopeHash({}, []),
    domain: 'owner', did, commitment_mode,
    gate_content_hashes: hashGateContent(GATE_CONTENT),
    execution_context_hash: hashExecutionContext({ profile: profileId, commitment_mode }),
  });
}

describe('profile commitment_modes (real AS)', () => {
  let reviewOnly: string;
  let unrestricted: string;
  let reviewOnlyDoc: Record<string, unknown>;
  let unrestrictedDoc: Record<string, unknown>;

  beforeAll(async () => {
    reviewOnly = 'e2e.test/fixtures/review-only-fixture@1.0';
    unrestricted = 'e2e.test/fixtures/unrestricted-fixture@1.0';
    reviewOnlyDoc = testProfile(reviewOnly, ['review']);
    unrestrictedDoc = testProfile(unrestricted);
    const asProfiles = localProfilesForAs(profilesDirWithFixtures(PROFILES_DIR, [reviewOnlyDoc, unrestrictedDoc]));
    await pm.startSP(SP_PORT, { cwd: asProfiles.cwd, env: asProfiles.env });
    const user = await sp.register('Commitment modes E2E', `commitment-modes-${Date.now()}@test.local`);
    apiKey = user.apiKey;
    did = user.user.did;
    groupId = await sp.getPersonalGroupId(apiKey);
  }, 300_000);

  afterAll(async () => {
    await pm.killAll();
  }, 30_000);

  it('the AS serves the declaration with the profile', async () => {
    const res = await fetch(`${SP_URL}/api/profiles/${encodeURIComponent(reviewOnly)}`);
    expect((await res.json()).commitment_modes).toEqual(['review']);
  });

  it('review-only profile: an automatic mandate is refused by the AS, nothing signed', async () => {
    const r = await attest(reviewOnly, 'automatic', reviewOnlyDoc);
    expect(r.status).toBe(422);
    const err = (r.body.errors as Array<Record<string, unknown>>)[0];
    // v0.8: the canonical code (protocol.md → Error Codes); the lowercase pre-0.8 spelling is retired.
    expect(err.code).toBe('COMMITMENT_MODE_NOT_ALLOWED');
    expect(err.allowed).toEqual(['review']);
    expect(r.body.blob).toBeUndefined();
  });

  it('review-only profile: a review mandate is signed', async () => {
    const r = await attest(reviewOnly, 'review', reviewOnlyDoc);
    expect(r.status, JSON.stringify(r.body)).toBe(201);
  });

  it('a profile without the field: both modes are signed, as before', async () => {
    expect((await attest(unrestricted, 'automatic', unrestrictedDoc)).status).toBe(201);
    expect((await attest(unrestricted, 'review', unrestrictedDoc)).status).toBe(201);
  });
});

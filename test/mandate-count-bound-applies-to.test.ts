/**
 * No new mandate under a profile version whose count bounds do not all
 * declare `appliesTo` — against the real Authority Server and the real
 * hap-profiles versions it serves.
 *
 * Why it matters: when a count bound has no `appliesTo`, the Authority Server
 * still picks the action type it counts from the field's name, so that
 * mandates issued before the rule keep working. A NEW mandate must never land
 * on that path; the Authority Server refuses it with PROFILE_INVALID (422).
 * This pins that refusal for every such version in the profiles the AS is
 * started with, and pins that a mandate under a current profile is still
 * issued unchanged.
 *
 * Generic: the affected versions are found from each profile's own
 * boundsSchema, never from a profile or field name in this file.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { ROOT } from '../src/helpers/gateway-stack.js';
import { PROFILE_V07, loadProfile, profileHashFor } from '../src/helpers/profiles.js';
import { computeBoundsHash, computeScopeHash, hashGateContent, hashExecutionContext } from '../src/helpers/crypto.js';
import { e2ePort } from '../src/helpers/ports.js';

const PROFILES_DIR = join(ROOT, 'hap-profiles');

interface BoundField { boundType?: { kind?: string }; appliesTo?: unknown }

/** The count bounds of a profile that do not name the action types they count. */
function countBoundsWithoutAppliesTo(profile: Record<string, unknown>): string[] {
  const fields = ((profile.boundsSchema as { fields?: Record<string, BoundField> } | undefined)?.fields) ?? {};
  return Object.entries(fields)
    .filter(([, f]) => f.boundType?.kind === 'cumulative_count')
    .filter(([, f]) => !Array.isArray(f.appliesTo) || f.appliesTo.length === 0)
    .map(([name]) => name);
}

const index = JSON.parse(readFileSync(join(PROFILES_DIR, 'index.json'), 'utf8')) as { profiles: Record<string, string> };
const affected = Object.keys(index.profiles)
  .map((id) => ({ id, missing: countBoundsWithoutAppliesTo(loadProfile(id, PROFILES_DIR)) }))
  .filter((p) => p.missing.length > 0);

describe('A mandate under a profile version with an unscoped count bound is refused', () => {
  const pm = new ProcessManager();
  let sp: SPClient;
  let apiKey: string;
  let did: string;
  let groupId: string;
  const PORT = e2ePort(18914);

  beforeAll(async () => {
    await pm.startSP(PORT);
    sp = new SPClient(`http://localhost:${PORT}`);
    const user = await sp.register('Count Bound Scope', `count-bound-scope-${Date.now()}@test.local`);
    apiKey = user.apiKey;
    did = user.user.did;
    groupId = await sp.getPersonalGroupId(apiKey);
  }, 60_000);

  afterAll(async () => { await pm.killAll(); });

  function mandateBody(profileId: string, bounds: Record<string, unknown>, keyOrder: string[]) {
    return {
      authorization_id: `authz_${randomUUID()}`,
      profile_id: profileId,
      profile_hash: profileHashFor(profileId, PROFILES_DIR),
      group_id: groupId,
      bounds,
      bounds_hash: computeBoundsHash(bounds, keyOrder),
      scope_hash: computeScopeHash({}, []),
      domain: 'owner',
      did,
      commitment_mode: 'automatic' as const,
      gate_content_hashes: hashGateContent({ intent: 'count bound scope e2e' }),
      execution_context_hash: hashExecutionContext({ profile: profileId, domain: 'owner' }),
    };
  }

  it('the profiles under test still contain such versions (otherwise this suite proves nothing)', () => {
    expect(affected.length).toBeGreaterThan(0);
  });

  it('every such version answers 422 PROFILE_INVALID naming the unscoped bound, and issues nothing', async () => {
    for (const { id, missing } of affected) {
      const bounds: Record<string, unknown> = { profile: id };
      for (const field of missing) bounds[field] = 5;
      const r = await sp.submitMandateRaw(apiKey, mandateBody(id, bounds, Object.keys(bounds)));
      expect(r.status, `${id} must be refused`).toBe(422);
      expect(r.body.approved, id).toBe(false);
      const [err] = r.body.errors as Array<{ code: string; message: string; errors?: Array<{ field?: string }> }>;
      expect(err.code, id).toBe('PROFILE_INVALID');
      const fields = (err.errors ?? []).map((e) => e.field);
      for (const field of missing) expect(fields, `${id}: ${field}`).toContain(field);
    }
  });

  it('hosted twin: a mandate under the current records profile is issued as before', async () => {
    const profile = PROFILE_V07.records;
    expect(countBoundsWithoutAppliesTo(loadProfile(profile, PROFILES_DIR))).toEqual([]);
    const bounds = { profile, read_access: 'unlimited', write_daily_max: 5, delete_access: 'none', archive_access: 'none' };
    const keyOrder = ['profile', 'read_access', 'write_daily_max', 'delete_access', 'archive_access'];
    const r = await sp.submitMandateRaw(apiKey, mandateBody(profile, bounds, keyOrder));
    expect(r.status).toBe(201);
    expect(r.body.bounds_hash).toBe(computeBoundsHash(bounds, keyOrder));
    expect(typeof r.body.authorization_id).toBe('string');
  });
});

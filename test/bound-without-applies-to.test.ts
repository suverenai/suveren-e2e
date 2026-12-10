/**
 * A count bound without `appliesTo` is enforced for every action type — never
 * skipped because of its name (protocol.md → Bounds Schema, rules 3 and 7;
 * deviation rule D2).
 *
 * The Authority Server used to guess a count bound's action type from its field
 * name when the profile declared no `appliesTo` (`write_daily_max` → `write`) and
 * skipped the bound when the guess did not match. calendar@0.4's
 * `booking_daily_max` enforced nothing for `write` that way. The AS no longer
 * signs a new mandate under such a profile (hap-core `validateProfile`,
 * PROFILE_INVALID), so the only way to reach the rule is a mandate it signed
 * before it refused them. This suite builds exactly that:
 *
 *   1. A made-up profile, version A, declares `booking_daily_max` with
 *      `appliesTo` and is served to a real Authority Server. A mandate is
 *      granted under it through the real mandate route (limit 1 per day).
 *   2. Version B is the same profile without `appliesTo` on that bound — the
 *      shape of the old profile versions. Its bytes are stored as a profile
 *      snapshot, and the mandate is re-signed with the Authority Server's own
 *      key (the suite pins the key) to name B's `profile_hash`. That is the
 *      state of a mandate signed under an old profile version: the ticket route
 *      reads the bound definitions from the bytes the mandate names.
 *   3. Tickets are requested through the real ticket route. The bound is named
 *      after no action type ("booking"), so the old rule skipped it for both
 *      `write` and `remove`: the second call of each was issued. Now the
 *      second call of each is refused with CUMULATIVE_LIMIT_EXCEEDED.
 *
 * A per-transaction bound that requires its value for both action types keeps
 * them governed under either rule, so the only difference is the count bound.
 * Each action type is tested under its own account, so the result does not
 * depend on how calls of different action types are added up.
 *
 * Needs SUVEREN_DB_URL (Postgres), like every suite that starts the AS.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from 'pg';
import { decodeMandateBlob, encodeMandateBlob, signMandate, type MandatePayload } from '@humanagencyp/hap-core';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient, mintAuthorizationId } from '../src/helpers/sp-client.js';
import { hashGateContent, computeScopeHash, computeProfileHash, computeExecutionContextHash } from '../src/helpers/crypto.js';
import { localProfilesForAs } from '../src/helpers/local-profiles.js';
import { ed25519Keypair, asKeyEnv } from '../src/helpers/gateway-stack.js';
import { e2ePort } from '../src/helpers/ports.js';

const SP_PORT = e2ePort(15330);
const SP_URL = `http://localhost:${SP_PORT}`;

const ID_A = 'e2e.test/fixtures/bound-without-applies-to@0.1';
const ID_B = 'e2e.test/fixtures/bound-without-applies-to-old@0.1';

/** Version A: valid today. `booking_daily_max` names both action types. */
function profile(id: string, withAppliesTo: boolean): Record<string, unknown> {
  return {
    id,
    name: 'Bound without appliesTo (e2e fixture)',
    version: '0.1',
    description: 'A count bound named after no action type, with and without appliesTo.',
    boundsSchema: {
      actionTypes: ['write', 'remove'],
      keyOrder: ['profile', 'booking_daily_max', 'size_max'],
      fields: {
        profile: { type: 'string', required: true },
        booking_daily_max: {
          type: 'number', required: true, displayName: 'Daily limit', unit: 'count',
          boundType: { kind: 'cumulative_count', window: 'daily' },
          ...(withAppliesTo ? { appliesTo: ['write', 'remove'] } : {}),
        },
        size_max: {
          type: 'number', required: true, displayName: 'Max size',
          boundType: { kind: 'per_transaction', of: 'size', requiredFor: ['write', 'remove'] },
        },
      },
    },
    scopeSchema: { keyOrder: [], fields: {} },
    executionContextSchema: {
      fields: {
        size: { source: 'declared', description: 'Size of the change', required: true, constraint: { type: 'number', enforceable: ['max'] } },
      },
    },
    requiredGates: ['bounds', 'intent', 'commitment', 'mandate_owner'],
    ttl: { default: 86400, max: 86400 },
    retention_minimum: 86400,
  };
}

const PROFILE_A = profile(ID_A, true);
/** Version B: the same bytes as A apart from the missing appliesTo — the shape of an old profile version. */
const PROFILE_B = { ...profile(ID_B, false), id: ID_A };
/** B served under its own id, to show a NEW mandate cannot be granted under it. */
const PROFILE_B_SERVED = profile(ID_B, false);

const pm = new ProcessManager();
const sp = new SPClient(SP_URL);
const kp = ed25519Keypair();
let db: Client;

function writeProfilesDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'hap-e2e-no-applies-to-'));
  mkdirSync(join(dir, 'fixture'));
  writeFileSync(join(dir, 'fixture', 'a.profile.json'), JSON.stringify(PROFILE_A, null, 2));
  writeFileSync(join(dir, 'fixture', 'b.profile.json'), JSON.stringify(PROFILE_B_SERVED, null, 2));
  writeFileSync(join(dir, 'index.json'), JSON.stringify({
    repository: 'e2e-fixture',
    profiles: { [ID_A]: 'fixture/a.profile.json', [ID_B]: 'fixture/b.profile.json' },
  }, null, 2));
  return dir;
}

function mandateBody(account: { did: string }, groupId: string, profileId: string, parsed: Record<string, unknown>) {
  return {
    authorization_id: mintAuthorizationId(),
    profile_id: profileId,
    profile_hash: computeProfileHash(parsed),
    group_id: groupId,
    bounds: { profile: profileId, booking_daily_max: 1, size_max: 10 },
    scope_hash: computeScopeHash({}, []),
    domain: 'owner',
    did: account.did,
    commitment_mode: 'automatic',
    gate_content_hashes: hashGateContent({ intent: 'E2E: a count bound without appliesTo is enforced.' }),
    execution_context_hash: computeExecutionContextHash(parsed as { executionContextSchema?: unknown }),
    supported_versions: ['0.8', '0.7'],
  };
}

/**
 * A fresh account with a mandate under A (limit 1 per day), then turned into a
 * mandate under B: B's bytes stored as a snapshot, the mandate re-signed by the
 * Authority Server's key with B's profile_hash. Returns what a ticket request needs.
 */
async function oldMandate(label: string): Promise<{ apiKey: string; authorizationId: string }> {
  const reg = await sp.register(`No appliesTo ${label}`, `no-applies-to-${label}-${Date.now()}@test.local`);
  const groupId = await sp.getPersonalGroupId(reg.apiKey);
  const r = await sp.submitMandateRaw(reg.apiKey, mandateBody(reg.user, groupId, ID_A, PROFILE_A));
  expect(r.status, JSON.stringify(r.body)).toBe(201);
  const authorizationId = r.body.authorization_id as string;

  const hashB = computeProfileHash(PROFILE_B);
  await db.query(
    `insert into profile_snapshots (profile_hash, profile_id, profile, created_at) values ($1, $2, $3, $4) on conflict (profile_hash) do nothing`,
    [hashB, ID_A, JSON.stringify(PROFILE_B), Math.floor(Date.now() / 1000)],
  );
  const { rows } = await db.query<{ domain: string; blob: string }>(
    `select domain, blob from authorization_attestations where authorization_id = $1`, [authorizationId],
  );
  expect(rows.length).toBeGreaterThan(0);
  for (const row of rows) {
    const signed = decodeMandateBlob(row.blob);
    expect(signed.payload.profile_hash).toBe(computeProfileHash(PROFILE_A));
    const payload: MandatePayload = { ...signed.payload, profile_hash: hashB };
    const resigned = await signMandate(payload, Buffer.from(kp.privateKeyHex, 'hex'), signed.header.kid ? { kid: signed.header.kid } : undefined);
    await db.query(
      `update authorization_attestations set blob = $1 where authorization_id = $2 and domain = $3`,
      [encodeMandateBlob(resigned), authorizationId, row.domain],
    );
  }
  return { apiKey: reg.apiKey, authorizationId };
}

function ticket(m: { apiKey: string; authorizationId: string }, actionType: string) {
  return sp.postTicket(m.apiKey, {
    authorizationId: m.authorizationId,
    profileId: ID_A,
    action: `fixture_${actionType}`,
    actionType,
    executionContext: { size: 1 },
  });
}

beforeAll(async () => {
  const dbUrl = process.env.SUVEREN_DB_URL;
  if (!dbUrl) throw new Error('SUVEREN_DB_URL is required: this suite stores a profile snapshot in the Authority Server\'s database.');
  const local = localProfilesForAs(writeProfilesDir());
  await pm.startSP(SP_PORT, { cwd: local.cwd, env: { ...local.env, ...asKeyEnv(kp) } });
  db = new Client({ connectionString: pm.asDatabaseUrl()! });
  await db.connect();
}, 120_000);

afterAll(async () => {
  await db?.end().catch(() => {});
  await pm.killAll();
}, 30_000);

describe('a count bound without appliesTo (old profile versions)', () => {
  it('a new mandate under such a profile is refused (PROFILE_INVALID)', async () => {
    const reg = await sp.register('No appliesTo new', `no-applies-to-new-${Date.now()}@test.local`);
    const groupId = await sp.getPersonalGroupId(reg.apiKey);
    const r = await sp.submitMandateRaw(reg.apiKey, mandateBody(reg.user, groupId, ID_B, PROFILE_B_SERVED));
    expect(r.status, JSON.stringify(r.body)).toBe(422);
    expect(JSON.stringify(r.body)).toContain('PROFILE_INVALID');
  });

  for (const actionType of ['write', 'remove']) {
    it(`an older mandate under it: the limit of 1 per day stops the second "${actionType}"`, async () => {
      const m = await oldMandate(actionType);

      const first = await ticket(m, actionType);
      expect(first.status, JSON.stringify(first.body)).toBe(201);

      const second = await ticket(m, actionType);
      expect(second.status, JSON.stringify(second.body)).toBe(403);
      const text = JSON.stringify(second.body);
      expect(text).toContain('CUMULATIVE_LIMIT_EXCEEDED');
      expect(text).toContain('booking_daily_max');
    }, 60_000);
  }
});

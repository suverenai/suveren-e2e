/**
 * Gateway 0.52.0, Batch A at the Authority Server — real AS, local profiles, no gateway needed.
 *
 *  - calendar@0.7 has its own daily delete limit: deletes within it get a ticket, the next one is refused,
 *    a limit of 0 refuses every delete, and a delete under a calendar@0.6 mandate (no delete limit) is refused
 *    for any caller (C0; also in security-batch-c.test.ts).
 *  - email@0.12 makes `send_daily_max` required: a mandate without it cannot be created.
 *
 * Needs hap-profiles with calendar@0.7 and email@0.12 (the `sec/limits` branch until it is merged):
 * point HAP_E2E_PROFILES_DIR at it. Skipped, loudly, when the checkout lacks them, and FAILED when CI or
 * E2E_REQUIRE_NEW_PROFILES=1 is set (src/helpers/new-profiles.ts).
 *
 * NOT RUN when written: the full suite was held back for the central run.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient, mintAuthorizationId } from '../src/helpers/sp-client.js';
import { PROFILES_DIR } from '../src/helpers/gateway-stack.js';
import { hashGateContent, computeScopeHash } from '../src/helpers/crypto.js';
import { PROFILE_V07, PROFILE_0520, profileHashFor, executionContextHashFor } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';
import { newProfilesAvailable } from '../src/helpers/new-profiles.js';

const SP_PORT = e2ePort(15262);
const SP_URL = `http://localhost:${SP_PORT}`;

const available = newProfilesAvailable('security-limits-as');

const CAL07 = PROFILE_0520.calendar;
const CAL06 = PROFILE_V07.calendar;
const EMAIL12 = PROFILE_0520.email;
const CALENDAR_SCOPE_KEYS = ['allowed_calendars', 'allowed_attendees', 'allowed_domains'];
const EMAIL_SCOPE_KEYS = ['allowed_recipients', 'allowed_domains', 'allowed_attachment_sources'];

const pm = new ProcessManager();
const sp = new SPClient(SP_URL);
let key = '';
let did = '';
let group = '';

const body = (profileId: string, bounds: Record<string, unknown>, scopeKeys: string[], scope: Record<string, unknown>) => ({
  // submitMandateRaw sends exactly this: without an id the AS answers MALFORMED_MANDATE before it looks at the limits.
  authorization_id: mintAuthorizationId(),
  profile_id: profileId,
  profile_hash: profileHashFor(profileId, PROFILES_DIR),
  group_id: group,
  bounds,
  scope_hash: computeScopeHash(scope, scopeKeys),
  domain: 'owner',
  did,
  commitment_mode: 'automatic' as const,
  gate_content_hashes: hashGateContent({ intent: 'Security limits e2e.' }),
  execution_context_hash: executionContextHashFor(profileId, PROFILES_DIR),
});

const deleteTicket = (authorizationId: string, profileId: string) => sp.postTicket(key, {
  authorizationId, profileId, action: 'calendar__delete_event', actionType: 'delete',
  executionContext: { duration: 0, lookahead: 0 },
});

beforeAll(async () => {
  if (!available) return;
  await pm.startSP(SP_PORT);
  const u = await sp.register('Limits E2E', `limits-${Date.now()}@test.local`);
  key = u.apiKey; did = u.user.did;
  group = await sp.getPersonalGroupId(key);
}, 90_000);
afterAll(async () => { await pm.killAll(); }, 30_000);

describe.skipIf(!available)('calendar@0.7: deletes have a daily limit of their own', () => {
  const bounds = (deleteMax: number) => ({ profile: CAL07, booking_daily_max: 5, delete_daily_max: deleteMax, booking_duration_max: 60, lookahead_days_max: 30 });

  it('deletes within delete_daily_max get a ticket; the one above it is refused', async () => {
    const att = await sp.submitMandate(key, body(CAL07, bounds(2), CALENDAR_SCOPE_KEYS, {}));
    expect((await deleteTicket(att.authorization_id, CAL07)).status).toBe(201);
    expect((await deleteTicket(att.authorization_id, CAL07)).status).toBe(201);
    const third = await deleteTicket(att.authorization_id, CAL07);
    expect(third.status, JSON.stringify(third.body)).toBe(403);
    expect((third.body.errors as Array<{ code: string }>)[0].code).toBe('CUMULATIVE_LIMIT_EXCEEDED');
  });

  it('a limit of 0 refuses every delete', async () => {
    const att = await sp.submitMandate(key, body(CAL07, bounds(0), CALENDAR_SCOPE_KEYS, {}));
    const r = await deleteTicket(att.authorization_id, CAL07);
    expect(r.status, JSON.stringify(r.body)).toBe(403);
  });

  it('a mandate without delete_daily_max cannot be created on 0.7 (the limit is required)', async () => {
    const { delete_daily_max: _omit, ...without } = bounds(1);
    const r = await sp.submitMandateRaw(key, body(CAL07, without, CALENDAR_SCOPE_KEYS, {}));
    expect(r.status, JSON.stringify(r.body)).toBeGreaterThanOrEqual(400);
    expect(JSON.stringify(r.body)).toContain('delete_daily_max');
  });

  it('a delete under a calendar@0.6 mandate gets no ticket from the Authority Server, even when sent directly (C0)', async () => {
    const att = await sp.submitMandate(key, body(CAL06, { profile: CAL06, booking_daily_max: 5, booking_duration_max: 60, lookahead_days_max: 30 }, CALENDAR_SCOPE_KEYS, {}));
    const r = await deleteTicket(att.authorization_id, CAL06);
    expect(r.status, JSON.stringify(r.body)).toBe(403);
    expect((r.body.errors as Array<{ code: string }>)[0].code).toBe('BOUND_EXCEEDED');
  });
});

describe.skipIf(!available)('email@0.12: the daily send limit is required', () => {
  const full = { profile: EMAIL12, read_access: 'unlimited', recipient_max: 1, send_daily_max: 20, read_max_age_days: 30, setup_daily_max: 0 };
  const scope = { allowed_domains: 'example.com' };

  it('a mandate without send_daily_max cannot be created; the same mandate with it can', async () => {
    const { send_daily_max: _omit, ...without } = full;
    const refused = await sp.submitMandateRaw(key, body(EMAIL12, without, EMAIL_SCOPE_KEYS, scope));
    expect(refused.status, JSON.stringify(refused.body)).toBeGreaterThanOrEqual(400);
    expect(JSON.stringify(refused.body)).toContain('send_daily_max');
    const ok = await sp.submitMandateRaw(key, body(EMAIL12, full, EMAIL_SCOPE_KEYS, scope));
    expect(ok.status, JSON.stringify(ok.body)).toBeLessThan(300);
  });
});

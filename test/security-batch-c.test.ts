/**
 * Security plan, Batch C (Authority Server) — API-level e2e against the real AS (no gateway needed).
 *
 * One named test per item the real AS can show without a team or a device:
 *  - C0  an action type no bound governs (a delete under `calendar@0.6`) is refused for every caller;
 *  - C2  a ticket request naming another profile id than the mandate is refused;
 *  - C4  /api/tickets/:id answers an unrelated account as it answers an unknown id;
 *  - C8  a negative or non-numeric amount is refused, on a v0.8 and on a v0.7 mandate.
 *
 * C1, C3, C5, C6, C7 and C10 need a team, device keys or a changing published file; they are covered through the
 * real route handlers and Postgres in suveren-authority-server (`security-batch-c*.test.ts`). They are NOT covered here.
 *
 * NOT RUN when written: the full suite was held back for the central run. Run this file alone first.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { hashGateContent, computeScopeHash } from '../src/helpers/crypto.js';
import { GATEWAY_SUPPORTED_VERSIONS, V07_ONLY, mandateVersionOf } from '../src/helpers/hap-version.js';
import { PROFILE_V07, profileHashFor, executionContextHashFor } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';

const SP_PORT = e2ePort(15260);
const SP_URL = `http://localhost:${SP_PORT}`;
const PROFILES_DIR = `${process.cwd()}/../hap-profiles`;

const CALENDAR = PROFILE_V07.calendar;
const CALENDAR_SCOPE_KEYS = ['allowed_calendars', 'allowed_attendees', 'allowed_domains'];
const CALENDAR_BOUNDS = { profile: CALENDAR, booking_daily_max: 5, booking_duration_max: 60, lookahead_days_max: 30 };

const CHARGE = PROFILE_V07.charge;
const CHARGE_BOUNDS = { profile: CHARGE, amount_max: 25, amount_daily_max: 50, amount_monthly_max: 1000, transaction_count_daily_max: 3 };

const pm = new ProcessManager();
const sp = new SPClient(SP_URL);
let aliceKey = '';
let aliceDid = '';
let aliceGroup = '';
let bobKey = '';

const mandateBody = (profileId: string, bounds: Record<string, unknown>, scopeKeys: string[], scope: Record<string, unknown>) => ({
  profile_id: profileId,
  profile_hash: profileHashFor(profileId, PROFILES_DIR),
  group_id: aliceGroup,
  bounds,
  scope_hash: computeScopeHash(scope, scopeKeys),
  domain: 'owner',
  did: aliceDid,
  commitment_mode: 'automatic' as const,
  gate_content_hashes: hashGateContent({ intent: 'Security batch C e2e.' }),
  execution_context_hash: executionContextHashFor(profileId, PROFILES_DIR),
});

beforeAll(async () => {
  await pm.startSP(SP_PORT);
  const alice = await sp.register('Alice SecC', `alice-secc-${Date.now()}@test.local`);
  aliceKey = alice.apiKey;
  aliceDid = alice.user.did;
  aliceGroup = await sp.getPersonalGroupId(aliceKey);
  const bob = await sp.register('Bob SecC', `bob-secc-${Date.now()}@test.local`);
  bobKey = bob.apiKey;
}, 60_000);

afterAll(async () => {
  await pm.killAll();
}, 30_000);

describe('C0 — an action type no bound governs is refused at the server', () => {
  it('C0: a delete under calendar@0.6 gets no ticket; a booking does', async () => {
    const att = await sp.submitMandate(aliceKey, mandateBody(CALENDAR, CALENDAR_BOUNDS, CALENDAR_SCOPE_KEYS, {}));
    const del = await sp.postTicket(aliceKey, {
      authorizationId: att.authorization_id, profileId: CALENDAR, action: 'calendar__delete_event', actionType: 'delete',
      executionContext: { duration: 0, lookahead: 0 },
    });
    expect(del.status).toBe(403);
    expect((del.body.errors as Array<{ code: string }>)[0].code).toBe('BOUND_EXCEEDED');
    const book = await sp.postTicket(aliceKey, {
      authorizationId: att.authorization_id, profileId: CALENDAR, action: 'calendar__create_event', actionType: 'booking',
      executionContext: { duration: 30, lookahead: 1 },
    });
    expect(book.status).toBe(201);
  });
});

describe('C2 — the profile is the one the mandate names', () => {
  it('C2: a ticket request naming another profile id than the mandate is refused', async () => {
    const att = await sp.submitMandate(aliceKey, mandateBody(CALENDAR, CALENDAR_BOUNDS, CALENDAR_SCOPE_KEYS, {}));
    const r = await sp.postTicket(aliceKey, {
      authorizationId: att.authorization_id, profileId: CHARGE, action: 'calendar__create_event', actionType: 'booking',
      executionContext: { duration: 30, lookahead: 1 },
    });
    expect(r.status).toBe(400);
    expect((r.body.errors as Array<{ code: string }>)[0].code).toBe('MALFORMED_TICKET_REQUEST');
  });
});

describe('C4 — /api/tickets/:id is scoped', () => {
  it('C4: the account it was issued to reads it; an unrelated account gets the answer for an unknown id', async () => {
    const att = await sp.submitMandate(aliceKey, mandateBody(CALENDAR, CALENDAR_BOUNDS, CALENDAR_SCOPE_KEYS, {}));
    const issued = await sp.postTicket(aliceKey, {
      authorizationId: att.authorization_id, profileId: CALENDAR, action: 'calendar__create_event', actionType: 'booking',
      executionContext: { duration: 30, lookahead: 1 },
    });
    expect(issued.status).toBe(201);
    const ticketId = (issued.body.ticket as { id: string }).id;
    const read = (key: string) => fetch(`${SP_URL}/api/tickets/${ticketId}`, { headers: { 'X-API-Key': key } });
    expect((await read(aliceKey)).status).toBe(200);
    expect((await read(bobKey)).status).toBe(404);
  });
});

describe('C8 — a negative or non-numeric amount is refused', () => {
  // The gap C8 closed was on v0.7 mandates, which the Authority Server still exercises; v0.8 has the rule in the protocol (RI-only-what-a-bound-reads).
  it.each(['0.8', '0.7'])('C8: under a v%s mandate -5 and "abc" are refused with MALFORMED_TICKET_REQUEST; 10 gets a ticket', async (version) => {
    const att = await sp.submitMandate(aliceKey, {
      ...mandateBody(CHARGE, CHARGE_BOUNDS, ['currency', 'action_type'], { currency: 'USD', action_type: 'charge' }),
      supported_versions: version === '0.8' ? GATEWAY_SUPPORTED_VERSIONS : V07_ONLY,
    });
    expect(mandateVersionOf(att.blob)).toBe(version);
    const ask = (amount: unknown) => sp.postTicket(aliceKey, {
      authorizationId: att.authorization_id, profileId: CHARGE, action: 'charge', actionType: 'charge',
      executionContext: { amount, currency: 'USD', action_type: 'charge' },
    });
    for (const bad of [-5, 'abc']) {
      const r = await ask(bad);
      expect(r.status, JSON.stringify(bad)).toBe(400);
      expect((r.body.errors as Array<{ code: string }>)[0].code).toBe('MALFORMED_TICKET_REQUEST');
    }
    expect((await ask(10)).status).toBe(201);
  });
});

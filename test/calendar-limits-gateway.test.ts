/**
 * Gateway 0.52.0, Batch A through the real gateway and the real Google Calendar connector:
 *  - a delete under a calendar@0.6 mandate (no delete limit) is refused by the gateway, before any ticket;
 *  - under calendar@0.7 a delete limit of 0 refuses every delete (the within-limit case, and the Authority
 *    Server answering a delete sent to it directly, are in security-limits-as.test.ts);
 *  - the length and look-ahead of an event come from its start and end, never from numbers the AI states:
 *    an event longer than booking_duration_max is refused even when the call says `duration_minutes: 1`;
 *    a time without a UTC offset, and an end before the start, are refused with the "times are unclear" text.
 *
 * Every refusal here happens before a ticket is asked for, so nothing in the calendar changes.
 *
 * CREDENTIAL-GATED like calendar-read.test.ts: needs GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and
 * GOOGLE_CALENDAR_REFRESH_TOKEN, and hap-profiles with calendar@0.7 (HAP_E2E_PROFILES_DIR). There is no practice
 * calendar. The missing-credentials skip prints a warning; a missing new-profiles checkout FAILS when CI or
 * E2E_REQUIRE_NEW_PROFILES=1 is set (src/helpers/new-profiles.ts). Run with credentials on 2026-12-06 (test account).
 *
 * The AI sending `duration_minutes` is refused: the gateway removes the argument from the tool's schema (it computes the value
 * itself) and refuses a call that still carries it ("does not offer"), before any ticket.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import { PROFILES_DIR } from '../src/helpers/gateway-stack.js';
import { hashGateContent, hashExecutionContext, computeBoundsHash, computeScopeHash } from '../src/helpers/crypto.js';
import { PROFILE_V07, PROFILE_0520, profileHashFor } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';
import { newProfilesAvailable } from '../src/helpers/new-profiles.js';

const CLIENT_ID = process.env.GOOGLE_CLIENT_ID ?? '';
const CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET ?? '';
const REFRESH_TOKEN = process.env.GOOGLE_CALENDAR_REFRESH_TOKEN ?? '';
const HAS_PROFILES = newProfilesAvailable('calendar-limits-gateway');
const HAS_CREDENTIALS = !!(CLIENT_ID && CLIENT_SECRET && REFRESH_TOKEN);
if (HAS_PROFILES && !HAS_CREDENTIALS) console.warn('[calendar-limits-gateway] SKIPPED — needs GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and GOOGLE_CALENDAR_REFRESH_TOKEN (no practice calendar exists). Nothing in this file was tested.');
const HAS_CAL = HAS_PROFILES && HAS_CREDENTIALS;

const SP_PORT = e2ePort(17282);
const GW_PORT = e2ePort(17283);
const SP_URL = `http://localhost:${SP_PORT}`;
const GW_URL = `http://localhost:${GW_PORT}`;

const CAL06 = PROFILE_V07.calendar;
const CAL07 = PROFILE_0520.calendar;
const KEYS_06 = ['profile', 'booking_daily_max', 'booking_duration_max', 'lookahead_days_max'];
const KEYS_07 = ['profile', 'booking_daily_max', 'delete_daily_max', 'booking_duration_max', 'lookahead_days_max'];
const SCOPE_KEYS = ['allowed_calendars', 'allowed_attendees', 'allowed_domains'];
const SCOPE: Record<string, string> = { allowed_calendars: 'primary', allowed_attendees: '', allowed_domains: '' };

const pm = new ProcessManager();
const sp = new SPClient(SP_URL);
const gw = new GatewayClient(GW_URL);
let mcpClient: Client;
let apiKey = '';
let did = '';
let groupId = '';

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

async function grant(profile: string, keys: string[], bounds: Record<string, string | number>): Promise<string> {
  const boundsHash = computeBoundsHash(bounds, keys);
  const contextHash = computeScopeHash(SCOPE, SCOPE_KEYS);
  const gateContent = { intent: 'Calendar limits for E2E.' };
  const att = await sp.submitMandate(apiKey, {
    profile_id: profile, profile_hash: profileHashFor(profile, PROFILES_DIR), group_id: groupId, bounds, bounds_hash: boundsHash,
    scope_hash: contextHash, domain: 'owner', did, commitment_mode: 'automatic',
    gate_content_hashes: hashGateContent(gateContent), execution_context_hash: hashExecutionContext({ ...SCOPE }),
  });
  await gw.pushGateContent({ authorizationId: att.authorization_id, boundsHash, contextHash, context: SCOPE }, profile, gateContent);
  return att.authorization_id as string;
}

async function call(name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const r = await mcpClient.callTool({ name, arguments: args });
  return { text: (r.content as Array<{ text?: string }>).map((c) => c.text ?? '').join('\n'), isError: r.isError === true };
}

beforeAll(async () => {
  if (!HAS_CAL) return;
  pm.buildGateway();
  await pm.startSP(SP_PORT);
  const user = await sp.register('Calendar Limits E2E', `cal-limits-${Date.now()}@test.local`);
  apiKey = user.apiKey; did = user.user.did;
  groupId = await sp.getPersonalGroupId(apiKey);
  // As installed: the gateway builds the calendar connector from its shipped manifest (the request below only names it).
  await pm.startGateway({ port: GW_PORT, spUrl: SP_URL, spApiKey: apiKey, profilesDir: PROFILES_DIR, strictConnectors: true });
  await gw.configure({ sessionCookie: 'cal-limits-e2e', apiKey });
  await gw.pushServiceCredentials('calendar', { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, refreshToken: REFRESH_TOKEN });
  // A shipped connector is stored from its manifest, tool rules included: nothing is passed here but the credential mapping.
  await gw.addIntegration({
    id: 'calendar', name: 'Google Calendar', command: 'npx', args: [],
    envKeys: { GOOGLE_CLIENT_ID: 'calendar.clientId', GOOGLE_CLIENT_SECRET: 'calendar.clientSecret', GOOGLE_CALENDAR_REFRESH_TOKEN: 'calendar.refreshToken' },
    profile: 'calendar', enabled: true,
  });
  await sleep(8_000);
  mcpClient = new Client({ name: 'hap-calendar-limits-e2e', version: '0.1.0' }, { capabilities: {} });
  await mcpClient.connect(new SSEClientTransport(new URL(`${GW_URL}/sse`)));
}, 180_000);

// Every event this file creates in the test calendar is deleted again here, even when a test failed: through the Google API with
// the test credentials (the gateway may have refused the delete that was meant to do it). The ids are kept as events are created.
const createdEventIds: string[] = [];
const TITLE_PREFIX = 'suveren-e2e calendar-limits';

async function googleAccessToken(): Promise<string> {
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: CLIENT_ID, client_secret: CLIENT_SECRET, refresh_token: REFRESH_TOKEN, grant_type: 'refresh_token' }),
  });
  if (!r.ok) throw new Error(`could not get a Google access token (${r.status})`);
  return ((await r.json()) as { access_token: string }).access_token;
}

async function cleanUpCalendar(): Promise<{ deleted: number; left: number }> {
  const token = await googleAccessToken();
  const h = { Authorization: `Bearer ${token}` };
  const base = 'https://www.googleapis.com/calendar/v3/calendars/primary/events';
  const ids = new Set(createdEventIds);
  // Also anything of this file's title still in the calendar (an event whose id never reached the test).
  const found = await fetch(`${base}?q=${encodeURIComponent(TITLE_PREFIX)}&showDeleted=false&maxResults=50`, { headers: h });
  if (found.ok) for (const e of ((await found.json()) as { items?: Array<{ id: string; summary?: string }> }).items ?? []) if (e.summary?.startsWith(TITLE_PREFIX)) ids.add(e.id);
  let deleted = 0;
  for (const id of ids) {
    const d = await fetch(`${base}/${encodeURIComponent(id)}`, { method: 'DELETE', headers: h });
    if (d.status === 204 || d.status === 200) deleted++;
    // 404 and 410: already gone (the gateway deleted it).
  }
  const after = await fetch(`${base}?q=${encodeURIComponent(TITLE_PREFIX)}&showDeleted=false&maxResults=50`, { headers: h });
  const left = after.ok ? (((await after.json()) as { items?: Array<{ summary?: string }> }).items ?? []).filter((e) => e.summary?.startsWith(TITLE_PREFIX)).length : -1;
  console.error(`[calendar-limits-gateway] calendar clean-up: ${ids.size} event(s) known, ${deleted} deleted by the clean-up, ${left} left.`);
  return { deleted, left };
}

afterAll(async () => {
  if (mcpClient) { try { await mcpClient.close(); } catch { /* ignore */ } }
  if (HAS_CAL) {
    const r = await cleanUpCalendar();
    expect(r.left, 'events of this spec left in the test calendar').toBe(0);
  }
  await pm.killAll();
}, 60_000);

describe.skipIf(!HAS_CAL)('a delete under calendar@0.6 and under calendar@0.7 with a limit of 0', () => {
  it('calendar@0.6 has no delete limit: the gateway refuses the delete before any ticket', async () => {
    const id = await grant(CAL06, KEYS_06, { profile: CAL06, booking_daily_max: 5, booking_duration_max: 60, lookahead_days_max: 30 });
    const r = await call('calendar__delete_event', { eventId: 'does-not-exist-e2e' });
    expect(r.isError, r.text).toBe(true);
    expect(r.text).toMatch(/too old to cover delete/);
    await sp.revokeAuthorization(apiKey, id, 'e2e: next case');
    await sleep(1_500);
  }, 90_000);

  it('calendar@0.7 with delete_daily_max 0 refuses every delete', async () => {
    await grant(CAL07, KEYS_07, { profile: CAL07, booking_daily_max: 5, delete_daily_max: 0, booking_duration_max: 60, lookahead_days_max: 30 });
    const r = await call('calendar__delete_event', { eventId: 'does-not-exist-e2e' });
    expect(r.isError, r.text).toBe(true);
    // The gateway tries every mandate it holds for the area: the revoked 0.6 mandate of the case above is still in its cache for a
    // moment (it learns of a revoke by its next sync), so the refusal lists both. What counts is the 0.7 mandate's own line: the
    // limit of 0, naming the limit and the action, and not the "too old" text of the 0.6 mandate.
    expect(r.text).toMatch(/calendar@0\.7: delete_daily_max is 0 — this mandate does not allow "delete"/);
    expect(r.text).not.toMatch(/calendar@0\.7: [^\n]*too old to cover/);
  }, 90_000);
});

describe.skipIf(!HAS_CAL)('event times are computed from start and end (the calendar@0.7 mandate from above is still the only one)', () => {
  const create = (start: string, end: string, extra: Record<string, unknown> = {}) =>
    call('calendar__create_event', { summary: 'E2E limits', start: { dateTime: start }, end: { dateTime: end }, ...extra });

  it('an event longer than booking_duration_max is refused: its length comes from start and end', async () => {
    const future = new Date(Date.now() + 3 * 86_400_000).toISOString().slice(0, 10);
    const r = await create(`${future}T09:00:00+01:00`, `${future}T14:00:00+01:00`);
    expect(r.isError, r.text).toBe(true);
    // The booking-duration limit refused it (300 minutes against 60) ...
    expect(r.text).toMatch(/booking_duration_max/);
    // ... and it is neither an unknown-argument error nor the "times are unclear" refusal.
    expect(r.text).not.toMatch(/unknown|unexpected|unrecognized|invalid argument|times are unclear/i);
  }, 60_000);

  it('a length the AI states is never taken: the argument is not offered, and a call that sends it is refused whole', async () => {
    const future = new Date(Date.now() + 3 * 86_400_000).toISOString().slice(0, 10);
    const r = await create(`${future}T09:00:00+01:00`, `${future}T14:00:00+01:00`, { duration_minutes: 1 });
    expect(r.isError, r.text).toBe(true);
    // The gateway removes `duration_minutes` from the tool's arguments (it computes the value itself) and refuses a call that
    // still sends it, before any ticket: the stated 1 minute cannot make a five-hour event look short.
    expect(r.text).toContain('does not offer "duration_minutes"');
    expect(r.text).toContain('no ticket was requested');
  }, 60_000);

  it('a time without a UTC offset is refused before any ticket', async () => {
    const r = await create('2099-03-01T10:00:00', '2099-03-01T10:30:00+01:00');
    expect(r.isError, r.text).toBe(true);
    expect(r.text).toContain('The event times are unclear');
    expect(r.text).toContain('Nothing ran and no ticket was requested.');
  }, 60_000);

  it('an end before the start is refused the same way', async () => {
    const r = await create('2099-03-01T10:30:00+01:00', '2099-03-01T10:00:00+01:00');
    expect(r.isError, r.text).toBe(true);
    expect(r.text).toContain('The event times are unclear');
  }, 60_000);
});

describe.skipIf(!HAS_CAL)('the happy path: a create, an update and a delete that pass the limits still run, with the computed duration and look-ahead', () => {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const title = `${TITLE_PREFIX} ${stamp}`;
  const tomorrow = new Date(Date.now() + 86_400_000).toISOString().slice(0, 10);
  const at = (hhmm: string) => `${tomorrow}T${hhmm}:00+01:00`;
  const json = (text: string) => JSON.parse(text) as Record<string, any>;
  const ms = (v: unknown) => Date.parse(String(v));
  /** The connector answers a create with "Event created. ID: <id> ...". */
  const idOf = (text: string) => /ID:\s*(\S+)/.exec(text)?.[1] ?? '';
  let eventId = '';

  const getEvent = async (id: string) => call('calendar__get_event', { eventId: id });

  it('setup: a calendar@0.7 mandate in automatic mode with generous limits', async () => {
    await grant(CAL07, KEYS_07, { profile: CAL07, booking_daily_max: 20, delete_daily_max: 1, booking_duration_max: 240, lookahead_days_max: 30 });
    await sleep(1_500);
  }, 60_000);

  it('a 30-minute event tomorrow is created: it ran, it has a ticket, and it is in Google with the right times', async () => {
    const ticketsBefore = (await sp.getMyTicketsPage(apiKey, { limit: 100 })).tickets.length;
    const r = await call('calendar__create_event', { summary: title, start: { dateTime: at('10:00') }, end: { dateTime: at('10:30') } });
    expect(r.isError, r.text).toBe(false);
    eventId = idOf(r.text);
    expect(eventId, r.text).not.toBe('');
    createdEventIds.push(eventId);
    // The ticket the Authority Server signed for this create exists (the connector's answer carries no ticket text).
    const tickets = (await sp.getMyTicketsPage(apiKey, { limit: 100 })).tickets;
    expect(tickets.length, 'a ticket for the create').toBe(ticketsBefore + 1);
    expect(JSON.stringify(tickets[0])).toContain('create_event');

    const back = await getEvent(eventId);
    expect(back.isError, back.text).toBe(false);
    const ev = json(back.text);
    expect(ev.summary).toBe(title);
    expect(ms(ev.start?.dateTime)).toBe(ms(at('10:00')));
    expect(ms(ev.end?.dateTime)).toBe(ms(at('10:30')));
  }, 90_000);

  it('updating only the end (+30 minutes) runs, and the new end is in Google', async () => {
    const r = await call('calendar__update_event', { eventId, end: { dateTime: at('11:00') } });
    expect(r.isError, r.text).toBe(false);
    const ev = json((await getEvent(eventId)).text);
    expect(ms(ev.start?.dateTime)).toBe(ms(at('10:00')));
    expect(ms(ev.end?.dateTime)).toBe(ms(at('11:00')));
  }, 90_000);

  it('the first delete of the day (delete_daily_max 1) runs, and the event is gone or cancelled', async () => {
    const r = await call('calendar__delete_event', { eventId });
    expect(r.isError, r.text).toBe(false);
    const back = await getEvent(eventId);
    const gone = back.isError || json(back.text).status === 'cancelled';
    expect(gone, back.text).toBe(true);
  }, 90_000);

  it('a second delete the same day is refused by the daily limit, and the event stays until the clean-up', async () => {
    const c = await call('calendar__create_event', { summary: `${title} second`, start: { dateTime: at('12:00') }, end: { dateTime: at('12:30') } });
    expect(c.isError, c.text).toBe(false);
    const second = idOf(c.text);
    expect(second).not.toBe('');
    createdEventIds.push(second);

    const r = await call('calendar__delete_event', { eventId: second });
    expect(r.isError, r.text).toBe(true);
    // The Authority Server's refusal (the count is enforced there, after the ticket was asked for), then the gateway's words for it.
    expect(r.text).toContain('Cumulative daily count (2) exceeds delete_daily_max=1');
    expect(r.text).toContain('The daily delete limit (1) is used up');
    const still = json((await getEvent(second)).text);
    expect(still.status).not.toBe('cancelled');
  }, 90_000);
});

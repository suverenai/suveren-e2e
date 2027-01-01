/**
 * What the Authority Server and the gateway still promise for v0.7 mandates, through the real gateway.
 *
 * Who holds one: a gateway that offers nothing newer (up to 0.40), and everyone whose mandate was given by one and has
 * not run out. The server issues and exercises v0.7 until the switch SUVEREN_HAP_V08_ONLY is set (test/v08-wire.test.ts
 * holds that side). Until then a v0.7 mandate is worked under its own version's rules, never under v0.8's: that is Suveren's
 * transition, which the protocol ends with v0.8 (content/0.8/protocol.md, *Version negotiation*, rule 3, exception).
 *
 * The rest of the suite runs v0.8, as released gateways do (src/helpers/hap-version.ts). This file and every
 * test that names V07_ONLY are the v0.7 coverage (README, "Which protocol version the tests run"): remove them only when the Authority Server stops issuing v0.7. The tests of an OLD gateway build against
 * today's server are on the branch compat/gateway-0.58.0.
 *
 * Real Authority Server, real gateway, real records connector, no simulation.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { verifyTicketSignature, type TicketPayload } from '@humanagencyp/hap-core';
import { existsSync } from 'node:fs';
import { execSync } from 'node:child_process';
import { join } from 'node:path';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient, mintAuthorizationId } from '../src/helpers/sp-client.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import {
  PROFILES_DIR, RECORDS_DIST, RECORDS_INTEGRATION, RECORDS_PROFILE_ID, ROOT, grantRecordsMandate, recordTitles, textOf, writesCounted,
} from '../src/helpers/gateway-stack.js';
import { V07_ONLY } from '../src/helpers/hap-version.js';
import { computeBoundsHash, computeScopeHash, hashExecutionContext, hashGateContent } from '../src/helpers/crypto.js';
import { profileHashFor } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';

const SP_PORT = e2ePort(16450); // 16450–16459 belong to this file.
const SP_URL = `http://localhost:${SP_PORT}`;
const AUTOMATIC_PORT = e2ePort(16451);
const REVIEW_PORT = e2ePort(16452);
const RECORDS_KEYS = ['profile', 'read_access', 'write_daily_max', 'delete_access', 'archive_access'];

const pm = new ProcessManager();
const reviewPm = new ProcessManager();
const sp = new SPClient(SP_URL);

interface World { dataDir: string; agent: Client; apiKey: string; did: string; groupId: string; authorizationId: string; boundsHash: string }

async function world(manager: ProcessManager, port: number, mode: 'automatic' | 'review', writeDailyMax: number): Promise<World> {
  const user = await sp.register(`V07 ${mode}`, `v07-${mode}-${Date.now()}@test.local`);
  const groupId = await sp.getPersonalGroupId(user.apiKey);
  const dataDir = manager.getDataDir();
  await manager.startGateway({ simulation: false, port, spUrl: SP_URL, spApiKey: user.apiKey, profilesDir: PROFILES_DIR });
  const gw = new GatewayClient(`http://localhost:${port}`);
  await gw.configure({ sessionCookie: `api-key=${user.apiKey}`, apiKey: user.apiKey });
  const m = await grantRecordsMandate(sp, {
    apiKey: user.apiKey, did: user.user.did, intent: 'v0.7 compatibility', mode, groupId, writeDailyMax, supportedVersions: V07_ONLY,
  });
  expect(m.version).toBe('0.7');
  await gw.pushGateContent({ authorizationId: m.authorizationId, boundsHash: m.boundsHash, contextHash: m.scopeHash, context: {} }, RECORDS_PROFILE_ID, m.gateContent);
  await gw.addIntegration(RECORDS_INTEGRATION);
  await gw.waitForIntegration('records');
  const agent = new Client({ name: 'v07-compat-agent', version: '0.1.0' }, { capabilities: {} });
  await agent.connect(new SSEClientTransport(new URL(`http://localhost:${port}/sse`)));
  return { dataDir, agent, apiKey: user.apiKey, did: user.user.did, groupId, authorizationId: m.authorizationId, boundsHash: m.boundsHash };
}

const call = async (w: World, name: string, args: Record<string, unknown>) => {
  const r = await w.agent.callTool({ name, arguments: args });
  return { denied: r.isError === true, text: textOf(r) };
};
const create = (w: World, title: string) => call(w, 'records__create_record', { type: 'note', title, content: 'v0.7 e2e' });
const effects = async (w: World, title: string) => (await recordTitles(w.dataDir)).filter((t) => t === title).length;
const ticketsOf = async (w: World) => (await sp.getGroupTickets(w.apiKey, w.groupId)).tickets;

beforeAll(async () => {
  if (!existsSync(RECORDS_DIST)) execSync('npm run build', { cwd: join(ROOT, 'hap-records-mcp'), stdio: 'pipe', timeout: 120_000 });
  pm.buildGateway();
  await pm.startSP(SP_PORT);
}, 180_000);

afterAll(async () => {
  await reviewPm.killAll();
  await pm.killAll();
}, 60_000);

describe('v0.7: a gateway that offers only 0.7 is still served', () => {
  it('the mandate is signed as 0.7, and its execution_context_hash as sent (v0.8 compares it with the profile)', async () => {
    const user = await sp.register('V07 Giver', `v07-giver-${Date.now()}@test.local`);
    const bounds = { profile: RECORDS_PROFILE_ID, read_access: 'unlimited', write_daily_max: 5, delete_access: 'none', archive_access: 'none' };
    const sent = hashExecutionContext({ anything: 'an older gateway hashed' });
    const body = {
      profile_id: RECORDS_PROFILE_ID, profile_hash: profileHashFor(RECORDS_PROFILE_ID, PROFILES_DIR),
      group_id: await sp.getPersonalGroupId(user.apiKey), bounds, bounds_hash: computeBoundsHash(bounds, RECORDS_KEYS),
      scope_hash: computeScopeHash({}, []), domain: 'owner', did: user.user.did, commitment_mode: 'automatic' as const,
      gate_content_hashes: hashGateContent({ intent: 'v0.7' }), execution_context_hash: sent,
    };
    const m = await sp.submitMandate(user.apiKey, { ...body, supported_versions: V07_ONLY });
    const { payload } = JSON.parse(Buffer.from(m.blob, 'base64url').toString('utf8')) as { payload: Record<string, unknown> };
    expect(payload.version).toBe('0.7');
    expect(payload.execution_context_hash).toBe(sent);

    // The same request from a gateway that offers 0.8 is refused: the difference is the version, nothing else.
    const asV08 = await sp.submitMandateRaw(user.apiKey, { ...body, authorization_id: mintAuthorizationId() });
    expect(asV08.status).toBe(400);
    const [err] = asV08.body.errors as Array<{ code: string; message: string }>;
    expect(err.code).toBe('MALFORMED_MANDATE');
    expect(err.message).toContain('execution_context_hash');
  });
});

describe('v0.7: an automatic mandate through the real gateway', () => {
  let w: World;
  const stamp = Date.now();
  beforeAll(async () => { w = await world(pm, AUTOMATIC_PORT, 'automatic', 2); }, 180_000);
  afterAll(async () => { await w?.agent.close().catch(() => {}); });

  it('a write gets a 0.7 ticket the server signed, and runs once', async () => {
    const r = await create(w, `v07-a-${stamp}`);
    expect(r.denied, r.text).toBe(false);
    expect(await effects(w, `v07-a-${stamp}`)).toBe(1);
    const tickets = await ticketsOf(w);
    expect(tickets).toHaveLength(1);
    expect(tickets[0].version).toBe('0.7');
    expect(await writesCounted(SP_URL, w.apiKey, w.authorizationId)).toBe(1);
  });

  it('a read runs under the same mandate without a ticket', async () => {
    const before = (await ticketsOf(w)).length;
    const r = await call(w, 'records__list_records', {});
    expect(r.denied, r.text).toBe(false);
    expect(r.text).toContain(`v07-a-${stamp}`);
    expect(await ticketsOf(w)).toHaveLength(before);
  });

  it('the same key again returns the original signed ticket and counts nothing; with another request it is refused', async () => {
    const req = { authorizationId: w.authorizationId, profileId: RECORDS_PROFILE_ID, action: 'create_record', actionType: 'write', executionContext: {}, idempotencyKey: `v07-${stamp}` };
    const first = await sp.postTicket(w.apiKey, req);
    expect(first.status, JSON.stringify(first.body)).toBe(201);
    const ticket = first.body.ticket as unknown as TicketPayload;
    expect(ticket.version).toBe('0.7');
    await expect(verifyTicketSignature(ticket, { trustedIssuers: [ticket.issuer] })).resolves.toBeUndefined();
    // And the server still verifies it for whoever holds it, and sees a changed field.
    const verdict = async (t: unknown) => ((await (await fetch(`${SP_URL}/api/as/verify-ticket`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ticket: t }),
    })).json()) as { valid: boolean }).valid;
    expect(await verdict(ticket)).toBe(true);
    expect(await verdict({ ...ticket, action: 'archive_record' })).toBe(false);
    const again = await sp.postTicket(w.apiKey, req);
    expect(again.body.idempotent).toBe(true);
    expect((again.body.ticket as unknown as TicketPayload).id).toBe(ticket.id);
    expect(await writesCounted(SP_URL, w.apiKey, w.authorizationId)).toBe(2);
    const other = await sp.postTicket(w.apiKey, { ...req, action: 'archive_record' });
    expect((other.body.errors as Array<{ code: string }>)[0].code).toBe('IDEMPOTENCY_MISMATCH');
  });

  it('over the daily limit the write is refused and nothing runs', async () => {
    const r = await create(w, `v07-over-${stamp}`);
    expect(r.denied, r.text).toBe(true);
    expect(r.text).toMatch(/limit/i);
    expect(await effects(w, `v07-over-${stamp}`)).toBe(0);
    expect(await writesCounted(SP_URL, w.apiKey, w.authorizationId)).toBe(2);
  });

  it('once revoked it gets no ticket and nothing runs', async () => {
    await sp.revokeAuthorization(w.apiKey, w.authorizationId, 'v0.7 compat');
    const t = await sp.postTicket(w.apiKey, { authorizationId: w.authorizationId, profileId: RECORDS_PROFILE_ID, action: 'create_record', actionType: 'write', executionContext: {} });
    expect(t.status).toBe(403);
    expect((t.body.errors as Array<{ code: string }>)[0].code).toBe('MANDATE_REVOKED');
    const r = await create(w, `v07-revoked-${stamp}`);
    expect(r.denied, r.text).toBe(true);
    expect(await effects(w, `v07-revoked-${stamp}`)).toBe(0);
  });
});

describe('v0.7: a review mandate through the real gateway', () => {
  let w: World;
  let proposalId = '';
  const title = `v07-review-${Date.now()}`;
  beforeAll(async () => { w = await world(reviewPm, REVIEW_PORT, 'review', 5); }, 180_000);
  afterAll(async () => { await w?.agent.close().catch(() => {}); });

  it('a write waits: no effect, and no ticket without an approved proposal', async () => {
    const r = await create(w, title);
    expect(r.text).toContain('Awaiting commitment');
    proposalId = r.text.match(/Proposal ID: ([a-f0-9-]+)/)![1];
    expect(await effects(w, title)).toBe(0);
    const t = await sp.postTicket(w.apiKey, { authorizationId: w.authorizationId, profileId: RECORDS_PROFILE_ID, action: 'create_record', actionType: 'write', executionContext: {} });
    expect((t.body.errors as Array<{ code: string }>)[0].code).toBe('PROPOSAL_REQUIRED');
    expect(await ticketsOf(w)).toEqual([]);
  });

  it('approved by an older page, which sends no fingerprint, it runs once under a 0.7 ticket', async () => {
    const res = await fetch(`${SP_URL}/api/proposals/${proposalId}/resolve`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': w.apiKey }, body: JSON.stringify({ action: 'commit', domain: 'owner' }),
    });
    const body = await res.json();
    expect(res.ok, JSON.stringify(body)).toBe(true);
    expect(body.status).toBe('committed');
    const until = Date.now() + 30_000;
    while (Date.now() < until && (await effects(w, title)) === 0) await new Promise((r) => setTimeout(r, 500));
    expect(await effects(w, title)).toBe(1);
    const tickets = await ticketsOf(w);
    expect(tickets).toHaveLength(1);
    expect(tickets[0]).toMatchObject({ version: '0.7', proposalId });
    expect(tickets[0].proposalContentHash).toBeUndefined();
  }, 60_000);
});

/**
 * Authority Server security fixes after the 1.0 review (AS sec/as-0.6.2; temp/1.0/security-review, A6-1, A3-1, A6-2, A6-5).
 *
 * A6-1, through a real gateway: a cumulative limit counts per group and AREA (the profile id without its version).
 * The person holds two automatic mandates on two versions of one area (customers@0.9 and customers@0.10, the state a
 * profile release leaves behind), each with write_daily_max 2. The AI creates contacts through MCP; the gateway uses
 * one mandate and, on CUMULATIVE_LIMIT_EXCEEDED, falls over to the other. Before the fix 4 writes ran (2 per
 * version); now 2 run and the rest are refused. Credential-free: the CRM connector is local SQLite over stdio.
 *
 * A3-1, A6-2, A6-5 on the real Authority Server (no gateway can send these requests; they are what a raw
 * credential or a same-site page sends):
 *  - a teammate gets no ticket on a colleague's mandate and files no request under it;
 *  - a v0.7 team mandate the member makes review_above_cap with their own approver still needs the team's approvers;
 *    a v0.7 review mandate above the team's approval cap is not issued;
 *  - a dashboard-cookie write from a sibling origin is refused 403 CROSS_SITE.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { join } from 'node:path';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient, mintAuthorizationId } from '../src/helpers/sp-client.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import { hashGateContent, computeBoundsHash, computeScopeHash, computeExecutionContextHash } from '../src/helpers/crypto.js';
import { PROFILE_V07, profileHashFor, loadProfile } from '../src/helpers/profiles.js';
import { GATEWAY_SUPPORTED_VERSIONS, V07_ONLY } from '../src/helpers/hap-version.js';
import { e2ePort } from '../src/helpers/ports.js';

const SP_PORT = e2ePort(18960);
const GW_PORT = e2ePort(18962);
const SP_URL = `http://localhost:${SP_PORT}`;
const GW_URL = `http://localhost:${GW_PORT}`;

const ROOT = join(import.meta.dirname, '..', '..');
const PROFILES_DIR = join(ROOT, 'hap-profiles');
const CUSTOMERS_09 = 'github.com/humanagencyprotocol/hap-profiles/customers@0.9';
const CUSTOMERS_10 = 'github.com/humanagencyprotocol/hap-profiles/customers@0.10';
const CHARGE = PROFILE_V07.charge;

const BOUNDS_KEY_ORDER = ['profile', 'read_access', 'export_access', 'write_daily_max', 'delete_daily_max', 'setup_daily_max'];
const CONTEXT_KEY_ORDER = ['contact_type'];
const CONTEXT = { contact_type: 'customer' };
const GATE_CONTENT = { intent: 'E2E: one daily write limit across two versions of the customers area.' };

const pm = new ProcessManager();
const sp = new SPClient(SP_URL);
const gw = new GatewayClient(GW_URL);

let user: { id: string; did: string; apiKey: string };
let personalGroupId: string;
let mcpClient: Client;

async function api(method: string, path: string, apiKey: string | null, body?: unknown, headers: Record<string, string> = {}) {
  const res = await fetch(`${SP_URL}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(apiKey ? { 'x-api-key': apiKey } : {}), ...headers },
    body: body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined,
  });
  return { status: res.status, body: (await res.json().catch(() => ({}))) as Record<string, any>, headers: res.headers };
}
const errCode = (b: Record<string, any>) => b?.errors?.[0]?.code ?? b?.code ?? b?.error;

async function call(tool: string, args: Record<string, unknown> = {}) {
  const result = await mcpClient.callTool({ name: tool, arguments: args });
  const text = (result.content as Array<{ text?: string }> | undefined)?.map((c) => c.text ?? '').join('\n') ?? '';
  return { denied: result.isError === true, text };
}

async function customersMandate(profileId: string) {
  const bounds = {
    profile: profileId, read_access: 'unlimited', export_access: 'none',
    write_daily_max: 2, delete_daily_max: 0, setup_daily_max: 0,
  };
  const boundsHash = computeBoundsHash(bounds, BOUNDS_KEY_ORDER);
  const contextHash = computeScopeHash(CONTEXT, CONTEXT_KEY_ORDER);
  const att = await sp.submitMandate(user.apiKey, {
    profile_id: profileId,
    profile_hash: profileHashFor(profileId, PROFILES_DIR),
    group_id: personalGroupId,
    bounds,
    bounds_hash: boundsHash,
    scope_hash: contextHash,
    domain: 'owner',
    did: user.did,
    commitment_mode: 'automatic',
    gate_content_hashes: hashGateContent(GATE_CONTENT),
  });
  await gw.pushGateContent({ authorizationId: att.authorization_id, boundsHash, contextHash, context: CONTEXT }, profileId, GATE_CONTENT);
  return att.authorization_id as string;
}

beforeAll(async () => {
  pm.buildGateway();
  await pm.startSP(SP_PORT);
  const result = await sp.register('Area Count', `area-count-${Date.now()}@test.local`);
  user = { ...result.user, apiKey: result.apiKey };
  personalGroupId = await sp.getPersonalGroupId(user.apiKey);

  await pm.startGateway({ simulation: true, port: GW_PORT, spUrl: SP_URL, spApiKey: user.apiKey, profilesDir: PROFILES_DIR });
  await gw.configure({ sessionCookie: 'sec-as-062', apiKey: user.apiKey });
  await gw.waitForIntegration('crm');

  await customersMandate(CUSTOMERS_09);
  await customersMandate(CUSTOMERS_10);

  await new Promise((r) => setTimeout(r, 2_000));
  mcpClient = new Client({ name: 'sec-as-062-agent', version: '1.0.0' }, { capabilities: {} });
  await mcpClient.connect(new SSEClientTransport(new URL(`${GW_URL}/sse`)));
}, 300_000);

afterAll(async () => {
  if (mcpClient) { try { await mcpClient.close(); } catch { /* ignore */ } }
  await pm.killAll();
}, 30_000);

describe('A6-1: one daily limit across two versions of one area (real AS + gateway + CRM)', () => {
  it('the gateway holds both mandates', async () => {
    const r = await call('list-authorizations', { domain: 'customers' });
    expect(r.denied).toBe(false);
    expect(r.text).toMatch(/customers@0\.9/);
    expect(r.text).toMatch(/customers@0\.10/);
  });

  it('the AI creates contacts: 2 run, every further one is refused, whichever mandate the gateway tries', async () => {
    let ran = 0;
    const refusals: string[] = [];
    for (let i = 0; i < 5; i++) {
      const r = await call('crm__create_contact', { name: `Area ${i}`, type: 'customer' });
      if (r.denied) refusals.push(r.text.slice(0, 200)); else ran++;
    }
    if (ran !== 2) console.error('[SEC-AS-062] refusals:', refusals);
    expect(ran, 'two versions share one write_daily_max of 2').toBe(2);
    for (const t of refusals) expect(t).toMatch(/write_daily_max|limit|exceed/i);
  });

  it('the Authority Server issued exactly 2 write tickets in the group today', async () => {
    const r = await api('GET', '/api/tickets/mine', user.apiKey);
    expect(r.status).toBe(200);
    const list = (r.body.tickets ?? r.body.receipts ?? []) as Array<{ actionType?: string; profileId?: string }>;
    const writes = list.filter((t) => t.actionType === 'write' && /customers@0\.(9|10)$/.test(t.profileId ?? ''));
    expect(writes).toHaveLength(2);
  });
});

describe('A3-1, A6-2, A6-5 on the real Authority Server', () => {
  let admin: { apiKey: string; user: { id: string; did: string } };
  let dave: { apiKey: string; user: { id: string; did: string } };
  let bob: { apiKey: string; user: { id: string; did: string } };
  let carol: { apiKey: string; user: { id: string; did: string } };
  let groupId = '';

  const chargeMandate = (who: typeof bob, extra: Record<string, unknown>, bounds: Record<string, number>) =>
    sp.submitMandateRaw(who.apiKey, {
      authorization_id: mintAuthorizationId(),
      profile_id: CHARGE,
      profile_hash: profileHashFor(CHARGE, PROFILES_DIR),
      group_id: groupId,
      bounds: { profile: CHARGE, amount_daily_max: 5000, amount_monthly_max: 50000, transaction_count_daily_max: 50, ...bounds },
      scope_hash: computeScopeHash({ currency: 'EUR', action_type: 'charge' }, ['currency', 'action_type']),
      domain: 'owner', did: who.user.did, commitment_mode: 'automatic',
      gate_content_hashes: hashGateContent({ intent: 'E2E: team approval above the cap.' }),
      execution_context_hash: computeExecutionContextHash(loadProfile(CHARGE, PROFILES_DIR) as { executionContextSchema?: unknown }),
      ...extra,
    } as never);
  const charge = (who: typeof bob, authorizationId: string, amount: number) => api('POST', '/api/as/ticket', who.apiKey, {
    authorizationId, profileId: CHARGE, action: 'mollie__CreatePayment', actionType: 'charge',
    executionContext: { amount, currency: 'EUR' }, idempotencyKey: `k-${Math.random()}`,
  });

  beforeAll(async () => {
    const t = Date.now();
    admin = await sp.register('Sec Admin', `sec062-admin-${t}@test.local`);
    dave = await sp.register('Sec Dave', `sec062-dave-${t}@test.local`);
    bob = await sp.register('Sec Bob', `sec062-bob-${t}@test.local`);
    carol = await sp.register('Sec Carol', `sec062-carol-${t}@test.local`);
    const team = await sp.createGroup(admin.apiKey, `Sec 062 ${t}`);
    groupId = team.group.id;
    for (const m of [dave, bob, carol]) await sp.joinGroup(m.apiKey, team.inviteCode, admin.apiKey);
    const put = await api('PUT', `/api/groups/${groupId}/profile-config/${encodeURIComponent(CHARGE)}`, admin.apiKey, {
      grantors: 'all', approvers: [admin.user.id, dave.user.id], approvals: 2,
      caps: { amount_max: { value: 100, kind: 'approval' } },
    });
    expect(put.status, JSON.stringify(put.body)).toBeLessThan(300);
  }, 120_000);

  it('A6-2: a v0.7 review_above_cap with the member\'s own approver and cap 500 still needs the team\'s approvers above 100', async () => {
    const m = await chargeMandate(bob, {
      commitment_mode: 'review_above_cap', above_cap_caps: { amount_max: 500 }, above_cap_approvers: [carol.user.id], supported_versions: V07_ONLY,
    }, { amount_max: 500 });
    expect(m.status, JSON.stringify(m.body)).toBe(201);
    const above = await charge(bob, m.body.authorization_id as string, 400);
    expect(above.status, JSON.stringify(above.body)).toBe(409);
    expect(errCode(above.body)).toBe('APPROVAL_REQUIRED');
    expect(above.body.errors[0].approvers).not.toContain(carol.user.id);
    expect((await charge(bob, m.body.authorization_id as string, 50)).status).toBe(201);
  });

  it('A6-2: a v0.7 review mandate above the team\'s approval cap is not issued', async () => {
    const m = await chargeMandate(bob, { commitment_mode: 'review', supported_versions: V07_ONLY }, { amount_max: 500 });
    expect(m.status, JSON.stringify(m.body)).toBe(422);
    expect(errCode(m.body)).toBe('cap_exceeded');
  });

  it.each(['0.8', '0.7'])('A3-1: under a v%s mandate a teammate gets no ticket on a colleague\'s mandate and files no request under it', async (version) => {
    const m = await chargeMandate(bob, { supported_versions: version === '0.8' ? GATEWAY_SUPPORTED_VERSIONS : V07_ONLY }, { amount_max: 100 });
    expect(m.status, JSON.stringify(m.body)).toBe(201);
    const id = m.body.authorization_id as string;
    const byCarol = await charge(carol, id, 10);
    // Answered like a mandate that does not exist (protocol.md, Ticket Issuance stage 2); older servers send a 403 of its own.
    expect(['404 MANDATE_NOT_FOUND', '403 NOT_AUTHORIZED_FOR_MANDATE']).toContain(`${byCarol.status} ${errCode(byCarol.body)}`);
    const filed = await api('POST', '/api/proposals', carol.apiKey, {
      authorization_id: id, profile_id: CHARGE, tool: 'mollie__CreatePayment', tool_args: { amount: 10 }, execution_context: { amount: 10, currency: 'EUR' },
    });
    expect(filed.status).toBe(403);
    expect(errCode(filed.body)).toBe('NOT_AUTHORIZED_FOR_MANDATE');
    expect((await charge(bob, id, 10)).status, 'the owner still can').toBe(201);
  });

  it('A6-5: a dashboard-cookie write from a sibling origin is refused 403 CROSS_SITE; the same cookie from a program passes', async () => {
    const m = await chargeMandate(bob, {}, { amount_max: 100 });
    const id = m.body.authorization_id as string;
    // A dashboard session for Bob, opened with his key (POST /api/auth/session), as the sign-in page does.
    const session = await api('POST', '/api/auth/session', bob.apiKey, {});
    expect(session.status, JSON.stringify(session.body)).toBeLessThan(300);
    const cookie = (session.headers.get('set-cookie') ?? '').split(';')[0];
    expect(cookie).toMatch(/^hap-session=/);
    const sibling = await api('POST', `/api/authorizations/${id}/revoke`, null, '{}', {
      cookie, 'Content-Type': 'text/plain', origin: 'https://app.evil-sibling.example', 'sec-fetch-site': 'same-site',
    });
    expect(sibling.status, JSON.stringify(sibling.body)).toBe(403);
    expect(errCode(sibling.body)).toBe('CROSS_SITE');
    expect((await charge(bob, id, 10)).status, 'not revoked').toBe(201);
    const program = await api('POST', `/api/authorizations/${id}/revoke`, null, '{}', { cookie });
    expect(program.status, JSON.stringify(program.body)).toBeLessThan(300);
  });
});

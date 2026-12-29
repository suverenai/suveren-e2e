/**
 * A switched-off action gets no ticket, at the gateway AND at the Authority Server (security review 1a, AS 0.6.x).
 *
 * A records mandate with `delete_access: "none"` and `archive_access: "allowed"` (records@0.6: both are `enum` capability switches,
 * values most permissive first, protocol.md → Bounds Schema, rule 10). The real gateway, the real records connector with the tool
 * rules the gateway ships for it (content/integrations/records.json: `delete_record` needs `delete_access: allowed`), the real
 * Authority Server.
 *
 *   1. Through the gateway: the AI's `delete_record` is refused by the gateway itself (the Gatekeeper's capability check); no ticket.
 *   2. Through the gateway: `archive_record`, whose switch is on, runs with a ticket. The Authority Server does not over-refuse.
 *   3. Straight at the Authority Server, as a caller that does not go through such a gateway would ask (a modified gateway, a
 *      teammate's account): a ticket request for `delete` under this mandate is refused, BOUND_EXCEEDED naming `delete_access`. Before
 *      the fix it was signed. The same request for `archive` is signed (the request itself is well formed).
 *   4. A proposal for `delete` filed straight at the Authority Server is refused the same way; nothing is filed.
 *
 * Not covered: a team member's account (the AS unit test security-batch-c.test.ts, "C0b", covers a teammate); a group ceiling.
 *
 * Run:  npx vitest run test/switch-off-at-as.test.ts
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import { GW_DIR, PROFILES_DIR } from '../src/helpers/gateway-stack.js';
import { hashGateContent, hashExecutionContext, computeBoundsHash, computeScopeHash } from '../src/helpers/crypto.js';
import { PROFILE_V07, profileHashFor } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';

const PROFILE_ID = PROFILE_V07.records;
const BOUNDS_KEY_ORDER = ['profile', 'read_access', 'write_daily_max', 'delete_access', 'archive_access'];
const SP_PORT = e2ePort(17345);
const GW_PORT = e2ePort(17346);
const SP_URL = `http://localhost:${SP_PORT}`;
const GW_URL = `http://localhost:${GW_PORT}`;

/** The tool rules the gateway ships for the records connector, read from the gateway checkout: the gate under test is the real one. */
const SHIPPED = JSON.parse(readFileSync(join(GW_DIR, 'content', 'integrations', 'records.json'), 'utf8')) as { toolGating: Record<string, unknown> };
const RECORDS_INTEGRATION = {
  id: 'records',
  name: 'Records',
  command: 'npx',
  args: ['-y', '@humanagencyp/records-mcp@latest'],
  envKeys: {},
  profile: 'records',
  enabled: true,
  toolGating: SHIPPED.toolGating,
};

const pm = new ProcessManager();
const sp = new SPClient(SP_URL);
let client: Client;
let apiKey = '';
let groupId = '';
let authorizationId = '';
let boundsHash = '';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function callText(name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const result = await client.callTool({ name, arguments: args });
  return { text: (result.content as Array<{ text?: string }>).map((c) => c.text ?? '').join('\n'), isError: result.isError === true };
}
const ticketsOfMandate = async () => (await sp.getGroupTickets(apiKey, groupId)).tickets.filter((t) => t.authorizationId === authorizationId);
const codeOf = (b: Record<string, any>): string | undefined => b.errors?.[0]?.code ?? b.code ?? b.error?.code;
const recordIdOf = (text: string): string => {
  const id = /"id":\s*"([0-9a-f-]{36})"/.exec(text)?.[1];
  expect(id, `a record id in: ${text.slice(0, 300)}`).toBeTruthy();
  return id!;
};

beforeAll(async () => {
  pm.buildGateway();
  await pm.startSP(SP_PORT);
  const user = await sp.register('Switch Off E2E', `switch-off-${Date.now()}@test.local`);
  apiKey = user.apiKey;
  groupId = await sp.getPersonalGroupId(apiKey);
  await pm.startGateway({ port: GW_PORT, spUrl: SP_URL, spApiKey: apiKey, profilesDir: PROFILES_DIR });
  const gw = new GatewayClient(GW_URL);
  await gw.configure({ sessionCookie: `switch-off-${SP_PORT}`, apiKey });

  const bounds = { profile: PROFILE_ID, read_access: 'unlimited', write_daily_max: 10, delete_access: 'none', archive_access: 'allowed' };
  boundsHash = computeBoundsHash(bounds, BOUNDS_KEY_ORDER);
  const contextHash = computeScopeHash({}, []);
  const gateContent = { intent: 'Keep the notes; archive old ones, never delete.' };
  const att = await sp.submitMandate(apiKey, {
    profile_id: PROFILE_ID, profile_hash: profileHashFor(PROFILE_ID, PROFILES_DIR), group_id: groupId,
    bounds, bounds_hash: boundsHash, scope_hash: contextHash, domain: 'owner', did: user.user.did, commitment_mode: 'automatic',
    gate_content_hashes: hashGateContent(gateContent), execution_context_hash: hashExecutionContext({ profile: PROFILE_ID, domain: 'owner' }),
  });
  authorizationId = att.authorization_id;
  await gw.pushGateContent({ authorizationId, boundsHash, contextHash, context: {} }, PROFILE_ID, gateContent);
  await sleep(500);
  const added = await gw.addIntegration(RECORDS_INTEGRATION as Parameters<GatewayClient['addIntegration']>[0]);
  expect(added.ok).toBe(true);
  await sleep(5_000);
  client = new Client({ name: 'hap-switch-off-e2e', version: '0.1.0' }, { capabilities: {} });
  await client.connect(new SSEClientTransport(new URL(`${GW_URL}/sse`)));
}, 240_000);

afterAll(async () => {
  try { await client?.close(); } catch { /* ignore */ }
  await pm.killAll();
}, 30_000);

describe('a switch set to "none" turns the action off at the gateway and at the Authority Server', () => {
  let recordId = '';

  it('the records connector shipped with the gateway gates delete_record on delete_access', () => {
    const del = (SHIPPED.toolGating as { overrides: Record<string, { boundField?: string; requiredValue?: string; staticExecution?: { action_type?: string } }> }).overrides.delete_record;
    expect(del).toMatchObject({ boundField: 'delete_access', requiredValue: 'allowed', staticExecution: { action_type: 'delete' } });
  });

  it('1. through the gateway: delete_record is refused by the gateway, no ticket is asked for', async () => {
    const made = await callText('records__create_record', { type: 'note', title: 'Old note', content: 'to be archived, never deleted' });
    expect(made.isError, made.text).toBe(false);
    recordId = recordIdOf(made.text);
    const before = (await ticketsOfMandate()).length;
    const del = await callText('records__delete_record', { id: recordId });
    expect(del.isError, del.text).toBe(true);
    expect(del.text, 'nothing ran').not.toMatch(/\) deleted\./);
    expect((await ticketsOfMandate()).length, 'no ticket for the refused delete').toBe(before);
  });

  it('2. through the gateway: archive_record (its switch is on) runs with a ticket', async () => {
    const before = (await ticketsOfMandate()).length;
    const arch = await callText('records__archive_record', { id: recordId });
    expect(arch.isError, arch.text).toBe(false);
    const after = await ticketsOfMandate();
    expect(after.length, 'one ticket for the archive').toBe(before + 1);
  });

  it('3. straight at the Authority Server: a ticket for `delete` is refused (BOUND_EXCEEDED, delete_access); one for `archive` is signed', async () => {
    const before = (await ticketsOfMandate()).length;
    const del = await sp.postTicket(apiKey, {
      authorizationId, boundsHash, profileId: PROFILE_ID, action: 'records__delete_record', actionType: 'delete', executionContext: {},
    });
    expect(del.status, JSON.stringify(del.body)).toBe(403);
    expect(codeOf(del.body), JSON.stringify(del.body)).toBe('BOUND_EXCEEDED');
    expect((del.body as { errors?: Array<{ field?: string; actual?: unknown }> }).errors?.[0], JSON.stringify(del.body)).toMatchObject({ field: 'delete_access', actual: 'none' });
    expect((await ticketsOfMandate()).length, 'no ticket for delete').toBe(before);

    const arch = await sp.postTicket(apiKey, {
      authorizationId, boundsHash, profileId: PROFILE_ID, action: 'records__archive_record', actionType: 'archive', executionContext: {},
    });
    expect(arch.status, `the same request for an allowed action is signed: ${JSON.stringify(arch.body)}`).toBe(201);
  });

  it('4. straight at the Authority Server: a proposal for `delete` is refused when it is filed', async () => {
    const res = await fetch(`${SP_URL}/api/proposals`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'x-api-key': apiKey },
      body: JSON.stringify({
        authorization_id: authorizationId, profile_id: PROFILE_ID, tool: 'records__delete_record', tool_args: { id: recordId },
        execution_context: {}, actionType: 'delete',
      }),
    });
    const body = (await res.json().catch(() => ({}))) as Record<string, any>;
    expect(res.status, JSON.stringify(body)).toBe(403);
    expect(codeOf(body), JSON.stringify(body)).toBe('BOUND_EXCEEDED');
    expect(body.errors?.[0]?.field, JSON.stringify(body)).toBe('delete_access');
  });
});

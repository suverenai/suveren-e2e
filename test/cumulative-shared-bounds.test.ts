/**
 * A cumulative bound counts every action type it governs, on the real stack.
 *
 * protocol.md (0.8), Bounds Schema rule 7 and Cumulative Tracking rule 4: a
 * bound counts the action types its `appliesTo` names. A daily count over
 * [write, delete] is therefore ONE budget: two writes and one delete use up a
 * limit of 3, and neither a fourth write nor a second delete may follow. The
 * Authority Server used to count each action type on its own, so the same
 * three calls left room for two more of each.
 *
 * No published hap-profiles profile has a cumulative bound over more than one
 * action type, so this test authors a throwaway profile and has the Authority
 * Server serve it from a configured profile source (profilesDirWithFixtures).
 * The calls go through the REAL gateway to the real @humanagencyp/crm-mcp
 * connector (credential-free, local SQLite), the same way
 * per-transaction-required-for.test.ts does. `setup` is governed by its own
 * bound and must keep working after the shared budget is spent.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import {
  hashGateContent,
  hashExecutionContext,
  computeBoundsHash,
  computeScopeHash,
  computeProfileHash,
} from '../src/helpers/crypto.js';
import { e2ePort } from '../src/helpers/ports.js';
import { PROFILES_DIR } from '../src/helpers/gateway-stack.js';
import { localProfilesForAs, profilesDirWithFixtures } from '../src/helpers/local-profiles.js';

const SP_PORT = e2ePort(18210);
const GW_PORT = e2ePort(18211);
const SP_URL = `http://localhost:${SP_PORT}`;
const GW_URL = `http://localhost:${GW_PORT}`;

const BOUNDS_KEY_ORDER = ['profile', 'shared_daily_max', 'setup_daily_max'];
const GATE_CONTENT = { intent: 'E2E fixture: one daily count shared by write and delete.' };

/** An E2E-only profile: one daily count over write AND delete, a separate one over setup. */
function testProfile(id: string) {
  return {
    id,
    name: 'E2E shared cumulative fixture',
    version: '1.0',
    description: 'Throwaway fixture profile: a cumulative count over two action types. Not a published hap-profiles profile.',
    boundsSchema: {
      actionTypes: ['write', 'delete', 'setup'],
      keyOrder: BOUNDS_KEY_ORDER,
      fields: {
        profile: { type: 'string', required: true },
        shared_daily_max: {
          type: 'number',
          required: true,
          displayName: 'Changes and removals per day',
          description: 'One daily count over write and delete (test fixture).',
          unit: 'count',
          boundType: { kind: 'cumulative_count', window: 'daily' },
          appliesTo: ['write', 'delete'],
        },
        setup_daily_max: {
          type: 'number',
          required: true,
          displayName: 'Setup calls per day',
          description: 'Daily count over setup (test fixture).',
          unit: 'count',
          boundType: { kind: 'cumulative_count', window: 'daily' },
          appliesTo: ['setup'],
        },
      },
    },
    scopeSchema: { keyOrder: [], fields: {} },
    executionContextSchema: {
      fields: {
        action_type: {
          source: 'declared',
          description: 'write, delete or setup',
          required: true,
          constraint: { type: 'string', enforceable: ['enum'] },
        },
      },
    },
    requiredGates: ['intent'],
    ttl: { default: 3600, max: 86400 },
  };
}

function crmIntegration(profileShortName: string) {
  return {
    id: 'crm',
    name: 'CRM',
    command: 'npx',
    // Pinned, not @latest: a connector release must not change this suite silently.
    args: ['-y', '@humanagencyp/crm-mcp@1.4.1'],
    envKeys: {},
    profile: profileShortName,
    enabled: true,
    toolGating: {
      default: { executionMapping: {}, staticExecution: {} },
      overrides: {
        create_contact: { executionMapping: {}, staticExecution: { action_type: 'setup' } },
        create_deal: { executionMapping: {}, staticExecution: { action_type: 'write' } },
        delete_contact: { executionMapping: {}, staticExecution: { action_type: 'delete' } },
      },
    },
  };
}

const pm = new ProcessManager();
const sp = new SPClient(SP_URL);
const gw = new GatewayClient(GW_URL);
const work = mkdtempSync(join(tmpdir(), 'hap-e2e-shared-cumulative-'));

let mcpClient: Client;
let apiKey: string;
let profileId: string;
let authorizationId: string;
let boundsHash: string;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function call(tool: string, args: Record<string, unknown>) {
  const r = await mcpClient.callTool({ name: tool, arguments: args });
  const text = (r.content as Array<{ text?: string }>)?.map((c) => c.text ?? '').join('\n') ?? '';
  return { denied: r.isError === true, text, json: (() => { try { return JSON.parse(text); } catch { return null; } })() };
}

async function newContact(name: string): Promise<string> {
  const r = await call('crm__create_contact', { name, type: 'customer' });
  expect(r.denied).toBe(false);
  return r.json.id as string;
}

beforeAll(async () => {
  pm.buildGateway();
  profileId = 'e2e.test/fixtures/shared-cumulative-fixture@1.0';
  const asProfiles = localProfilesForAs(profilesDirWithFixtures(PROFILES_DIR, [testProfile(profileId)]));
  await pm.startSP(SP_PORT, { cwd: asProfiles.cwd, env: asProfiles.env });

  const user = await sp.register('Shared cumulative E2E', `shared-cumulative-${Date.now()}@test.local`);
  apiKey = user.apiKey;
  const did = user.user.did;
  const groupId = await sp.getPersonalGroupId(apiKey);

  // The gateway's Gatekeeper resolves profiles from its own registry, not from the AS.
  const profilesDir = join(work, 'profiles');
  mkdirSync(profilesDir, { recursive: true });
  writeFileSync(join(profilesDir, 'profile.json'), JSON.stringify(testProfile(profileId)));
  writeFileSync(join(profilesDir, 'index.json'), JSON.stringify({
    repository: 'e2e-fixture',
    profiles: { [profileId]: 'profile.json' },
  }));

  await pm.startGateway({ simulation: true, port: GW_PORT, spUrl: SP_URL, spApiKey: apiKey, profilesDir });
  await gw.configure({ sessionCookie: 'shared-cumulative-e2e', apiKey });

  const bounds = { profile: profileId, shared_daily_max: 3, setup_daily_max: 100 };
  boundsHash = computeBoundsHash(bounds, BOUNDS_KEY_ORDER);
  const contextHash = computeScopeHash({}, []);
  const att = await sp.submitMandate(apiKey, {
    profile_id: profileId,
    profile_hash: computeProfileHash({ ...testProfile(profileId), id: profileId }),
    group_id: groupId,
    bounds,
    bounds_hash: boundsHash,
    scope_hash: contextHash,
    domain: 'owner',
    did,
    commitment_mode: 'automatic',
    gate_content_hashes: hashGateContent(GATE_CONTENT),
    execution_context_hash: hashExecutionContext({ profile: profileId, domain: 'owner' }),
  });
  authorizationId = att.authorization_id;
  await gw.pushGateContent({ authorizationId, boundsHash, contextHash, context: {} }, profileId, GATE_CONTENT);

  await sleep(500);

  const shortName = profileId.split('/').pop()!.replace(/@.*$/, '');
  const added = await gw.addIntegration(crmIntegration(shortName));
  expect(added.ok).toBe(true);
  expect(added.tools.some((t: string) => t.startsWith('crm__'))).toBe(true);

  await sleep(5_000); // npx download + crm-mcp init

  mcpClient = new Client({ name: 'hap-shared-cumulative-e2e', version: '0.1.0' }, { capabilities: {} });
  await mcpClient.connect(new SSEClientTransport(new URL(`${GW_URL}/sse`)));
}, 180_000);

afterAll(async () => {
  if (mcpClient) { try { await mcpClient.close(); } catch { /* ignore */ } }
  await pm.killAll();
  rmSync(work, { recursive: true, force: true });
}, 30_000);

describe('one cumulative bound over [write, delete], through the real gateway', () => {
  it('two writes and one delete use up a limit of 3; a further write and a further delete are refused', async () => {
    const keep = await newContact('Shared budget keep'); // setup: its own bound
    const gone = await newContact('Shared budget gone');
    const gone2 = await newContact('Shared budget gone 2');

    const w1 = await call('crm__create_deal', { contact_id: keep, contact_type: 'customer', title: 'one' });
    expect(w1.denied).toBe(false);
    const w2 = await call('crm__create_deal', { contact_id: keep, contact_type: 'customer', title: 'two' });
    expect(w2.denied).toBe(false);
    const d1 = await call('crm__delete_contact', { id: gone, revision: 1, contact_type: 'customer' });
    expect(d1.denied).toBe(false); // the third use of the shared bound

    const w3 = await call('crm__create_deal', { contact_id: keep, contact_type: 'customer', title: 'three' });
    expect(w3.denied).toBe(true);
    expect(w3.text).toMatch(/shared_daily_max|limit|exceed/i);
    const d2 = await call('crm__delete_contact', { id: gone2, revision: 1, contact_type: 'customer' });
    expect(d2.denied).toBe(true);
    expect(d2.text).toMatch(/shared_daily_max|limit|exceed/i);
  }, 120_000);

  it('the Authority Server refuses a direct write ticket with CUMULATIVE_LIMIT_EXCEEDED', async () => {
    const result = await sp.postTicket(apiKey, {
      authorizationId,
      boundsHash,
      profileId,
      action: 'crm__create_deal',
      actionType: 'write',
      executionContext: { action_type: 'write' },
      idempotencyKey: `shared-${Date.now()}`,
    });
    expect(result.status).toBe(403);
    expect((result.body.errors as Array<Record<string, unknown>>)[0].code).toBe('CUMULATIVE_LIMIT_EXCEEDED');
  });

  it('setup has its own bound and keeps working after the shared budget is spent', async () => {
    const r = await call('crm__create_contact', { name: 'Still allowed', type: 'customer' });
    expect(r.denied).toBe(false);
  });
});

describe('what the gateway shows as used', () => {
  const shortName = () => profileId.split('/').pop()!.replace(/@.*$/, '');
  const usageOf = async (field: string) => {
    const body = (await sp.getAuthorizationSummary(apiKey, authorizationId)).body;
    const rows = (body.cumulative_usage as Array<{ field: string; used: number }>).filter((u) => u.field === field);
    expect(rows.length).toBeGreaterThan(0);
    expect(new Set(rows.map((r) => r.used)).size).toBe(1); // every action type of one bound reads the same count
    return rows[0].used;
  };

  it("list-authorizations shows the Authority Server's count of the shared bound", async () => {
    expect(await usageOf('shared_daily_max')).toBe(3);
    const text = (await call('list-authorizations', { domain: shortName() })).text;
    expect(text).toMatch(/Changes and removals per day:\s+3 \/ 3/);
  });

  it("and counts tickets this gateway never saw, which its own log cannot", async () => {
    // Four setup calls ran through this gateway above; one more goes straight to the Authority Server.
    expect(await usageOf('setup_daily_max')).toBe(4);
    const direct = await sp.postTicket(apiKey, {
      authorizationId,
      boundsHash,
      profileId,
      action: 'crm__create_contact',
      actionType: 'setup',
      executionContext: { action_type: 'setup' },
      idempotencyKey: `shared-direct-${Date.now()}`,
    });
    expect(direct.status).toBe(201);
    expect(await usageOf('setup_daily_max')).toBe(5);
    const text = (await call('list-authorizations', { domain: shortName() })).text;
    expect(text).toMatch(/Setup calls per day:\s+5 \/ 100/);
    expect(text).not.toMatch(/Setup calls per day:\s+4 \/ 100/);
  });
});

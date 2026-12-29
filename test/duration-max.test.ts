/**
 * A mandate's duration is bounded by its profile's `ttl.max` and never cut silently (owner's live gateway 0.58.0,
 * 2026-12-29: a Setup mandate asked for 365 days was signed for 30 days without a word). Owner decision the same day:
 * Setup (delegation@0.7) may last up to 365 days.
 *
 * Real stack: Authority Server, control plane, MCP server, the loaded hap-profiles (CI input profiles_ref). Generic:
 * every maximum is read from the newest profile in that checkout, never a pinned number — except the one check that
 * delegation 0.7 and later allow a year, which is the owner's decision.
 *
 * What must hold:
 * - the page's sign route signs a Setup mandate for exactly the maximum, under the newest Setup version;
 * - one day more is refused with the reason (code duration_too_long), and nothing is created;
 * - the AI's setup__create_mandate asking for more than the target profile allows is refused with the reason,
 *   before anything is proposed.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import { hashGateContent, hashExecutionContext, computeBoundsHash, computeScopeHash } from '../src/helpers/crypto.js';
import { ControlPlaneClient, newSecret, startControlPlane, startMcpServer, textOf, PROFILES_DIR, type StackOptions } from '../src/helpers/gateway-stack.js';
import { profileHashFor, newestProfileId, loadProfile } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';

const AS_PORT = e2ePort(17630);
const CP_PORT = e2ePort(17631);
const MCP_PORT = e2ePort(17632);
const AS_URL = `http://localhost:${AS_PORT}`;
const CP_URL = `http://localhost:${CP_PORT}`;
const DAY = 86400;

const SETUP = newestProfileId('delegation', PROFILES_DIR);
const SETUP_PROFILE = loadProfile(SETUP, PROFILES_DIR) as { ttl: { max: number }; boundsSchema: { keyOrder: string[] }; scopeSchema: { keyOrder: string[] } };
const SETUP_VERSION = SETUP.slice(SETUP.lastIndexOf('@') + 1).split('.').map(Number);
// The AI's target: Customers, a profile the Setup mandate below allows.
const TARGET = newestProfileId('customers', PROFILES_DIR);
const TARGET_MAX = (loadProfile(TARGET, PROFILES_DIR) as { ttl: { max: number } }).ttl.max;

const pm = new ProcessManager();
const sp = new SPClient(AS_URL);
const dataDir = mkdtempSync(join(tmpdir(), 'hap-e2e-duration-'));
const stack: StackOptions = {
  dataDir, ports: { cp: CP_PORT, mcp: MCP_PORT }, secret: newSecret(), asUrl: AS_URL,
  extraEnv: { SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1' },
};
const cp = new ControlPlaneClient(CP_URL);
const mcpInternal = new GatewayClient(`http://localhost:${MCP_PORT}`, stack.secret);

let anna: { apiKey: string; user: { id: string; did: string } };
let agent: Client;

async function as(method: string, path: string, apiKey: string) {
  const res = await fetch(`${AS_URL}${path}`, { method, headers: { 'X-API-Key': apiKey } });
  return { status: res.status, body: await res.json().catch(() => ({})) as any };
}
async function activeMandates(): Promise<Array<{ authorization_id: string; profileId: string; mandates: Array<{ expiresAt: unknown }> }>> {
  return (await as('GET', '/api/mandates/mine?status=active', anna.apiKey)).body.mandates ?? [];
}
async function pendingCount(): Promise<number> {
  return ((await as('GET', '/api/proposals?domain=owner', anna.apiKey)).body.proposals ?? []).filter((p: { status: string }) => p.status === 'pending').length;
}
/** Unix seconds from whatever the Authority Server lists (seconds, milliseconds or an ISO date). */
function seconds(v: unknown): number {
  if (typeof v === 'number') return v > 1e12 ? Math.floor(v / 1000) : v;
  return Math.floor(Date.parse(String(v)) / 1000);
}
async function signOnPage(ttlSeconds: number) {
  const res = await fetch(`${CP_URL}/api/mandate/sign`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': anna.apiKey },
    body: JSON.stringify({
      team: 'personal', profile: 'delegation', mode: 'review', ttlSeconds, title: 'Setup',
      limits: { read_access: 'unlimited', brief_daily_max: 5, mandate_daily_max: 10 },
      scope: { allowed_profiles: 'customers', allowed_modes: 'review' },
      intent: 'E2E: the AI may propose Customers mandates; each waits for approval.', discloseIdentity: false,
    }),
  });
  return { status: res.status, body: await res.json().catch(() => ({})) as any };
}

describe('a duration above the profile maximum is refused, never cut (real stack)', () => {
  beforeAll(async () => {
    pm.buildGateway();
    await pm.startSP(AS_PORT);
    anna = await sp.register('Anna Duration', `anna-duration-${Date.now()}@test.local`);
    await startControlPlane(pm, stack);
    await startMcpServer(pm, stack);
    const login = await cp.login(anna.apiKey);
    expect(login.status, JSON.stringify(login.body)).toBe(200);
  }, 300_000);

  afterAll(async () => {
    if (agent) await agent.close().catch(() => {});
    await pm.killAll();
    rmSync(dataDir, { recursive: true, force: true });
  }, 30_000);

  it('Setup 0.7 and later may last a year (owner decision 2026-12-29)', () => {
    if (SETUP_VERSION[0] === 0 && SETUP_VERSION[1] < 7) return; // a profiles checkout before delegation@0.7
    expect(SETUP_PROFILE.ttl.max).toBeGreaterThanOrEqual(365 * DAY);
  });

  it('the page signs a Setup mandate for exactly the maximum, under the newest Setup version', async () => {
    const before = Math.floor(Date.now() / 1000);
    const r = await signOnPage(SETUP_PROFILE.ttl.max);
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    const row = (await activeMandates()).find((m) => m.authorization_id === r.body.authorizationId);
    expect(row, 'the signed mandate is active').toBeTruthy();
    expect(row!.profileId).toBe(SETUP);
    const end = seconds(row!.mandates[0].expiresAt);
    expect(end - before).toBeGreaterThanOrEqual(SETUP_PROFILE.ttl.max - 60);
    expect(end - before).toBeLessThanOrEqual(SETUP_PROFILE.ttl.max + 60);
  }, 60_000);

  it('one day more is refused with the reason, and nothing is created', async () => {
    const count = (await activeMandates()).length;
    const r = await signOnPage(SETUP_PROFILE.ttl.max + DAY);
    expect(r.status, JSON.stringify(r.body)).toBe(422);
    expect(r.body.code).toBe('duration_too_long');
    expect(r.body.message).toMatch(/is too long: .* can last at most /);
    expect((await activeMandates()).length).toBe(count);
  }, 60_000);

  it('the AI asking for more than the target profile allows is refused before anything is proposed', async () => {
    // A Setup mandate on the newest version that lets the AI propose Customers mandates.
    const groupId = await sp.getPersonalGroupId(anna.apiKey);
    const bounds = { profile: SETUP, read_access: 'unlimited', brief_daily_max: 5, mandate_daily_max: 10 };
    const scope = { allowed_profiles: 'customers', allowed_modes: 'review' };
    const boundsHash = computeBoundsHash(bounds, SETUP_PROFILE.boundsSchema.keyOrder);
    const contextHash = computeScopeHash(scope, SETUP_PROFILE.scopeSchema.keyOrder);
    const gate = { intent: 'E2E: the AI may propose Customers mandates in review mode.' };
    const att = await sp.submitMandate(anna.apiKey, {
      profile_id: SETUP, profile_hash: profileHashFor(SETUP, PROFILES_DIR), group_id: groupId, bounds,
      bounds_hash: boundsHash, scope_hash: contextHash, domain: 'owner', did: anna.user.did, commitment_mode: 'review',
      gate_content_hashes: hashGateContent(gate), execution_context_hash: hashExecutionContext({ m: 'duration-max' }),
    });
    await mcpInternal.pushGateContent({ authorizationId: att.authorization_id, boundsHash, contextHash, context: scope }, SETUP, gate);
    await new Promise((r) => setTimeout(r, 1_500));
    agent = new Client({ name: 'duration-agent', version: '1.0.0' }, { capabilities: {} });
    await agent.connect(new SSEClientTransport(new URL(`http://localhost:${MCP_PORT}/sse`)));

    const before = await pendingCount();
    const asked = TARGET_MAX + DAY;
    const r = await agent.callTool({
      name: 'setup__create_mandate',
      arguments: {
        profile: 'customers', mode: 'review', duration_hours: asked / 3600, title: 'CRM',
        limits: { read_access: 'unlimited', export_access: 'none', write_daily_max: 5, delete_daily_max: 0, setup_daily_max: 0 },
        scope: { contact_type: 'customer' }, intent: 'Why — keep customer records current.',
      },
    });
    const text = textOf(r);
    expect(r.isError, text).toBe(true);
    expect(text).toMatch(/is too long: .* can last at most /);
    expect(text).toContain(`duration_hours ${Math.floor(TARGET_MAX / 3600)}`);
    expect(await pendingCount()).toBe(before);
  }, 90_000);
});

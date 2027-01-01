/**
 * Deferred Commitment Tests — verifies the propose/commit flow via MCP.
 *
 * Agent calls tool → gateway creates proposal → user commits → auto-execution.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { ProcessManager } from '../src/helpers/process-manager';
import { SPClient } from '../src/helpers/sp-client';
import { GatewayClient } from '../src/helpers/gateway-client';
import { canonicalize } from '@humanagencyp/hap-core';
import { computeBoundsHash, computeScopeHash, hashGateContent, sha256Hash } from '../src/helpers/crypto';
import { PROFILE_V07, profileHashFor } from '../src/helpers/profiles';
import { e2ePort } from '../src/helpers/ports.js';

const PROFILES_DIR = `${process.cwd()}/../hap-profiles`;

const SP_PORT = e2ePort(16400);
const GW_PORT = e2ePort(16430);
const pm = new ProcessManager();
let sp: SPClient;
let gw: GatewayClient;
let apiKey: string;
let userDid: string;
let mcpClient: Client;
let boundsHash: string;
let groupId: string;

beforeAll(async () => {
  pm.buildGateway();
  await pm.startSP(SP_PORT);
  sp = new SPClient(`http://localhost:${SP_PORT}`);

  const user = await sp.register('DeferUser', `deferuser-${Date.now()}@test.com`);
  apiKey = user.apiKey;
  userDid = user.user.did;
  groupId = await sp.getPersonalGroupId(apiKey);

  await pm.startGateway({
    simulation: true,
    port: GW_PORT,
    spUrl: `http://localhost:${SP_PORT}`,
    spApiKey: apiKey,
    profilesDir: `${process.cwd()}/../hap-profiles`,
  });
  gw = new GatewayClient(`http://localhost:${GW_PORT}`);
  await gw.configure({ sessionCookie: `api-key=${apiKey}`, apiKey });

  // Create authorization with deferred commitment
  const profile = PROFILE_V07.customers;
  const path = profile;
  const bounds = {
    profile, read_access: 'unlimited', export_access: 'none',
    write_daily_max: 10, delete_daily_max: 5, setup_daily_max: 0,
  };
  boundsHash = computeBoundsHash(bounds, ['profile', 'read_access', 'export_access', 'write_daily_max', 'delete_daily_max', 'setup_daily_max']);
  const contextHash = computeBoundsHash({}, []);
  const gateHashes = hashGateContent({ intent: 'test' }); // customers profile uses the intent gate

  const att = await sp.submitMandate(apiKey, {
    profile_id: profile,
    profile_hash: profileHashFor(profile, PROFILES_DIR),
    group_id: groupId,
    domain: 'owner',
    did: userDid,
    bounds,
    bounds_hash: boundsHash,
    scope_hash: contextHash,
    gate_content_hashes: gateHashes,
    commitment_mode: 'review',
  });

  await gw.pushGateContent(
    { authorizationId: att.authorization_id, boundsHash, contextHash, context: {} },
    path,
    { intent: 'test' },
  );

  // The crm tools must exist before the MCP client connects and snapshots the
  // tool list. A fixed sleep used to suffice only because installs blocked the
  // event loop; now that they are async (needed on Windows, and to keep the
  // server responsive), a cold npm install of crm-mcp runs ~12s.
  await gw.waitForIntegration('crm');
  await new Promise(r => setTimeout(r, 2_000));

  const transport = new SSEClientTransport(new URL(`http://localhost:${GW_PORT}/sse`));
  mcpClient = new Client({ name: 'test-agent', version: '1.0.0' }, { capabilities: {} });
  await mcpClient.connect(transport);
}, 120_000);

afterAll(async () => {
  if (mcpClient) { try { await mcpClient.close(); } catch { /* */ } }
  await pm.killAll();
});

describe('Deferred Commitment', () => {
  let proposalId: string;
  const ARGS = { name: 'Deferred Contact', type: 'customer' };

  it('tool call with deferred commitment returns proposal', async () => {
    const result = await mcpClient.callTool({
      name: 'crm__create_contact',
      arguments: ARGS,
    });
    const text = (result.content as Array<{ text: string }>)[0].text;
    expect(text).toContain('Awaiting commitment');
    expect(text).toContain('Proposal ID');

    // Extract proposal ID
    const match = text.match(/Proposal ID: ([a-f0-9]+)/);
    expect(match).toBeTruthy();
    proposalId = match![1];
  });

  it('check-pending-commitments shows the proposal', async () => {
    const result = await mcpClient.callTool({
      name: 'check-pending-commitments',
      arguments: { proposal_id: proposalId },
    });
    const text = (result.content as Array<{ text: string }>)[0].text;
    expect(text).toMatch(/pending/i); // wording moved to 'PENDING' in gateway 08d9360 (2026-08-03)
  });

  const commit = (extra: Record<string, unknown>) => fetch(`http://localhost:${SP_PORT}/api/proposals/${proposalId}/resolve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
    body: JSON.stringify({ action: 'commit', domain: 'owner', ...extra }),
  });

  it('a decision without the fingerprint of what was decided on is refused, and the proposal stays pending', async () => {
    // content/0.8/protocol.md, Proposals, rule 8: "A decision ... MUST carry that fingerprint".
    const res = await commit({});
    expect(res.ok).toBe(false);
    expect(((await res.json()) as { errors: Array<{ code: string }> }).errors[0].code).toBe('PROPOSAL_CONTENT_MISMATCH');
    const now = await fetch(`http://localhost:${SP_PORT}/api/proposals/${proposalId}`, { headers: { 'X-API-Key': apiKey } });
    expect(((await now.json()) as { proposal: { status: string } }).proposal.status).toBe('pending');
  });

  it('commit the proposal via SP API', async () => {
    // The fingerprint is worked out here from the AI's arguments, not read back from the server (Proposals, rule 4).
    const res = await commit({ proposalContentHash: sha256Hash(canonicalize(ARGS)) });
    expect(res.ok).toBe(true);
    const data = await res.json();
    expect(data.status).toBe('committed');
  });

  it('auto-execution runs within 10 seconds', async () => {
    // Wait for the auto-execution poll loop (5s interval)
    await new Promise(r => setTimeout(r, 10_000));

    // Check proposal status
    const result = await mcpClient.callTool({
      name: 'check-pending-commitments',
      arguments: { proposal_id: proposalId },
    });
    const text = (result.content as Array<{ text: string }>)[0].text;
    // Should show executed or the proposal should be gone from pending
    expect(text).toMatch(/executed|not found/i);
  }, 15_000);

  it('immediate commitment tool call executes directly', async () => {
    // A second mandate WITHOUT deferred commitment (automatic), for the lead
    // contacts only. The gateway is in simulation mode (the practice CRM is
    // its downstream), where the real records connector is paused by design —
    // so the immediate-execution check runs on the same practice CRM, under a
    // narrower scope that selection prefers over the review mandate above.
    const profile = PROFILE_V07.customers;
    const path = profile;
    const bounds = {
      profile, read_access: 'unlimited', export_access: 'none',
      write_daily_max: 10, delete_daily_max: 5, setup_daily_max: 0,
    };
    const bh = computeBoundsHash(bounds, ['profile', 'read_access', 'export_access', 'write_daily_max', 'delete_daily_max', 'setup_daily_max']);
    const scope = { contact_type: 'lead' };
    const ch = computeScopeHash(scope, ['contact_type']);
    const gh = hashGateContent({ intent: 'test' });

    const att2 = await sp.submitMandate(apiKey, {
      profile_id: profile,
      profile_hash: profileHashFor(profile, PROFILES_DIR),
      group_id: groupId,
      domain: 'owner',
      did: userDid,
      bounds,
      bounds_hash: bh,
      scope_hash: ch,
      gate_content_hashes: gh,
      commitment_mode: 'automatic', // immediate
    });

    await gw.pushGateContent(
      { authorizationId: att2.authorization_id, boundsHash: bh, contextHash: ch, context: scope },
      path,
      { intent: 'test' },
    );

    await new Promise(r => setTimeout(r, 2_000));

    // Reconnect to get updated tools
    await mcpClient.close();
    const transport = new SSEClientTransport(new URL(`http://localhost:${GW_PORT}/sse`));
    mcpClient = new Client({ name: 'test-agent', version: '1.0.0' }, { capabilities: {} });
    await mcpClient.connect(transport);

    // The CRM tool should execute immediately (no proposal)
    const result = await mcpClient.callTool({
      name: 'crm__create_contact',
      arguments: { name: 'Test Note', type: 'lead' },
    });
    expect(result.isError).toBeFalsy();
    const text = (result.content as Array<{ text: string }>)[0].text;
    expect(text).toContain('Test Note');
    expect(text).not.toContain('Awaiting commitment');
  });
});

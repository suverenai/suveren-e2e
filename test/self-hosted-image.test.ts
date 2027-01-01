/**
 * The shipped self-hosted Authority Server issues a ticket a real gateway accepts — with nothing from the test
 * harness in between.
 *
 * Runs only with E2E_AS_MODE=image (src/helpers/as-image.ts): the Authority Server is the container image, started
 * as the install kit starts it (self-hosted edition, key file, its own public address and company name, migrations and
 * the first administrator made by the image's own `suveren-as` command). Everything this suite does is a path a
 * company that installs the image has:
 *
 *   - no public registration (POST /api/auth/register is 404 self-hosted);
 *   - the administrator `suveren-as create-admin` made signs in to a gateway built from source, which pins the
 *     server's signing key;
 *   - the administrator leads the company team `create-admin` made (a self-hosted server is team only; an older image
 *     made no team, and then the administrator makes one) and is its owner and its approver;
 *   - a review-mode mandate, an AI's write becomes a proposal, the approver approves it, the gateway executes;
 *   - the ticket the gateway archived verifies with hap-core against the key the server publishes at /api/as/pubkey,
 *     and names the company as its issuer.
 *
 * Source mode (the default) skips it, loudly: the same flow against the checkout is covered by deferred-commitment,
 * report-e2e and wire-switch-v07.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { encodeDidKey, verifyTicketSignature, type TicketPayload } from '@humanagencyp/hap-core';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import { ControlPlaneClient, PROFILES_DIR, operatorTeamId, readPairingFile, seedOperator } from '../src/helpers/gateway-stack.js';
import { AS_IMAGE_MODE, IMAGE_ISSUER_NAME } from '../src/helpers/as-image.js';
import { computeBoundsHash, computeScopeHash, hashGateContent } from '../src/helpers/crypto.js';
import { PROFILE_V07, profileHashFor } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';
import { fingerprintAt } from '../src/helpers/proposal-decision.js';

const AS_PORT = e2ePort(18460);
const MCP_PORT = e2ePort(18461);
const CP_PORT = e2ePort(18462);
const AS_URL = `http://localhost:${AS_PORT}`;
const PROFILE = PROFILE_V07.customers;
const BOUNDS_KEYS = ['profile', 'read_access', 'export_access', 'write_daily_max', 'delete_daily_max', 'setup_daily_max'];

if (!AS_IMAGE_MODE) console.error('[E2E] self-hosted-image: SKIPPED — runs only with E2E_AS_MODE=image.');

describe.skipIf(!AS_IMAGE_MODE)('the self-hosted image issues a ticket a real gateway accepts', () => {
  const pm = new ProcessManager();
  const sp = new SPClient(AS_URL);
  const cp = new ControlPlaneClient(`http://localhost:${CP_PORT}`);
  let admin: { id: string; apiKey: string; did: string };
  let publicKeyHex = '';
  let groupId = '';
  let agent: Client | null = null;
  let proposalId = '';

  beforeAll(async () => {
    pm.buildGateway();
    await pm.startSP(AS_PORT);
    admin = seedOperator(AS_URL);
    publicKeyHex = ((await (await fetch(`${AS_URL}/api/as/pubkey`)).json()) as { publicKey: string }).publicKey;
  }, 180_000);

  afterAll(async () => {
    if (agent) await agent.close().catch(() => {});
    await pm.killAll();
  }, 60_000);

  it('runs as the self-hosted edition: healthy, every migration applied, no public registration', async () => {
    const health = (await (await fetch(`${AS_URL}/api/health`)).json()) as { status: string; migrations: { applied: number; expected: number } };
    expect(health.status).toBe('ok');
    expect(health.migrations.applied).toBe(health.migrations.expected);
    const reg = await fetch(`${AS_URL}/api/auth/register`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'x', email: `x-${Date.now()}@e2e.test` }),
    });
    expect(reg.status).toBe(404);
  });

  it('the administrator create-admin made signs in to a gateway, which pins the server\'s key', async () => {
    await pm.startGateway({
      simulation: true, // the practice CRM is the downstream system
      port: MCP_PORT, cpPort: CP_PORT, spUrl: AS_URL, spApiKey: admin.apiKey, profilesDir: PROFILES_DIR,
    });
    expect(readPairingFile(pm.getDataDir())?.publicKeyHex).toBe(publicKeyHex);
  }, 120_000);

  it('the administrator grants a review-mode mandate in the company team', async () => {
    groupId = (await operatorTeamId(AS_URL, admin.apiKey)) ?? (await sp.createGroup(admin.apiKey, `self-hosted e2e ${Date.now()}`)).group.id;
    await sp.setMemberDomains(admin.apiKey, groupId, admin.id, ['owner']);
    await sp.setProfileConfig(admin.apiKey, groupId, PROFILE, { approvers: [admin.id] });

    const bounds = { profile: PROFILE, read_access: 'unlimited', export_access: 'none', write_daily_max: 10, delete_daily_max: 5, setup_daily_max: 0 };
    const boundsHash = computeBoundsHash(bounds, BOUNDS_KEYS);
    const scopeHash = computeScopeHash({}, []);
    const gate = { intent: 'self-hosted image e2e' };
    const m = await sp.submitMandate(admin.apiKey, {
      profile_id: PROFILE,
      profile_hash: profileHashFor(PROFILE, PROFILES_DIR),
      group_id: groupId,
      domain: 'owner',
      did: admin.did,
      bounds,
      bounds_hash: boundsHash,
      scope_hash: scopeHash,
      gate_content_hashes: hashGateContent(gate),
      commitment_mode: 'review',
    });
    const gw = new GatewayClient(`http://localhost:${MCP_PORT}`);
    await gw.pushGateContent({ authorizationId: m.authorization_id, boundsHash, contextHash: scopeHash, context: {} }, PROFILE, gate);
    await gw.waitForIntegration('crm');
  }, 120_000);

  it('an AI\'s write becomes a proposal; the approver approves it; the gateway executes it', async () => {
    agent = new Client({ name: 'self-hosted-image-agent', version: '1.0.0' }, { capabilities: {} });
    await agent.connect(new SSEClientTransport(new URL(`http://localhost:${MCP_PORT}/sse`)));
    const r = await agent.callTool({ name: 'crm__create_contact', arguments: { name: 'Self-hosted Contact', type: 'customer' } });
    const text = (r.content as Array<{ text: string }>)[0].text;
    expect(text).toContain('Awaiting commitment');
    proposalId = /Proposal ID: ([a-f0-9]+)/.exec(text)?.[1] ?? '';
    expect(proposalId, text).not.toBe('');

    // The domain that decides is the one the proposal names (in a team: the approver's).
    const shown = (await (await fetch(`${AS_URL}/api/proposals/${proposalId}`, { headers: { 'X-API-Key': admin.apiKey } })).json()) as { proposal: { pendingDomains: string[] } };
    expect(shown.proposal.pendingDomains).toHaveLength(1);
    const res = await fetch(`${AS_URL}/api/proposals/${proposalId}/resolve`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': admin.apiKey },
      body: JSON.stringify({ action: 'commit', domain: shown.proposal.pendingDomains[0], proposalContentHash: await fingerprintAt(AS_URL, admin.apiKey, proposalId) }),
    });
    expect(res.status, await res.clone().text()).toBe(200);
    expect(((await res.json()) as { status: string }).status).toBe('committed');

    const deadline = Date.now() + 30_000;
    let last = '';
    while (Date.now() < deadline) {
      const c = await agent.callTool({ name: 'check-pending-commitments', arguments: { proposal_id: proposalId } });
      last = (c.content as Array<{ text: string }>)[0].text;
      if (/executed/i.test(last)) break;
      await new Promise((r2) => setTimeout(r2, 1_000));
    }
    expect(last).toMatch(/executed/i);
  }, 90_000);

  it('the ticket the gateway archived verifies against the server\'s published key and names the company', async () => {
    const { tickets } = await sp.getMyTicketsPage(admin.apiKey);
    expect(tickets.length).toBeGreaterThan(0);
    const ticketId = String(tickets[0].id);
    const res = await cp.authed(admin.apiKey, 'GET', `/api/evidence/receipt/${ticketId}`);
    expect(res.status).toBe(200);
    const { entry } = (await res.json()) as { entry: { receipt: Record<string, unknown>; asPublicKey: string } };
    expect(entry.asPublicKey).toBe(publicKeyHex);
    const issuer = encodeDidKey(Buffer.from(publicKeyHex, 'hex'));
    await expect(verifyTicketSignature(entry.receipt as unknown as TicketPayload, { trustedIssuers: [issuer] })).resolves.toBeUndefined();
    expect(entry.receipt.issuer).toBe(issuer);
    // A tampered copy does not verify (the check can fail).
    const tampered = { ...entry.receipt, timestamp: Number(entry.receipt.timestamp) + 1 };
    await expect(verifyTicketSignature(tampered as unknown as TicketPayload, { trustedIssuers: [issuer] })).rejects.toThrow();
    // The company name the image signs as reaches the public ticket page.
    const page = await fetch(`${AS_URL}/t/${encodeURIComponent(ticketId)}`);
    expect(page.status).toBe(200);
    expect(await page.text()).toContain(IMAGE_ISSUER_NAME);
  }, 60_000);
});

/**
 * A waiting approval is decided on ANOTHER device (gateway 0.51.3). Real stack, simulation gateway (the practice CRM is the downstream),
 * live events off (the default of this stack: no permanent gateway -> AS connection), the agent a real MCP client.
 *
 * "Another device" here is the Authority Server's own decision route, called with the owner's key: it is the call the phone's app makes
 * after the person signs there (POST /api/proposals/:id/resolve), and this gateway learns of it only the way it does from a phone:
 * when its MCP server runs the approved action (`ticket-recorded`), or on its own reads. The phone app itself is covered by
 * e2e/phone/*; this file is about what the GATEWAY PAGE does while its card is open.
 *
 *   E1  the card is open; the same proposal is approved elsewhere: the card is gone in under 10 s; exactly one ticket, one execution.
 *   E2  a second Approve on the now stale card is refused (the Authority Server refuses it, nothing is weakened); the page says
 *       "This request was already decided, or it ran out. Nothing changed here." and keeps it on screen after the card closed; still one ticket,
 *       one execution.
 *
 * Not covered here: a gateway with device keys (its decision goes through /device-decision and answers 409 proposal_not_pending; the
 * same card code path, covered by the unit tests of the card and the control plane's device-decision test).
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import type { APIRequestContext, Page } from '@playwright/test';
import {
  test, expect,
  SP_URL, GW_MCP_URL, INTERNAL_SECRET,
  registerOnSP, signInToGateway, handleOnboarding, activateIntegration,
  spApiAttest, latestProfileId, waitForPageGate } from './fixtures';
import { hashGateContent, computeBoundsHash, computeScopeHash } from '../src/helpers/crypto.js';

const NOTICE = 'This request was already decided, or it ran out. Nothing changed here.'; // approved 2026-12-02 (B)
const CUSTOMERS_PROFILE = latestProfileId('customers');
const KEY_ORDER = ['profile', 'read_access', 'export_access', 'write_daily_max', 'delete_daily_max', 'setup_daily_max'];
const SCOPE = { contact_type: 'customer' };
const BOUNDS = { profile: CUSTOMERS_PROFILE, read_access: 'unlimited', export_access: 'none', write_daily_max: 20, delete_daily_max: 0, setup_daily_max: 0 };

async function reviewMandate(request: APIRequestContext, apiKey: string, did: string): Promise<void> {
  const intent = 'Decided-elsewhere e2e: review new customers.';
  const boundsHash = computeBoundsHash(BOUNDS, KEY_ORDER);
  const scopeHash = computeScopeHash(SCOPE, Object.keys(SCOPE));
  const att = await spApiAttest(request, apiKey, {
    profile_id: CUSTOMERS_PROFILE, domain: 'owner', did,
    bounds: BOUNDS, bounds_hash: boundsHash, scope_hash: scopeHash,
    gate_content_hashes: hashGateContent({ intent }),
    execution_context_hash: 'sha256:' + 'e'.repeat(64),
    commitment_mode: 'review', title: 'Customer review',
  });
  expect(att.status).toBe('active');
  const res = await fetch(`${GW_MCP_URL}/internal/gate-content`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Internal-Secret': INTERNAL_SECRET },
    body: JSON.stringify({ authorizationId: att.authorization_id, boundsHash, contextHash: scopeHash, context: SCOPE, path: CUSTOMERS_PROFILE, gateContent: { intent } }),
  });
  expect(res.ok, await res.text()).toBe(true);
}

async function withClient<T>(fn: (c: Client) => Promise<T>): Promise<T> {
  const client = new Client({ name: 'decided-elsewhere-agent', version: '1.0.0' }, { capabilities: {} });
  await client.connect(new SSEClientTransport(new URL(`${GW_MCP_URL}/sse`)));
  try { return await fn(client); } finally { await client.close(); }
}

async function propose(name: string): Promise<void> {
  await withClient(async (client) => {
    const res = await client.callTool({
      name: 'crm__create_contact',
      arguments: { name, email: `${name.toLowerCase().replace(/\W+/g, '.')}@elsewhere.example`, type: 'customer' },
    });
    const body = ((res.content as Array<{ text?: string }>) ?? [])[0]?.text ?? '';
    expect(res.isError, body).toBeFalsy();
    expect(body).toMatch(/Awaiting commitment/);
  });
}

/** How often the practice CRM's answer names this contact's e-mail address (a contact that exists once = the control's count). */
async function mentions(email: string): Promise<number> {
  return withClient(async (client) => {
    const res = await client.callTool({ name: 'crm__find_contacts', arguments: { query: email } });
    return (JSON.stringify(res.content).match(new RegExp(email.replace(/\./g, '\\.'), 'g')) ?? []).length;
  });
}

const emailOf = (name: string) => `${name.toLowerCase().replace(/\W+/g, '.')}@elsewhere.example`;

/** The other device: the person's decision at the Authority Server (what the phone's app sends after the touch). */
async function decideElsewhere(request: APIRequestContext, apiKey: string, id: string): Promise<void> {
  const res = await request.post(`${SP_URL}/api/proposals/${encodeURIComponent(id)}/resolve`, {
    headers: { 'x-api-key': apiKey, 'content-type': 'application/json' },
    data: { action: 'commit', domain: 'owner' },
  });
  expect(res.ok(), await res.text()).toBe(true);
}

async function ticketsFor(request: APIRequestContext, apiKey: string, proposalId: string): Promise<number> {
  const res = await request.get(`${SP_URL}/api/tickets/mine?limit=200`, { headers: { 'x-api-key': apiKey } });
  expect(res.ok()).toBe(true);
  const body = await res.json() as { tickets?: Array<{ proposalId?: string }> };
  return (body.tickets ?? []).filter((t) => t.proposalId === proposalId).length;
}

async function openProposalId(page: Page): Promise<string> {
  const stage = page.getByTestId('approval-panel').locator('.apr-stage');
  await expect(stage).toHaveCount(1, { timeout: 45_000 });
  return (await stage.getAttribute('data-proposal-id'))!;
}

test.describe.serial('A waiting approval decided on another device (real stack, live events off)', () => {
  let apiKey: string;
  let page: Page;
  let perContact = 0; // how often the CRM's answer names one contact's e-mail (learned from a normal approval)
  test.beforeAll(async ({ browser }) => { page = await browser.newPage(); });
  test.afterAll(async () => { await page?.close(); });

  test('setup: a review mandate; one contact approved on the card shows what "one execution" looks like', async ({ request }) => {
    test.setTimeout(240_000);
    apiKey = await registerOnSP(page, 'Decided Elsewhere');
    const sess = await request.post(`${SP_URL}/api/auth/session`, { headers: { 'x-api-key': apiKey } });
    const did = (await sess.json()).user.did as string;
    await signInToGateway(page, apiKey);
    await handleOnboarding(page);
    await activateIntegration(page, 'CRM');
    await reviewMandate(request, apiKey, did);
    await page.click('.sidebar-item:has-text("Dashboard")');
    await waitForPageGate(page);

    await propose('Elsewhere Carl');
    const panel = page.getByTestId('approval-panel');
    await expect(panel).toHaveAttribute('aria-hidden', 'false', { timeout: 45_000 });
    await panel.getByTestId('approval-card').locator('button:has-text("Approve")').click();
    await expect(page.getByTestId('decision-stamp')).toContainText('Approved', { timeout: 30_000 });
    await expect(panel).toHaveAttribute('aria-hidden', 'true', { timeout: 15_000 });
    await expect(async () => { perContact = await mentions(emailOf('Elsewhere Carl')); expect(perContact).toBeGreaterThan(0); }).toPass({ timeout: 45_000 });
  });

  test('E1: the card is open, the same proposal is approved elsewhere: the card is gone in under 10 s; one ticket, one execution', async ({ request }) => {
    test.setTimeout(120_000);
    await propose('Elsewhere Erika');
    const panel = page.getByTestId('approval-panel');
    await expect(panel).toHaveAttribute('aria-hidden', 'false', { timeout: 45_000 });
    await expect(panel.getByTestId('approval-card')).toHaveCount(1);
    const id = await openProposalId(page);

    await decideElsewhere(request, apiKey, id);
    // The gateway is not told by the Authority Server (live events off): the MCP server's `ticket-recorded` and the card's own 5 s
    // check bring it. Under 10 s either way.
    await expect(panel.getByTestId('approval-card')).toHaveCount(0, { timeout: 10_000 });
    await expect(panel).toHaveAttribute('aria-hidden', 'true', { timeout: 10_000 });

    await expect(async () => { expect(await mentions(emailOf('Elsewhere Erika'))).toBe(perContact); }).toPass({ timeout: 45_000 });
    await expect(async () => { expect(await ticketsFor(request, apiKey, id)).toBe(1); }).toPass({ timeout: 30_000 });
  });

  test('E2: a second Approve on a stale card is refused and says so; the page keeps the notice; still one ticket, one execution', async ({ request }) => {
    test.setTimeout(120_000);
    await propose('Elsewhere Emil');
    const panel = page.getByTestId('approval-panel');
    await expect(panel).toHaveAttribute('aria-hidden', 'false', { timeout: 45_000 });
    const card = panel.getByTestId('approval-card');
    await expect(card).toHaveCount(1);
    const id = await openProposalId(page);

    // Decide elsewhere and press Approve at once, while the card still stands (the gateway has not heard of it yet).
    await decideElsewhere(request, apiKey, id);
    await card.locator('button:has-text("Approve")').click({ timeout: 3_000 });

    // The refusal stands (no "Approved" stamp), the page says why, and the notice outlives the card.
    await expect(page.getByTestId('approval-gone-notice')).toHaveText(NOTICE, { timeout: 10_000 });
    await expect(card).toHaveCount(0, { timeout: 10_000 });
    await expect(page.getByTestId('approval-gone-notice')).toBeVisible(); // still there after the card closed
    await expect(page.getByTestId('decision-stamp')).toHaveCount(0);

    await expect(async () => { expect(await mentions(emailOf('Elsewhere Emil'))).toBe(perContact); }).toPass({ timeout: 45_000 });
    expect(await ticketsFor(request, apiKey, id)).toBe(1);
  });
});

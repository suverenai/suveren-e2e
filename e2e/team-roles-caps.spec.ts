/**
 * Team roles, caps and read limits — gateway side (TR5/TR6/TR7).
 *
 * Grantor vs approver roles,
 * hard vs approval-kind caps in the mandate editor, the above-cap approval
 * card (including "you can't approve your own action"), and the team read
 * ceiling (min(local, signed) in team mode only).
 *
 * Written from the task's own decisions and the SIGNED-OFF mockup
 * (temp/team-caps-mockup/index.html, screens 2 and 3) — not from reading
 * suveren-gateway's implementation. One reconciliation between the two
 * sources was necessary and is recorded where it happens below (the
 * "Tom's own card" scenario).
 *
 * Real stack throughout: a real Authority Server, a real gateway built from
 * source, a real CRM MCP connector (local SQLite, no credentials), and (TR7
 * only) the real email connector's practice mailbox. No mocks.
 *
 * ── Feature gate ───────────────────────────────────────────────────────────
 * Skips loudly (not silently) when this gateway checkout predates #119 — two
 * markers, same style as the AS-side team-roles-caps.test.ts gate: the
 * team-caps module must exist, and the approval card must carry the
 * proposer-exclusion test id.
 *
 * ── The "Tom (grantor only)" reconciliation ─────────────────────────────────
 * The task brief describes Tom as "grantor only" (not an approver). But the
 * mockup's own note for screen 3 state B says "Tom is also on the approver
 * list for this profile" — and reading the shipped code
 * (apps/mcp-server/src/lib/tool-proxy.ts, the APPROVAL_REQUIRED branch)
 * shows why BOTH are true at once without contradiction: the gateway always
 * puts the proposal's own CREATOR at the front of `pendingApprovers`,
 * regardless of the team's configured approver list (decision #4, "above-cap
 * = everyone reviews, creator included"). So Tom never needs to be a
 * CONFIGURED team approver (he isn't, here — `approvers: [lisa, andreas]`
 * only) for his own proposal to still name him in pendingApprovers and for
 * the AS to still refuse his own approval (APPROVER_IS_PROPOSER). Under a v0.8
 * mandate the signed approvers decide and nobody is added (content/0.8/protocol.md,
 * Group roles, rule 6); his own card and the refusal stay. That is
 * exactly the mockup's screen 3 state B, reached without putting Tom in the
 * team's approver configuration at all.
 *
 * ── Multi-user / one shared gateway ─────────────────────────────────────────
 * This harness runs ONE gateway (fixed ports) for the whole Playwright run.
 * Signing in as a different API key wipes local gateway data for the
 * previous one (signInToGateway's "different account" flow) — so Lisa can
 * never get her own browser session on this gateway without destroying
 * Tom's. Per the task brief: Lisa approves via the Authority Server's own
 * API directly (the real endpoint a second gateway would call anyway), and
 * Tom's own card is checked in the UI instead.
 *
 * ── Test order, and two real defects this file found ────────────────────────
 * The "mandate editor" scenario (screen 2) runs LAST in this file, not
 * first, and deliberately OUTSIDE the escalation/approval `.serial` chain.
 * It documents a genuine race-condition defect in GateWizardPage/
 * BoundsEditor (see its own comment) and is EXPECTED TO FAIL against the
 * current #119 code — reported, not worked around (task instructions: a
 * gateway defect is reported, never silently patched around in the test).
 * Playwright discards and restarts the WORKER PROCESS after a failing test,
 * which drops this file's top-level `let` state (`tom`, `groupId`, …) for
 * whatever runs next — so the escalation chain (which needs that state, and
 * is NOT itself expected to fail at `setup`) runs BEFORE the known-failing
 * test, never after it. The mandate the escalation chain needs is created
 * directly via the Authority Server API instead of through the broken UI
 * step — see that test's own comment.
 *
 * The escalation chain exercises the real flow: the first (within-cap) write
 * executes directly, with no proposal at all; the second (over-cap) write
 * produces a genuine above-cap proposal naming Lisa/Andreas (and Tom, as
 * creator) — never something Tom can clear by himself.
 */
import { randomUUID } from 'node:crypto';
import { typeTitle } from '../src/helpers/give-page';
import { existsSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import { computeScopeHash, computeBoundsHash, hashGateContent } from '../src/helpers/crypto.js';
import { DatabaseSync } from 'node:sqlite';
import {
  test, expect,
  SP_URL, GW_URL, GW_MCP_URL, INTERNAL_SECRET,
  latestProfileId,
  signInToGateway, handleOnboarding, activateIntegration,
  spApiAttest, spApiPropose, spApiReceipt, gatewayDataDir,
  selectQueueView,
} from './fixtures';
import { registerAccount } from '../src/helpers/as-image';
import { GATEWAY_SUPPORTED_VERSIONS, V07_ONLY, mandateVersionOf, type HapVersion } from '../src/helpers/hap-version';
import { fingerprintAt } from '../src/helpers/proposal-decision';
import { openApprovalById } from '../src/helpers/gateway-ui';
import type { APIRequestContext } from '@playwright/test';
import { gatewayHas } from '../src/helpers/gateway-feature.js';
import { gwUiFile } from '../src/helpers/gw-ui-file.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const GW_DIR = join(__dirname, '..', '..', 'suveren-gateway');

// ── Feature gate: skip only when #119's gateway source is absent ───────────
const TEAM_CAPS_FILE = gwUiFile(GW_DIR, 'lib', 'team-caps.ts');
const APPROVER_CARD_FILE = gwUiFile(GW_DIR, 'components', 'ApproverProposalCard.tsx');
const hasTeamRolesCapsUi = gatewayHas('team roles and caps UI', '0.30.0',
  existsSync(TEAM_CAPS_FILE) &&
  existsSync(APPROVER_CARD_FILE) &&
  readFileSync(APPROVER_CARD_FILE, 'utf8').includes('cant-approve-own-action'));

const CUSTOMERS_ID = latestProfileId('customers');
// DEC-71 (suveren-as #142): a team cap on a CUMULATIVE bound (a daily count) is always hard. Above-cap
// approval runs per single action, so the escalation scenarios use email's per-message recipient_max.
const EMAIL_ESC_ID = latestProfileId('email');
const EMAIL_ESC_KEYS = ['profile', 'read_access', 'recipient_max', 'send_daily_max', 'read_max_age_days', 'setup_daily_max'];
const EMAIL_SCOPE = { allowed_domains: 'example.com' };
const EMAIL_SCOPE_KEYS = ['allowed_recipients', 'allowed_domains', 'allowed_attachment_sources'];

/** The team's email settings: sending to more than one recipient at once needs 1 approval from Lisa or Andreas. */
async function emailApprovalCap(request: APIRequestContext, t: { tom: AsUser; lisa: AsUser; andreas: AsUser; groupId: string }): Promise<void> {
  await putProfileConfig(request, t.andreas, t.groupId, EMAIL_ESC_ID, {
    grantors: [t.tom.id], approvers: [t.lisa.id, t.andreas.id],
    caps: { recipient_max: { value: 1, kind: 'approval' } },
  });
}

/** Tom's email mandate: up to 3 recipients per message (above the team's approval cap of 1). */
/** `push`: hand the mandate's gate content to the gateway (needs Tom signed in there: the gateway looks
 *  the mandate up under the signed-in account). A proposal made at the AS directly needs no push. */
async function tomEmailMandate(request: APIRequestContext, tom: AsUser, groupId: string, intent: string, push = true, version: HapVersion = '0.8'): Promise<Record<string, unknown>> {
  const sessionRes = await request.post(`${SP_URL}/api/auth/session`, { headers: { 'x-api-key': tom.apiKey } });
  const { user } = await sessionRes.json() as { user: { did: string } };
  const bounds = { profile: EMAIL_ESC_ID, read_access: 'unlimited', recipient_max: 3, send_daily_max: 20, read_max_age_days: 30, setup_daily_max: 0 };
  const boundsHash = computeBoundsHash(bounds, EMAIL_ESC_KEYS);
  const scopeHash = computeScopeHash(EMAIL_SCOPE, EMAIL_SCOPE_KEYS);
  const mandate = await spApiAttest(request, tom.apiKey, {
    profile_id: EMAIL_ESC_ID, group_id: groupId, domain: tom.id, did: user.did,
    bounds, bounds_hash: boundsHash, scope_hash: scopeHash,
    gate_content_hashes: hashGateContent({ intent }),
    commitment_mode: 'automatic',
    supported_versions: version === '0.8' ? GATEWAY_SUPPORTED_VERSIONS : V07_ONLY,
  });
  expect(mandateVersionOf(mandate.blob)).toBe(version);
  if (push) {
    const gw = new GatewayClient(GW_MCP_URL, INTERNAL_SECRET);
    await gw.pushGateContent({ authorizationId: mandate.authorization_id as string, boundsHash, contextHash: scopeHash, context: EMAIL_SCOPE }, EMAIL_ESC_ID, { intent });
  }
  return mandate;
}

// ── AS helpers (no wrapper in e2e/fixtures.ts for groups/profile-config —
// same raw-fetch style spApiAttest/spApiReceipt already use) ───────────────

interface AsUser { id: string; did: string; apiKey: string; name: string }

async function registerAsUser(request: APIRequestContext, name: string): Promise<AsUser> {
  const email = `${name.toLowerCase().replace(/\s+/g, '-')}-${randomUUID()}@test.local`;
  void request;
  // POST /api/auth/register, or with E2E_AS_MODE=image `suveren-as create-admin` (src/helpers/as-image.ts).
  const body = await registerAccount(SP_URL, name, email);
  return { id: body.user.id, did: body.user.did, apiKey: body.apiKey, name };
}

async function createTeam(request: APIRequestContext, admin: AsUser, name: string): Promise<{ groupId: string; inviteCode: string }> {
  const res = await request.post(`${SP_URL}/api/groups`, {
    headers: { 'x-api-key': admin.apiKey },
    data: { name },
  });
  if (!res.ok()) throw new Error(`createGroup failed: ${res.status()} ${await res.text()}`);
  const body = await res.json() as { group: { id: string; inviteCode: string } };
  return { groupId: body.group.id, inviteCode: body.group.inviteCode };
}

/** Join + the admin's confirmation (WS0, 2026-10-11 — joins are requests, not
 *  immediate membership). One at a time: the confirm-by-listing step assumes
 *  exactly one pending request. */
async function joinTeamConfirmed(request: APIRequestContext, member: AsUser, admin: AsUser, groupId: string, inviteCode: string): Promise<void> {
  const joinRes = await request.post(`${SP_URL}/api/groups/join`, {
    headers: { 'x-api-key': member.apiKey },
    data: { inviteCode },
  });
  if (!joinRes.ok()) throw new Error(`join failed for ${member.name}: ${joinRes.status()} ${await joinRes.text()}`);
  if (joinRes.status() === 200) return; // older AS — joined immediately

  const listRes = await request.get(`${SP_URL}/api/groups/${groupId}/requests`, {
    headers: { 'x-api-key': admin.apiKey },
  });
  if (!listRes.ok()) throw new Error(`list join requests failed: ${listRes.status()}`);
  const { requests } = await listRes.json() as { requests: Array<{ userId: string }> };
  const pending = requests.find(r => r.userId === member.id);
  if (!pending) throw new Error(`no pending join request found for ${member.name}`);
  const confirmRes = await request.post(`${SP_URL}/api/groups/${groupId}/requests/${pending.userId}`, {
    headers: { 'x-api-key': admin.apiKey },
    data: { action: 'confirm' },
  });
  if (!confirmRes.ok()) throw new Error(`confirm join failed for ${member.name}: ${confirmRes.status()} ${await confirmRes.text()}`);
}

type CapsBody = Record<string, number | string | { value: number | string; kind: 'hard' | 'approval' }>;

async function putProfileConfig(
  request: APIRequestContext,
  admin: AsUser,
  groupId: string,
  profileId: string,
  config: { grantors?: string[] | 'all'; approvers: string[]; approvals?: number; caps?: CapsBody },
): Promise<void> {
  const res = await request.put(`${SP_URL}/api/groups/${groupId}/profile-config/${encodeURIComponent(profileId)}`, {
    headers: { 'x-api-key': admin.apiKey },
    data: config,
  });
  if (!res.ok()) throw new Error(`putProfileConfig failed: ${res.status()} ${await res.text()}`);
}

async function getProposalsForApprover(request: APIRequestContext, apiKey: string): Promise<Array<Record<string, unknown>>> {
  const res = await request.get(`${SP_URL}/api/proposals?approver=me`, { headers: { 'x-api-key': apiKey } });
  if (!res.ok()) throw new Error(`getProposalsForApprover failed: ${res.status()}`);
  const body = await res.json() as { proposals?: Array<Record<string, unknown>> };
  return body.proposals ?? [];
}

/** registers a fresh team (Tom/Lisa/Andreas) with the exact TR5 config this
 *  whole file exercises. Called from each top-level describe below (not a
 *  shared `beforeAll`) so that EITHER one is independently runnable and
 *  neither depends on file-level `let` state surviving a worker restart
 *  caused by a DIFFERENT describe's failure (see the file header). */
async function setUpTeam(request: APIRequestContext): Promise<{ tom: AsUser; lisa: AsUser; andreas: AsUser; groupId: string }> {
  const tom = await registerAsUser(request, 'Tom');
  const lisa = await registerAsUser(request, 'Lisa');
  const andreas = await registerAsUser(request, 'Andreas');

  const team = await createTeam(request, andreas, `TR5 Gateway Team ${Date.now()}`);
  const groupId = team.groupId;
  await joinTeamConfirmed(request, tom, andreas, groupId, team.inviteCode);
  await joinTeamConfirmed(request, lisa, andreas, groupId, team.inviteCode);

  // Tom is the ONLY grantor (may create mandates); Lisa and Andreas are the
  // ONLY approvers (may clear an above-cap proposal). Neither role implies
  // the other — TR5's whole point. Tom is not a configured approver here;
  // see the file header for why he still appears on his own proposal card.
  await putProfileConfig(request, andreas, groupId, CUSTOMERS_ID, {
    grantors: [tom.id],
    approvers: [lisa.id, andreas.id],
    // approvals omitted — defaults to 1.
    caps: {
      write_daily_max: { value: 1, kind: 'hard' }, // a daily count can only be hard (DEC-71)
      read_access: { value: 'none', kind: 'hard' },
      delete_daily_max: { value: 2, kind: 'hard' },
    },
  });
  return { tom, lisa, andreas, groupId };
}

test.describe('Team roles, caps and read limits — gateway (#119)', () => {
  test.skip(!hasTeamRolesCapsUi, 'suveren-gateway checkout predates #119 (feat/team-roles-caps-ui) — team-caps.ts or the proposer-exclusion UI marker is missing.');

  // ── Escalation, approval card, execution — screen 3 of the signed-off
  //    mockup. Genuinely sequential (shared mcpClient/proposalId), so a
  //    single `.serial` block; no step here is expected to fail, so no
  //    worker restart risk for the chain itself.
  // v0.7 too: the Authority Server still issues it to older gateways, and the gateway routes those approvals by account id.
  for (const version of ['0.8', '0.7'] as const) {
    test.describe.serial(`escalation + approval, v${version} mandate`, () => {
      let tom: AsUser;
      let lisa: AsUser;
      let andreas: AsUser;
      let groupId: string;
      let mcpClient: Client;
      let proposalId: string;

      test('setup: a team with a grantor-only member and two approvers, then Tom\'s above-cap mandate', async ({ request, page }) => {
        ({ tom, lisa, andreas, groupId } = await setUpTeam(request));

        // Sign Tom's browser in FIRST — pushGateContent below asks the MCP
        // server to look the mandate up on the Authority Server using the
        // CURRENTLY signed-in session; with nobody signed in yet it 401s.
        await signInToGateway(page, tom.apiKey);
        await handleOnboarding(page);

        // The mandate the gateway's OWN mandate editor should produce for
        // these bounds (see the "mandate editor" test at the end of this file
        // for the race that currently stops the UI from doing this itself) —
        // created directly against the real Authority Server, the same call
        // the gateway would have made on "Sign mandate".
        //
        // The AS only ever sees `scope_hash` (E2EE by design — "Encrypted on
        // your device, never sent to the Authority Server") — the GATEKEEPER
        // enforces the real scope (contact_type) locally, from content pushed
        // to it directly, which the UI wizard would normally do on submit.
        // Bypassing the UI here (the broken step) means doing that push too —
        // same two-step shape crm-lifecycle.test.ts uses.
        await emailApprovalCap(request, { tom, lisa, andreas, groupId });
        const mandate = await tomEmailMandate(request, tom, groupId, "Send email on the team's behalf; to several recipients at once only when approved.", true, version);
        expect(mandate.above_cap).toBe(true); // recipient_max=3 exceeds the per-message approval cap (1)
        expect(mandate.commitment_mode).toBe('review_above_cap');
      });

      test("Tom's agent (real mail connector, test mailbox): one recipient sends; three at once escalate to an above-cap proposal", async ({ page }) => {
        await signInToGateway(page, tom.apiKey);
        await handleOnboarding(page);
        await activateIntegration(page, 'Email');
        const transport = new SSEClientTransport(new URL(`${GW_MCP_URL}/sse`));
        mcpClient = new Client({ name: 'tr5-tom-agent', version: '0.1.0' }, { capabilities: {} });
        await mcpClient.connect(transport);
        await expect(async () => {
          const { tools } = await mcpClient.listTools();
          expect(tools.some(t => t.name === 'mail__send_message')).toBe(true);
        }).toPass({ timeout: 30_000 });

        // Within the per-message cap (1 recipient): sent at once, no proposal of any kind.
        const first = await mcpClient.callTool({ name: 'mail__send_message', arguments: { to: ['one@example.com'], subject: 'TR5 single', body: 'Hello.' } });
        const firstText = (first.content as Array<{ text: string }>)[0].text;
        expect(first.isError, firstText).not.toBe(true);
        expect(firstText).not.toMatch(/Proposal ID:/);

        // Above it (3 recipients in one message): an above-cap proposal naming Lisa/Andreas.
        const second = await mcpClient.callTool({ name: 'mail__send_message', arguments: { to: ['a@example.com', 'b@example.com', 'c@example.com'], subject: 'TR5 Escalated', body: 'Hello all.' } });
        const secondText = (second.content as Array<{ text: string }>)[0].text;
        expect(secondText).toMatch(/Approval required/i);
        const match = secondText.match(/Proposal ID:\s*([^\s.]+)/);
        expect(match).toBeTruthy();
        proposalId = match![1];
      });

      // ── Approval card — signed-off mockup, screen 3 ─────────────────────────

      test("Lisa's view: 'Needs 1 approval from…' and the over-the-limit reason (checked via the AS, no second gateway)", async ({ request }) => {
        const lisaProposals = await getProposalsForApprover(request, lisa.apiKey);
        const proposal = lisaProposals.find(p => p.id === proposalId);
        expect(proposal, 'Lisa must be a pending approver on this proposal').toBeTruthy();
        const pendingApprovers = (proposal as { pendingApprovers?: string[] }).pendingApprovers ?? [];
        expect(pendingApprovers).toContain(lisa.id);
        expect(pendingApprovers).toContain(andreas.id);
        // Never yourself (TR5): the proposer is not one of the approvers.
        expect(pendingApprovers).not.toContain(tom.id);
      });

      test("Tom's own card: he sees his proposal waiting on others, and cannot approve it", async ({ page }) => {
        await signInToGateway(page, tom.apiKey);
        await handleOnboarding(page);
        // In-app navigation: a full reload (page.goto) drops the session.
        await page.click('.sidebar-item:has-text("Approvals")');
        await page.waitForURL('**/approvals');
        // Tom is not an approver of his own action: it waits on others.
        await selectQueueView(page, 'others');

        const card = page.locator('.av3-other, .id-card', { hasText: /Needs 1 approval from/ }).first();
        await expect(card).toBeVisible({ timeout: 15_000 });

        await expect(card).toContainText(/Needs 1 approval from/);
        await expect(card.getByTestId('above-cap-reason')).toContainText(/Above the team limit/i);

        // D3 (signed-off mockup, screen 3 state B): never yourself. Replaced,
        // not just disabled, so the reason is visible.
        await expect(card.getByTestId('cant-approve-own-action')).toContainText(/You can.t approve your own action/);
        await expect(card.locator('button:has-text("Approve")')).toHaveCount(0);
      });

      // ── Lisa approves via the Authority Server directly (one shared
      //    gateway — see the file header) — the SAME endpoint a second
      //    gateway would call.

      test('one approval from Lisa is enough (approvals defaults to 1); the proposer never counts', async ({ request }) => {
        const res = await request.post(`${SP_URL}/api/proposals/${encodeURIComponent(proposalId)}/approve`, {
          headers: { 'x-api-key': lisa.apiKey },
          data: { proposalContentHash: await fingerprintAt(SP_URL, lisa.apiKey, proposalId) },
        });
        expect(res.ok()).toBe(true);
        const body = await res.json() as { status: string; approvedCount?: number; requiredApprovals?: number };
        expect(body.status).toBe('committed');
        expect(body.approvedCount).toBe(1);
        expect(body.requiredApprovals).toBe(1);
      });

      test("Tom's agent executes the committed proposal — the email to three recipients is sent", async () => {
        const result = await mcpClient.callTool({
          name: 'check-pending-commitments',
          arguments: { proposal_id: proposalId },
        });
        expect(result.isError).not.toBe(true);
        const text = (result.content as Array<{ text: string }>)[0].text;
        expect(text).toMatch(/committed and executed/i);
        expect(text).toContain('TR5 Escalated');
        await mcpClient.close();
      });

      test('Tom withdraws his own over-the-limit action: it disappears and can never run', async ({ page, request }) => {
        // Today Tom has used his mandate's own 2 writes; a delete is over the
        // team's hard cap… so use a fresh mandate on a fresh team instead.
        const team2 = await setUpTeam(request);
        await emailApprovalCap(request, team2);
        await signInToGateway(page, team2.tom.apiKey);
        await handleOnboarding(page);
        await activateIntegration(page, 'Email');
        await tomEmailMandate(request, team2.tom, team2.groupId, 'Withdraw test: several recipients at once need a team approval.', true, version);

        const client = new Client({ name: 'tr5-withdraw-agent', version: '0.1.0' }, { capabilities: {} });
        await client.connect(new SSEClientTransport(new URL(`${GW_MCP_URL}/sse`)));
        let id = '';
        try {
          await expect(async () => {
            const { tools } = await client.listTools();
            expect(tools.some(t => t.name === 'mail__send_message')).toBe(true);
          }).toPass({ timeout: 30_000 });
          const res = await client.callTool({ name: 'mail__send_message', arguments: { to: ['w1@example.com', 'w2@example.com'], subject: 'TR5 Withdrawn', body: 'Hello.' } });
          const t = (res.content as Array<{ text: string }>)[0].text;
          expect(t).toMatch(/Approval required/i);
          id = t.match(/Proposal ID:\s*([^\s.]+)/)![1];
        } finally {
          await client.close();
        }

        // Tom's own card, from the AS's creator=me list, offers Withdraw.
        await page.click('.sidebar-item:has-text("Approvals")');
        await page.waitForURL('**/approvals');
        await selectQueueView(page, 'others');
        const card = page.locator('.av3-other, .id-card', { hasText: /Needs 1 approval from/ }).first();
        await expect(card).toBeVisible({ timeout: 15_000 });
        await expect(card.getByTestId('cant-approve-own-action')).toBeVisible();
        await card.locator('button:has-text("Withdraw")').click();
        await expect(card).toHaveCount(0, { timeout: 15_000 });

        // On the AS: withdrawn by Tom, never approvable afterwards.
        const got = await request.get(`${SP_URL}/api/proposals/${encodeURIComponent(id)}`, { headers: { 'x-api-key': team2.tom.apiKey } });
        const proposal = (await got.json()).proposal as { status: string; withdrawnBy?: { userId: string } };
        expect(proposal.status).toBe('rejected');
        expect(proposal.withdrawnBy?.userId).toBe(team2.tom.id);
        const approve = await request.post(`${SP_URL}/api/proposals/${encodeURIComponent(id)}/approve`, {
          headers: { 'x-api-key': team2.lisa.apiKey }, data: { proposalContentHash: await fingerprintAt(SP_URL, team2.lisa.apiKey, id) },
        });
        expect(approve.ok()).toBe(false);
        const late = JSON.stringify(await approve.json());
        // v0.8 has a code for it (Proposals, rule 7); v0.7 gateways read the sentence.
        expect(late).toContain(version === '0.8' ? 'PROPOSAL_ALREADY_DECIDED' : 'Proposal is already rejected');
      });
    });
  }

  // ── Team read ceiling (TR7) — the mail connector's practice mailbox ─────
  //
  // No other non-credentialed connector in this workspace declares an age
  // dimension: customers@* has only a binary read_access switch (exercised
  // above as the hard-cap case); CRM's and Records' manifests never declare
  // `readPolicy`/`read.ageField`. mail.json wires `read_max_age_days`
  // (ageField: "read_age_days") to a real per-item age check on
  // `get_message` (resultDatePath: "received_at") and to the list floor
  // (ageFloorArg: "received_after"), and its test mailbox
  // runs in CI. The old message is made by backdating one practice message in
  // the connector's own database (the simulation ignores package dates).
  test.describe.serial('TR7 — team read ceiling: min(local, signed); only a personal v0.7 mandate follows the local window alone', () => {
    // Our own email connector (test mailbox): it runs in CI. Its get_message is
    // age-checked per item (received_at) since gateway #116, its list view by the
    // received_after floor since 0.43.0.
    const EMAIL_ID = latestProfileId('email');
    const EMAIL_KEY_ORDER = ['profile', 'read_access', 'recipient_max', 'send_daily_max', 'read_max_age_days', 'setup_daily_max'];
    const gw = new GatewayClient(GW_MCP_URL, INTERNAL_SECRET);

    async function emailMandate(request: APIRequestContext, user: AsUser, forGroupId: string, version: HapVersion = '0.8'): Promise<void> {
      const sessionRes = await request.post(`${SP_URL}/api/auth/session`, { headers: { 'x-api-key': user.apiKey } });
      const { user: sessionUser } = await sessionRes.json() as { user: { did: string } };
      const intent = 'TR7: read the shared inbox, at most 30 days back.';
      const bounds = { profile: EMAIL_ID, read_access: 'unlimited', recipient_max: 1, send_daily_max: 0, read_max_age_days: 30, setup_daily_max: 2 };
      const boundsHash = computeBoundsHash(bounds, EMAIL_KEY_ORDER);
      const scopeHash = computeScopeHash({}, []);
      const mandate = await spApiAttest(request, user.apiKey, {
        profile_id: EMAIL_ID, group_id: forGroupId, domain: user.id, did: sessionUser.did,
        bounds, bounds_hash: boundsHash, scope_hash: scopeHash,
        gate_content_hashes: hashGateContent({ intent }),
        commitment_mode: 'automatic',
        supported_versions: version === '0.8' ? GATEWAY_SUPPORTED_VERSIONS : V07_ONLY,
      });
      expect(mandate.authorization_id).toBeTruthy();
      expect(mandateVersionOf(mandate.blob)).toBe(version);
      await gw.pushGateContent({ authorizationId: mandate.authorization_id as string, boundsHash, contextHash: scopeHash, context: {} }, EMAIL_ID, { intent });
    }

    /** Seeds one message through the connector and backdates it 40 days in
     *  the connector's own database (the simulation ignores package dates). */
    async function oldMessageId(client: Client): Promise<string> {
      // The connector keeps its data between tests on the shared gateway.
      await client.callTool({ name: 'mail__clear_simulation', arguments: {} });
      const load = await client.callTool({ name: 'mail__load_simulation', arguments: { package: {
        name: 'TR7 Co', currency: 'EUR',
        customers: [{ id: 'cust-1', name: 'Old Customer GmbH', email: 'old@old-customer.example', credit_limit: 1000 }],
        products: [{ id: 'item-1', sku: 'X-1', name: 'Item', list_price: 10, stock: 1 }],
        cases: [{ id: 'c1', request: { from: { name: 'Old Customer', email: 'old@old-customer.example' }, subject: 'TR7 old message', body: 'Hello.' }, reply: { subject: 'Re', body: 'Ok' } }],
      } } });
      expect(load.isError, JSON.stringify(load.content)).toBeFalsy();
      const listed = await client.callTool({ name: 'mail__list_messages', arguments: { folder: 'inbox' } });
      const inbox = JSON.parse((listed.content as Array<{ text: string }>)[0].text) as Array<{ id: string; subject: string }>;
      const id = inbox.find(m => m.subject === 'TR7 old message')!.id;
      const db = new DatabaseSync(join(gatewayDataDir(), 'email.db'));
      db.prepare('UPDATE messages SET received_at = ? WHERE id = ?').run(new Date(Date.now() - 40 * 86_400_000).toISOString(), id);
      db.close();
      return id;
    }

    test('TEAM mode: a local window far wider than the signed 30-day ceiling does not win — an old message is refused', async ({ request, page }) => {
      const { tom, andreas, lisa, groupId } = await setUpTeam(request);
      // The team enables the email profile for Tom, with a hard 30-day read cap.
      await putProfileConfig(request, andreas, groupId, EMAIL_ID, {
        grantors: [tom.id], approvers: [lisa.id, andreas.id],
        caps: { read_max_age_days: { value: 30, kind: 'hard' } },
      });
      await signInToGateway(page, tom.apiKey);
      await handleOnboarding(page);
      await activateIntegration(page, 'Email (simulation)');
      await emailMandate(request, tom, groupId);
      // Local window wide open (365 days): without TR7 it alone would allow the read.
      expect((await gw.setReadPolicy('mail', 365)).ok).toBe(true);

      const client = new Client({ name: 'tr7-tom-agent', version: '0.1.0' }, { capabilities: {} });
      await client.connect(new SSEClientTransport(new URL(`${GW_MCP_URL}/sse`)));
      try {
        const id = await oldMessageId(client);
        const res = await client.callTool({ name: 'mail__get_message', arguments: { id } });
        expect(res.isError, 'the signed 30-day team ceiling must win over the local 365 days').toBe(true);
        expect((res.content as Array<{ text: string }>)[0]?.text ?? '').toMatch(/30-day/);
      } finally {
        await client.close();
      }
    });

    for (const version of ['0.8', '0.7'] as const) {
      test(version === '0.8'
        ? 'PERSONAL mode, v0.8 mandate: the signed 30 days are the ceiling; a wider local window does not raise it'
        : 'PERSONAL mode, v0.7 mandate: the local window alone governs, even beyond the signed value', async ({ request, page }) => {
        const solo = await registerAsUser(request, 'Solo Reader');
        await signInToGateway(page, solo.apiKey);
        await handleOnboarding(page);
        await activateIntegration(page, 'Email (simulation)');
        const groupsRes = await request.get(`${SP_URL}/api/groups`, { headers: { 'x-api-key': solo.apiKey } });
        const { groups } = await groupsRes.json() as { groups: Array<{ id: string; allowLazyEnable?: boolean; isPersonal?: boolean }> };
        const personal = groups.find(g => g.allowLazyEnable || g.isPersonal) ?? groups[0];
        await emailMandate(request, solo, personal.id, version);
        expect((await gw.setReadPolicy('mail', 365)).ok).toBe(true);

        const client = new Client({ name: 'tr7-solo-agent', version: '0.1.0' }, { capabilities: {} });
        await client.connect(new SSEClientTransport(new URL(`${GW_MCP_URL}/sse`)));
        try {
          const id = await oldMessageId(client);
          const res = await client.callTool({ name: 'mail__get_message', arguments: { id } });
          if (version === '0.8') {
            // content/0.8/protocol.md, Group ceilings, rules 2-3: the signed value is the ceiling in every mode; a local policy may only be lower.
            expect(res.isError, 'the signed 30 days must win over the local 365').toBe(true);
            expect((res.content as Array<{ text: string }>)[0]?.text ?? '').toMatch(/30-day/);
          } else {
            expect(res.isError, JSON.stringify(res.content)).not.toBe(true);
          }
        } finally {
          await client.close();
        }
      });
    }
  });

  // ── Mandate editor (Tom) — signed-off mockup, screen 2 ────────────────────
  //
  // Runs LAST and independently (not .serial with anything) — see the file
  // header: it documents a real, reproducible gateway race-condition defect
  // and is EXPECTED TO FAIL against the current #119 code.
  test('mandate editor: hard caps clamp (a daily count included, DEC-71), hard enum is disabled', async ({ page, request }) => {
    const { tom } = await setUpTeam(request);

    await signInToGateway(page, tom.apiKey);
    await handleOnboarding(page);
    await activateIntegration(page, 'CRM');

    await page.waitForLoadState('networkidle');
    await page.click('.sidebar-item:has-text("Mandates")');
    await page.waitForURL('**/mandates**');
    await page.click('button:has-text("New mandate")');
    await page.waitForSelector('.profile-grid', { timeout: 10_000 });

    const crmCard = page.locator('.card', { has: page.locator('text=CRM') }).first();
    await crmCard.locator('button:has-text("Give a mandate")').click();
    await page.waitForURL(url => url.toString().includes('/mandates/new/intent'), { timeout: 10_000 });

    // ── Hard numeric cap (delete_daily_max, cap=2): pre-filled AT the cap
    //    (no seed existed) and the stepper's "+" cannot go past it.
    //
    // KNOWN GATEWAY DEFECT (reported, not worked around here — see the PR
    // description this commit ships with): GateWizardPage fetches `profile`
    // (gates BoundsEditor's first mount) and the team `profileConfig` (3
    // parallel calls: profile-config + group + users) independently. When
    // the profileConfig fetch resolves AFTER `profile` — plausible, since it
    // is the slower of the two — BoundsEditor has already mounted and
    // computed `initialBoundsValues` from a still-null profileConfig, and
    // its `useState(initialBoundsValues)` initializer never re-runs once
    // profileConfig arrives (React only calls a useState initializer once,
    // on mount; there is no `key` on <BoundsEditor> or an effect that
    // re-seeds). The live, per-render `capStates` (cap notes, `capMax`,
    // `enumAllowedFrom`) DO reflect the loaded profileConfig correctly — so
    // the UI shows the right notes and constraints while the actual
    // `boundsValues` stays at its stale, UNCAPPED seed. Observed
    // deterministically across three separate runs, including once with an
    // extra 5s wait inserted before this very assertion (to rule out "just
    // needs longer" — the value never self-corrects): `delete_daily_max`
    // renders `value=""` (should be the hard-capped "2") with `max="2"`
    // correctly applied; `read_access` (a <select>, hard-capped to "none")
    // renders with "unlimited" SELECTED even though that very `<option>` is
    // itself `disabled` by the same live cap check — a value the team's
    // hard cap forbids, sitting in a control the person cannot fix because
    // it is disabled. Submitting from this state would ask the Authority
    // Server to sign an above-hard-cap mandate, which it refuses (422
    // cap_exceeded) — a confusing dead end a page reload silently works
    // around, but the mandate editor should never reach.
    //
    // From customers@0.12 (DEC-106) the profile itself starts deletes at 0. A seed then exists, so the field starts at
    // the profile's 0 (inside the cap), not at the cap; the "+" still goes up to the cap of 2 and no further.
    const deleteInput = page.locator('#bounds-field-delete_daily_max');
    const deleteIncrement = deleteInput.locator('xpath=following-sibling::button[contains(@class,"stepper-increment")]');
    await expect.poll(() => deleteInput.inputValue(), { timeout: 10_000 }).toMatch(/^(0|2)$/);
    if ((await deleteInput.inputValue()) === '0') {
      await deleteIncrement.click();
      await deleteIncrement.click();
    }
    await expect(deleteInput).toHaveValue('2', { timeout: 10_000 });
    await expect(deleteIncrement).toBeDisabled();
    await expect(page.getByTestId('cap-note-delete_daily_max')).toContainText('Team limit 2');

    // ── Hard enum cap (read_access, cap=none): the signed-off mockup's
    //    "Disabled by your team's policy" wording; select is fully disabled
    //    because only one option ("none") remains choosable.
    const readAccessSelect = page.locator('#bounds-field-read_access');
    await expect(readAccessSelect).toBeDisabled();
    await expect(readAccessSelect).toHaveValue('none');
    await expect(page.getByTestId('cap-note-read_access')).toContainText(/Disabled by your team.s policy/);
    await expect(page.getByTestId('cap-note-read_access')).toContainText('none');

    // ── A daily count is a hard cap too (DEC-71, write_daily_max, cap=1): clamped at the cap, never
    //    offered as "goes to … for approval" (that note is per single action only).
    const writeInput = page.locator('#bounds-field-write_daily_max');
    await expect(writeInput).toHaveValue('1', { timeout: 10_000 });
    const writeIncrement = writeInput.locator('xpath=following-sibling::button[contains(@class,"stepper-increment")]');
    await expect(writeIncrement).toBeDisabled();
    const writeNote = page.getByTestId('cap-note-write_daily_max');
    await expect(writeNote).toContainText('Team limit 1');
    await expect(writeNote).not.toContainText(/for approval/);

    // Continue is NOT blocked — every capped field sits at its cap, nothing is hard-violating.
    await expect(page.locator('button:has-text("Next: Problem Statement")')).toBeEnabled();
    await page.click('button:has-text("Next: Problem Statement")');

    await page.waitForSelector('.intent-textarea', { timeout: 5_000 });
    await page.fill('.intent-textarea', "Manage customer records on the team's behalf, within the team's limits.");
    await page.locator('button:has-text("Continue to Review")').click();

    await page.waitForURL(url => url.toString().includes('/mandates/new/sign'), { timeout: 10_000 });
    await page.locator('button', { hasText: 'Automatic' }).click();
    await typeTitle(page, 'Team CRM ops (within caps)');
    if (await page.getByTestId('duration-needed').isVisible().catch(() => false)) await page.locator('button', { hasText: /^24 hours$/ }).click();
    await page.locator('button', { hasText: /^Sign mandate/ }).last().click();
    await page.waitForURL(url => url.toString().includes('/mandates'), { timeout: 15_000 });
  });
});

// ── UI spec §12.2 — an approver decides from a ROW on the Approvals page ──
//
// The escalation block above approves via the AS API (one gateway, Tom's
// session must survive for the execution step). This block covers the UI an
// approver actually uses: the team approval is a row (summary sentence +
// "Team approval" line) that opens in place, and Approve from that row is
// recorded on the Authority Server. The proposal is made at the AS directly
// with readable args (as au8 does) — a single test gateway cannot hold two
// users' device keys, which sealed content would need.
const HAS_CORE_UI = gatewayHas('approval row', '0.31.0', existsSync(gwUiFile(GW_DIR, 'components', 'ApprovalRow.tsx')));
test.describe('Team approval from a row (UI spec §12.2)', () => {
  test.skip(!HAS_CORE_UI, 'gateway without the core-objects Approvals rows');

  for (const version of ['0.8', '0.7'] as const) {
    test(`v${version} mandate: Lisa opens the team approval in place and approves it; the AS records her approval`, async ({ page, request }) => {
      test.setTimeout(180_000);
      const team = await setUpTeam(request);
      await emailApprovalCap(request, team);
      const mandate = await tomEmailMandate(request, team.tom, team.groupId, 'Row approval test: an email to several recipients, above the team cap.', false, version);
      expect(mandate.status).toBe('active');

      // Lisa signs in first: a gateway publishes its person's reader key at sign-in, and the proposal is sealed to the keys there are.
      await signInToGateway(page, team.lisa.apiKey);
      await handleOnboarding(page);
      // By her id, not /users/me: `request` holds Tom's session cookie (tomEmailMandate), and the server prefers it to the key header.
      await expect.poll(async () => (await request.get(`${SP_URL}/api/users/${team.lisa.id}/pubkey`, { headers: { 'x-api-key': team.lisa.apiKey } })).status(), { timeout: 15_000 }).toBe(200);
      const args = { to: ['row-a@example.com', 'row-b@example.com'], subject: 'TR5 Row Approval', body: 'Hello both.' };
      const executionContext = version === '0.8' ? { recipient_count: 2 } : { recipient_count: 2, action_type: 'send' };
      let id: string;
      let forTicket: Record<string, unknown>;
      if (version === '0.8') {
        const filed = await spApiPropose(request, team.tom.apiKey, {
          mandate, profileId: EMAIL_ESC_ID, pendingDomains: [team.tom.id], tool: 'mail__send_message', actionType: 'send',
          args, executionContext, approverIds: [team.lisa.id, team.andreas.id],
        });
        id = filed.id;
        forTicket = { proposalContentHash: filed.proposalContentHash };
      } else {
        // An older gateway files the arguments in the clear.
        const created = await request.post(`${SP_URL}/api/proposals`, {
          headers: { 'x-api-key': team.tom.apiKey },
          data: {
            authorization_id: mandate.authorization_id, profile_id: EMAIL_ESC_ID, pending_domains: [team.tom.id], tool: 'mail__send_message',
            tool_args: args, execution_context: executionContext, pending_approvers: [team.lisa.id, team.andreas.id], created_by: team.tom.id,
          },
        });
        expect(created.ok(), await created.text()).toBe(true);
        id = ((await created.json()) as { proposal: { id: string } }).proposal.id;
        forTicket = { toolArgs: args };
      }

      await page.click('.sidebar-item:has-text("Approvals")');
      await page.waitForURL('**/approvals');
      // A lone item opens by itself (its card); otherwise the list shows its row first.
      const row = page.locator(`[data-testid="approval-row"][data-proposal-id="${id}"]:not(.is-open)`);
      const lone = page.locator(`[data-testid="approval-card"][data-proposal-id="${id}"]`);
      await expect(row.or(lone).first()).toBeVisible({ timeout: 30_000 });
      if (await row.count()) {
        // In the list: one sentence (manifest template), and it says others are involved.
        await expect(row.getByTestId('approval-row-summary')).toContainText('TR5 Row Approval', { timeout: 30_000 });
        await expect(row).toContainText('Team approval');
      }
      const card = await openApprovalById(page, id);
      await expect(card.getByTestId('approval-summary')).toContainText('TR5 Row Approval', { timeout: 30_000 });
      await card.locator('button:has-text("Approve")').click();
      let approvalRecordId = '';
      await expect(async () => {
        const got = await request.get(`${SP_URL}/api/proposals/${encodeURIComponent(id)}`, { headers: { 'x-api-key': team.lisa.apiKey } });
        const p = (await got.json()).proposal as { approvedBy?: Record<string, { receiptId?: string }> };
        expect(Object.keys(p.approvedBy ?? {})).toContain(team.lisa.id);
        approvalRecordId = p.approvedBy?.[team.lisa.id]?.receiptId ?? '';
      }).toPass({ timeout: 30_000 });
      expect(approvalRecordId).not.toBe('');
      // Nothing has run yet: Lisa's card waits, and says the owner's gateway runs it now (approved by the owner, 2026-12-29).
      await expect(page.getByTestId('decision-waiting')).toContainText("'s gateway runs it now", { timeout: 15_000 });

      // One approval, one ticket, one id everywhere (0.59 Touch ID kit walk: Ben's stamp showed his approval record's id as
      // "Ticket …", Anna's Tickets page another id). Tom's side asks for the ticket of the approved proposal, as his gateway
      // does when it runs it; the ticket has its own id, never Lisa's approval record's. Lisa's card waits for that outcome,
      // then shows its stamp: the stamp names no ticket, least of all her approval record.
      const ticket = await spApiReceipt(request, team.tom.apiKey, {
        authorizationId: mandate.authorization_id, profileId: EMAIL_ESC_ID,
        action: 'mail__send_message', actionType: 'send', proposalId: id,
        executionContext, ...forTicket,
      });
      expect(ticket.status, JSON.stringify(ticket.body)).toBe(201);
      const ticketId = String((ticket.body.ticket as { id?: string } | undefined)?.id ?? '');
      expect(ticketId).not.toBe('');
      expect(ticketId).not.toBe(approvalRecordId);

      const stamp = page.getByTestId('decision-stamp');
      let stampText = '';
      await expect(async () => {
        stampText = (await stamp.textContent({ timeout: 1_000 }).catch(() => '')) ?? '';
        expect(stampText).toContain('Approved');
      }).toPass({ timeout: 30_000 });
      expect(stampText).not.toContain(approvalRecordId.slice(0, 8));
      expect(stampText).not.toMatch(/Ticket/);
      // Tom's side has the ticket now (the AS set the proposal executed when it issued it), so the stamp says so (D2, owner
      // decision 2026-12-30): "<Owner>'s gateway got the ticket." It never claims the action ran.
      expect(stampText).toContain("Tom's gateway got the ticket.");
      expect(stampText).not.toMatch(/runs it now|\bran\b/);
    });
  }
});

/**
 * AU8 — several reads per preview (temp/briefs/au8-brief.md), on the real
 * stack (Authority Server + gateway + the erp connector, over the browser).
 *
 * C1: a review-mode `erp__create_quote` proposal — the manifest now declares
 *     TWO reads (`get_customer` attached to `customer_id`, `get_item` for
 *     each `lines` element attached to `item`) — merges the bound args with
 *     those reads into one card: the customer's real name next to its bound
 *     id (`cust-1`), the line as a table row with the item's real name next
 *     to `item-1`, and the total formatted as money ("385.00 EUR").
 * D:  a review-mode `erp__send_quote` proposal on a REAL quote (created via
 *     an automatic mandate and a real MCP tool call, so get_quote has
 *     something to read) — the single-object legacy preview (unchanged
 *     manifest config) still works, with its `lines` now rendered as a
 *     table (the generic renderer upgrade, AU8 build item 4's last bullet).
 *
 * Both proposals are filed by the AI through this gateway (a real MCP call),
 * never fabricated on the Authority Server: the card reads only for a request
 * this gateway filed itself (gateway R3-1, card-reads-here.ts). The order:
 * the automatic mandate and the real quote first, then ONE review mandate;
 * from then on both mandates match every call, and the fail-safe tie-break
 * (scope-specificity.ts) routes each call to the review one, as a proposal.
 *
 * A manifest with ONE object (unchanged shape) is covered by the unit tests
 * this change kept passing (apps/mcp-server/test/preview.test.ts,
 * crm-preview.test.ts) and by D above (erp__send_quote's own preview config
 * is untouched) — not duplicated here as a third browser case.
 */
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import {
  test, expect,
  SP_URL, GW_MCP_URL, INTERNAL_SECRET,
  registerOnSP, signInToGateway, handleOnboarding, activateIntegration,
  spApiAttest, latestProfileId,
  openApprovalCard,
  selectQueueView,
} from './fixtures';
import { hashGateContent, hashExecutionContext, computeBoundsHash, computeScopeHash } from '../src/helpers/crypto.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const SCREENSHOT_DIR = join(__dirname, '..', 'test-results', 'au8');
mkdirSync(SCREENSHOT_DIR, { recursive: true });

const SALES_PROFILE = latestProfileId('sales');
const BOUNDS_KEY_ORDER = [
  'profile', 'read_access', 'value_max', 'discount_max', 'order_value_daily_max',
  'quote_daily_max', 'send_daily_max', 'order_daily_max', 'setup_daily_max',
];
const SCOPE = { currency: 'EUR' };

function salesBounds(overrides: Partial<Record<string, number | string>> = {}) {
  return {
    profile: SALES_PROFILE, read_access: 'unlimited', value_max: 1000, discount_max: 10,
    order_value_daily_max: 5000, quote_daily_max: 10, send_daily_max: 10, order_daily_max: 0, setup_daily_max: 0,
    ...overrides,
  };
}

/** Pushes the gate content (intent) a mandate needs — the Gatekeeper checks
 *  this locally before an AUTOMATIC call may run (same mechanism
 *  hap-e2e/test/erp-quote-revisions.test.ts uses via its own GatewayClient
 *  helper; done here with a raw fetch since fixtures.ts is Playwright-only). */
async function pushGateContent(opts: {
  authorizationId: string; boundsHash: string; scopeHash: string; path: string; intent: string;
}): Promise<void> {
  const res = await fetch(`${GW_MCP_URL}/internal/gate-content`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Internal-Secret': INTERNAL_SECRET },
    body: JSON.stringify({
      authorizationId: opts.authorizationId,
      boundsHash: opts.boundsHash,
      contextHash: opts.scopeHash,
      context: SCOPE,
      path: opts.path,
      gateContent: { intent: opts.intent },
    }),
  });
  if (!res.ok) throw new Error(`pushGateContent failed (${res.status}): ${await res.text()}`);
}

const QUOTE_ARGS = { customer_id: 'cust-1', lines: [{ item_id: 'item-1', qty: 10 }], discount_pct: 0, value: 385, currency: 'EUR' };
const REVIEW_INTENT = 'AU8 e2e: review quotes and quote sends before they happen.';

/** One tool call by the AI, through this gateway's MCP server. */
async function callAgent(name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const client = new Client({ name: 'au8-e2e-agent', version: '1.0.0' }, { capabilities: {} });
  await client.connect(new SSEClientTransport(new URL(`${GW_MCP_URL}/sse`)));
  try {
    const r = await client.callTool({ name, arguments: args }, undefined, { timeout: 90_000 });
    const text = ((r.content ?? []) as Array<{ text?: string }>).map((c) => c.text ?? '').join('\n');
    return { text, isError: r.isError === true };
  } finally {
    await client.close();
  }
}

// Runs only against a gateway that has AU8 (CI runs the journeys against the
// gateway's main branch, which may not have it yet).
const GW_PREVIEW_TS = join(__dirname, '..', '..', 'suveren-gateway', 'apps', 'mcp-server', 'src', 'lib', 'preview.ts');
const HAS_AU8 = existsSync(GW_PREVIEW_TS) && readFileSync(GW_PREVIEW_TS, 'utf8').includes('planPreviewReads');

test.describe.serial('AU8: several reads per preview (real stack)', () => {
  test.skip(!HAS_AU8, 'gateway without AU8 (several reads per preview)');
  let apiKey: string;
  let userDid: string;
  let quoteId = '';

  test('setup: register, sign in, activate ERP', async ({ page }) => {
    test.setTimeout(120_000);
    apiKey = await registerOnSP(page, 'AU8 Preview Reads');
    const sess = await page.request.post(`${SP_URL}/api/auth/session`, { headers: { 'x-api-key': apiKey } });
    expect(sess.ok()).toBe(true);
    userDid = (await sess.json()).user.did;

    await signInToGateway(page, apiKey);
    await handleOnboarding(page);
    await activateIntegration(page, 'ERP');
  });

  test('C1: create_quote card merges bound args with its reads — customer name, item name, table row, 385.00 EUR', async ({ page }) => {
    test.setTimeout(150_000);
    // 1. An AUTOMATIC mandate and a real quote while it is the only match: D's
    //    get_quote preview needs a quote that exists.
    const autoBounds = salesBounds();
    const autoIntent = 'AU8 e2e: create and send quotes automatically, within bounds.';
    const autoAtt = await spApiAttest(page.request, apiKey, {
      profile_id: SALES_PROFILE, domain: 'owner', did: userDid,
      bounds: autoBounds, bounds_hash: computeBoundsHash(autoBounds, BOUNDS_KEY_ORDER), scope_hash: computeScopeHash(SCOPE, ['currency']),
      gate_content_hashes: hashGateContent({ intent: autoIntent }),
      execution_context_hash: hashExecutionContext({ value: 385, discount_pct: 0, quote_count_daily: 0, send_count_daily: 0 }),
      // No defer_commitment -> automatic (spApiAttest's own default).
    });
    expect(autoAtt.status).toBe('active');
    await pushGateContent({
      authorizationId: autoAtt.authorization_id as string,
      boundsHash: computeBoundsHash(autoBounds, BOUNDS_KEY_ORDER),
      scopeHash: computeScopeHash(SCOPE, ['currency']),
      path: SALES_PROFILE,
      intent: autoIntent,
    });
    const created = await callAgent('erp__create_quote', QUOTE_ARGS);
    expect(created.isError, created.text).toBeFalsy();
    const quote = JSON.parse(created.text) as { id: string; revision: number };
    expect(quote.revision).toBe(1);
    quoteId = quote.id;

    // 2. The REVIEW mandate both cards are filed under (its intent shows on both).
    const reviewBounds = salesBounds();
    const reviewAtt = await spApiAttest(page.request, apiKey, {
      profile_id: SALES_PROFILE, domain: 'owner', did: userDid,
      bounds: reviewBounds, bounds_hash: computeBoundsHash(reviewBounds, BOUNDS_KEY_ORDER), scope_hash: computeScopeHash(SCOPE, ['currency']),
      gate_content_hashes: hashGateContent({ intent: REVIEW_INTENT }),
      execution_context_hash: hashExecutionContext({ value: 385, discount_pct: 0, quote_count_daily: 0, send_count_daily: 0 }),
      defer_commitment: true,
    });
    expect(reviewAtt.status).toBe('active');
    // A real mandate-sign (AgentReviewPage.tsx) pushes the gate content
    // (intent) to this gateway's local store right away — a mandate made
    // via the raw AS API, as above, must do the same or the card's Intent
    // box never finds it locally AND the AS never had it either (a
    // personal mandate's intent is only ever local — see
    // use-proposal-intent.ts's module doc comment).
    await pushGateContent({
      authorizationId: reviewAtt.authorization_id as string,
      boundsHash: computeBoundsHash(reviewBounds, BOUNDS_KEY_ORDER),
      scopeHash: computeScopeHash(SCOPE, ['currency']),
      path: SALES_PROFILE,
      intent: REVIEW_INTENT,
    });

    // 3. The AI's create_quote now waits for approval: filed by this gateway.
    const proposed = await callAgent('erp__create_quote', QUOTE_ARGS);
    expect(proposed.text, 'the call routes to the review mandate').toMatch(/Proposal ID: /);

    await signInToGateway(page, apiKey);
    await page.click('.sidebar-item:has-text("Approvals")');
    await page.waitForURL('**/approvals');
    await selectQueueView(page, 'me');

    const card = await openApprovalCard(page, 'create_quote');
    // UI3: the row reads as one sentence from the erp manifest's template
    // (gateway feat/erp-local-production adds "to <customer> (<id>)" via {customer_id|ref}).
    const openRow = page.getByTestId('approval-card');
    if (await openRow.count()) {
      await expect(openRow.getByTestId('approval-summary')).toHaveText(/^Quote of 385\.00 EUR net( to (Steiner Landtechnik GmbH|cust-1))? — 0 % discount$/, { timeout: 20_000 });
    }
    // Wait for the gateway's own live read (get_customer + get_item) to
    // settle — generous on CI, where the erp connector's own npm install
    // (first activation, same temp dataDir every run) and the two
    // sequential reads together can run well past a tight local-dev budget.
    await expect(card.locator('[data-preview-status="ok"]')).toBeVisible({ timeout: 45_000 });

    // Identity: the customer's real name next to its bound id.
    await expect(card).toContainText('Steiner Landtechnik GmbH');
    await expect(card).toContainText('cust-1');
    // display.labels (2026-10-13 follow-up): manifest labels, not humanized keys.
    await expect(card).toContainText('Customer');
    await expect(card).toContainText('Discount');
    await expect(card).toContainText('Total (net)');
    // The customer's own money fields, manifest-labelled and money-formatted.
    await expect(card).toContainText('Credit limit');
    await expect(card).toContainText('10,000.00 EUR');
    await expect(card).toContainText('Open balance');
    await expect(card).toContainText('1,200.00 EUR');

    // The card's merged table (the read's item name). The bound-args fold below
    // the card now shows the raw `lines` as a table too (one rule for records,
    // gateway 0.35.2), so pick the merged one by what only it carries.
    const table = card.locator('table.preview-table').filter({ hasText: 'Keilriemen SPB 2000' });
    await expect(table).toBeVisible();
    await expect(table).toContainText('Item'); // manifest label, not "Item id"
    await expect(table).toContainText('Keilriemen SPB 2000');
    await expect(table).toContainText('item-1');
    await expect(table).toContainText('List price');
    await expect(card).toContainText('385.00 EUR');

    // The legend + sealed/encrypted marker, same as the mockup and the
    // other "What will be sent" box.
    // AU10 moved the legend to the end of the card and added the AI's colour.
    await expect(card).toContainText('sealed — approved and executed exactly so');
    await expect(card).toContainText('from the system — read by the gateway, not by the AI');

    // The intent now resolves locally (pushGateContent above) — never the
    // "not available" fallback.
    await expect(card).toContainText(REVIEW_INTENT);
    await expect(card).not.toContainText('Intent not available');

    await card.screenshot({ path: join(SCREENSHOT_DIR, 'c1-create-quote-card.png') });
  });

  test('D: send_quote card still works — single-object legacy preview, lines now rendered as a table', async ({ page }) => {
    test.setTimeout(120_000);
    // The real quote from C1; both mandates match, the review one takes the call.
    expect(quoteId, 'C1 created the quote').toBeTruthy();
    const proposed = await callAgent('erp__send_quote', { id: quoteId, value: 385, discount_pct: 0, currency: 'EUR', revision: 1 });
    expect(proposed.text, 'the call routes to the review mandate').toMatch(/Proposal ID: /);

    await signInToGateway(page, apiKey);
    await page.click('.sidebar-item:has-text("Approvals")');
    await page.waitForURL('**/approvals');
    await selectQueueView(page, 'me');

    const card = await openApprovalCard(page, 'send_quote');
    await expect(card).toBeVisible({ timeout: 30_000 });
    await expect(card.locator('[data-preview-status="ok"]')).toBeVisible({ timeout: 45_000 });

    // The single-object preview (erp.json's send_quote config, unchanged)
    // still resolves, and its `lines` array now renders as a real table
    // (the generic renderer upgrade) instead of a compact one-line list.
    const table = card.locator('table.preview-table');
    await expect(table).toBeVisible();
    await expect(table).toContainText('item-1');
    await expect(card).toContainText('385');

    // The intent resolves locally (pushGateContent above) — never the "not
    // available" fallback, same expectation as C1.
    await expect(card).toContainText(REVIEW_INTENT);
    await expect(card).not.toContainText('Intent not available');

    await card.screenshot({ path: join(SCREENSHOT_DIR, 'd-send-quote-card.png') });
  });
});

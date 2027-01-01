/**
 * Exactly-once execution — one request, one ticket, one count, one execution, pinned end to end under a v0.8 mandate (what a
 * released gateway gets), with a real connector process and no simulation.
 *
 * 1. An approved request hit by several triggers at once. The protocol guarantees one TICKET per logical execution (Cumulative
 *    Tracking rule 5). On 2026-09-04 that held perfectly and the tool still ran twice: two triggers inside one gateway process (the
 *    control-plane's post-resolve nudge and the 5 s poll) both requested a ticket for the same committed proposal; the AS replayed
 *    the original to the second caller, as the spec says a same-caller retry must receive; and nothing on the gateway side knew the
 *    tool had already been called. Two workflow dispatches, one ticket id, a duplicate stopped only by the deploy host's 409. The
 *    test recreates two triggers at one approved request, and makes sure they overlap: the first ticket request (the gateway's own
 *    loop) is made to wait on its way, and the AI's two checks by id read the proposal as still approved and not run before it goes
 *    on. (More nudges would add nothing: while the loop runs, the gateway drops them.) Fired at once without that wait, the first
 *    was usually finished before the second looked, and the test passed with every guard removed.
 *
 * 2. An automatic request whose ticket answer is lost on the way back. The Authority Server has issued and counted the ticket; the
 *    gateway asks again with the same idempotency key and must get the original, and run the tool once.
 *
 * The one test double is src/helpers/as-relay.ts on the gateway's Authority Server address: it passes everything on, and holds the
 * one message named above. Both assert on the EFFECT: one row in the records connector's own database, read by a separate process. Real Authority Server,
 * real gateway (control plane + MCP server). A gateway that stops in between is test/crash-window-resume.test.ts. The people here
 * have no device chain, so the approval is the API key's.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { canonicalize } from '@humanagencyp/hap-core';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { ProcessManager } from '../src/helpers/process-manager';
import { SPClient } from '../src/helpers/sp-client';
import { GatewayClient, internalSecretHeaders } from '../src/helpers/gateway-client';
import {
  GATEWAY_SUPPORTED_VERSIONS, PROFILES_DIR, RECORDS_DIST, RECORDS_INTEGRATION, RECORDS_PROFILE_ID, ROOT,
  grantRecordsMandate, recordTitles, sleep, textOf, writesCounted,
} from '../src/helpers/gateway-stack';
import { startAsRelay, type AsRelay } from '../src/helpers/as-relay';
import { sha256Hash } from '../src/helpers/crypto';
import { e2ePort } from '../src/helpers/ports.js';

const SP_PORT = e2ePort(16410);
const REVIEW_RELAY_PORT = e2ePort(16411);
const AUTOMATIC_RELAY_PORT = e2ePort(16412);
const SP_URL = `http://localhost:${SP_PORT}`;
const REVIEW_GW_PORT = e2ePort(16440);
const AUTOMATIC_GW_PORT = e2ePort(16441);

const pm = new ProcessManager();
const sp = new SPClient(SP_URL);

interface World {
  pm: ProcessManager; url: string; dataDir: string; agent: Client; apiKey: string; groupId: string; authorizationId: string;
}

/** A person, their gateway (own data folder, records connector running) and their v0.8 records mandate. */
async function world(o: { name: string; manager: ProcessManager; port: number; asUrl: string; mode: 'review' | 'automatic' }): Promise<World> {
  const user = await sp.register(o.name, `${o.name.toLowerCase()}-${Date.now()}@test.com`);
  const groupId = await sp.getPersonalGroupId(user.apiKey);
  const dataDir = o.manager.getDataDir();
  await o.manager.startGateway({ simulation: false, port: o.port, spUrl: o.asUrl, spApiKey: user.apiKey, profilesDir: PROFILES_DIR });
  const url = `http://localhost:${o.port}`;
  const gw = new GatewayClient(url);
  await gw.configure({ sessionCookie: `api-key=${user.apiKey}`, apiKey: user.apiKey });
  const m = await grantRecordsMandate(sp, {
    apiKey: user.apiKey, did: user.user.did, intent: 'exactly-once e2e', mode: o.mode, groupId, supportedVersions: GATEWAY_SUPPORTED_VERSIONS,
  });
  expect(m.version).toBe('0.8');
  await gw.pushGateContent({ authorizationId: m.authorizationId, boundsHash: m.boundsHash, contextHash: m.scopeHash, context: {} }, RECORDS_PROFILE_ID, m.gateContent);
  await gw.addIntegration(RECORDS_INTEGRATION);
  await gw.waitForIntegration('records');
  const agent = new Client({ name: 'hap-e2e-exactly-once-agent', version: '0.1.0' }, { capabilities: {} });
  await agent.connect(new SSEClientTransport(new URL(`${url}/sse`)));
  return { pm: o.manager, url, dataDir, agent, apiKey: user.apiKey, groupId, authorizationId: m.authorizationId };
}

const argsFor = (title: string) => ({ type: 'note', title, content: 'exactly-once e2e' });
const createRecord = async (w: World, title: string) => textOf(await w.agent.callTool({ name: 'records__create_record', arguments: argsFor(title) }));
/** The downstream effect: rows of this title in the connector's own database. */
const effects = async (w: World, title: string) => (await recordTitles(w.dataDir)).filter((t) => t === title).length;
const counted = (w: World) => writesCounted(SP_URL, w.apiKey, w.authorizationId);
const ticketsOf = async (w: World) => (await sp.getGroupTickets(w.apiKey, w.groupId)).tickets;

interface JournalRow { ticketId: string; requestKey?: string; proposalId?: string; state: string }
function journal(w: World): JournalRow[] {
  const file = join(w.dataDir, 'execution-journal.json');
  return existsSync(file) ? (JSON.parse(readFileSync(file, 'utf8')) as { entries: JournalRow[] }).entries : [];
}

beforeAll(async () => {
  if (!existsSync(RECORDS_DIST)) {
    execSync('npm run build', { cwd: join(ROOT, 'hap-records-mcp'), stdio: 'pipe', timeout: 120_000 });
  }
  pm.buildGateway();
  await pm.startSP(SP_PORT);
}, 180_000);

afterAll(async () => {
  await pm.killAll();
});

describe('v0.8, an approved request hit by several triggers at once', () => {
  const TITLE = `Once Record ${Date.now()}`;
  let relay: AsRelay;
  let w: World;
  let proposalId: string;
  let countedBefore: number;

  const callCheckPending = async () =>
    textOf(await w.agent.callTool({ name: 'check-pending-commitments', arguments: { proposal_id: proposalId } }));

  beforeAll(async () => {
    relay = await startAsRelay({ port: REVIEW_RELAY_PORT, asPort: SP_PORT });
    w = await world({ name: 'OnceReview', manager: pm, port: REVIEW_GW_PORT, asUrl: `http://localhost:${REVIEW_RELAY_PORT}`, mode: 'review' });
  }, 180_000);
  afterAll(async () => {
    await w?.agent.close().catch(() => {});
    await relay?.close();
  });

  it('a review-mode write becomes a proposal: no effect, no ticket, no count yet', async () => {
    countedBefore = await counted(w);
    const text = await createRecord(w, TITLE);
    expect(text).toContain('Awaiting commitment');
    proposalId = text.match(/Proposal ID: ([a-f0-9]+)/)![1];
    expect(await effects(w, TITLE)).toBe(0);
    expect(await counted(w)).toBe(countedBefore);
    expect(await ticketsOf(w)).toEqual([]);
    expect(relay.ticketRequests).toEqual([]);
  });

  it('commit, then the AI asks twice while the first trigger waits for its ticket: one effect, one ticket, one count', async () => {
    const first = relay.holdNextTicketRequest();
    const res = await fetch(`${SP_URL}/api/proposals/${proposalId}/resolve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': w.apiKey },
      // Under v0.8 a decision names what it was taken on: the fingerprint of the AI's arguments, worked out here.
      body: JSON.stringify({ action: 'commit', domain: 'owner', proposalContentHash: sha256Hash(canonicalize(argsFor(TITLE))) }),
    });
    const resolved = await res.json();
    expect(res.ok, JSON.stringify(resolved)).toBe(true);
    expect(resolved.status).toBe('committed');

    // The collision, on purpose. The gateway's loop (nudged by the control plane, or its own poll) has asked for the ticket and waits;
    // at the server the proposal is still `committed`. Then the AI asks twice, and both checks read it as such.
    const nudged = await fetch(`${w.url}/internal/run-committed`, { method: 'POST', headers: internalSecretHeaders(w.url) });
    expect(nudged.status).toBe(200);
    await first.arrived;
    const readsBefore = relay.reads(`/api/proposals/${proposalId}`);
    const checks = Promise.all([callCheckPending(), callCheckPending()]);
    const deadline = Date.now() + 15_000;
    while (relay.reads(`/api/proposals/${proposalId}`) < readsBefore + 2) {
      if (Date.now() > deadline) throw new Error('the two checks by the AI did not read the proposal');
      await sleep(50);
    }
    await sleep(1_000); // what they do with it, they do before the first one's ticket comes
    first.release();
    await checks;

    // Let the poll loop take at least one more pass over an already-executed
    // proposal (it polls every 5 s) before counting.
    await sleep(7_000);

    // 1. THE assertion: one record.
    expect(await effects(w, TITLE)).toBe(1);

    // 2. The gateway's own record: one journal row, done.
    const rows = journal(w).filter((e) => e.proposalId === proposalId);
    expect(rows).toHaveLength(1);
    expect(rows[0].state).toBe('done');

    // 3. The Authority Server's record: one v0.8 ticket for this proposal, counted once. (This half already
    //    held on 2026-09-04 — it is here so a regression on either side shows.)
    const forProposal = (await ticketsOf(w)).filter((t) => t.proposalId === proposalId);
    expect(forProposal).toHaveLength(1);
    expect(forProposal[0].id).toBe(rows[0].ticketId);
    expect(forProposal[0].version).toBe('0.8');
    expect(await counted(w)).toBe(countedBefore + 1);

    // 4. Every later check reports "executed" and refuses to run it again.
    // Gateway PR #115 (fix/keep-execution-result): a later check now returns
    // the gateway's own retained result ("approved and executed... Result:
    // ...") instead of falling through to the generic "already been
    // EXECUTED ... did not retain its output" — the exact regression that
    // PR fixes. Either phrasing refuses a re-run; assert the NEW one and
    // that the stale "did not retain its output" text is gone.
    const later = await callCheckPending();
    expect(later).toMatch(/approved and executed/);
    expect(later).not.toContain('did not retain its output');
    expect(await effects(w, TITLE)).toBe(1);
  }, 60_000);
});

describe('v0.8, an automatic request whose ticket answer is lost', () => {
  const pm2 = new ProcessManager(); // its own gateway: another person, another data folder
  let relay: AsRelay;
  let w: World;

  beforeAll(async () => {
    relay = await startAsRelay({ port: AUTOMATIC_RELAY_PORT, asPort: SP_PORT });
    w = await world({ name: 'OnceAutomatic', manager: pm2, port: AUTOMATIC_GW_PORT, asUrl: `http://localhost:${AUTOMATIC_RELAY_PORT}`, mode: 'automatic' });
  }, 180_000);
  afterAll(async () => {
    await w?.agent.close().catch(() => {});
    await pm2.killAll();
    await relay?.close();
  });

  it('the gateway asks again with the same key: one ticket, one count, one effect', async () => {
    const title = `Same key ${Date.now()}`;
    const countedBefore = await counted(w);
    const lost = relay.withholdNextTicketAnswer();
    const answer = await createRecord(w, title);

    const first = (await lost).body.ticket as { id: string; idempotencyKey: string; version: string };
    expect(first.version).toBe('0.8');
    // The gateway sent the request twice, under one key, and the Authority Server signed that key into the one ticket.
    expect(relay.ticketRequests.map((r) => r.idempotencyKey)).toEqual([first.idempotencyKey, first.idempotencyKey]);
    expect((await ticketsOf(w)).map((t) => t.id)).toEqual([first.id]);
    expect(await counted(w)).toBe(countedBefore + 1);
    expect(await effects(w, title), answer).toBe(1);
    expect(journal(w)).toMatchObject([{ requestKey: first.idempotencyKey, ticketId: first.id, state: 'done' }]);
  }, 60_000);

  // Cumulative Tracking, rule 5, lists "agent re-run" among the retries that count once; no gateway can tell one from a new request.
  // Recorded for v0.9 in content/0.8/review.md, 'A ticket the Gatekeeper abandons, and "agent re-run" in Exactly-once'.
  it('the control: asked a second time by the AI, it is a new request: its own key, ticket, count and effect', async () => {
    const title = `New key ${Date.now()}`;
    const countedBefore = await counted(w);
    await createRecord(w, title);
    await createRecord(w, title);
    const keys = relay.ticketRequests.slice(-2).map((r) => r.idempotencyKey);
    expect(new Set(keys).size).toBe(2);
    expect(await counted(w)).toBe(countedBefore + 2);
    expect(await effects(w, title)).toBe(2);
  }, 60_000);
});

/**
 * A gateway stopped in the middle of an approved action, on the review path, through the real wiring, under a v0.8 mandate (what a
 * released gateway gets). Two windows:
 *
 *   1. after the ticket, before the action started: it runs exactly once after the restart (gateway re-check R2 F1, 2026-12-29);
 *   2. after the action started, before its result was known: it is never run a second time, and the AI is told that nobody knows.
 *
 * Window 1. An approved request: the gateway asks the Authority Server for its ticket, the server issues it (and marks the
 * proposal executed), and the gateway is killed (SIGKILL, both halves, as a power cut would) before the answer arrives.
 * After the restart and sign-in the gateway must run the action exactly once under the original ticket.
 *
 * With device keys on (production since 2026-11-26) the Authority Server deletes the proposal's content in the same
 * step that issues the ticket. Before the fix the gateway had nothing to resume with, and the action never ran. The
 * gateway now keeps the approved arguments itself, sealed with its vault key (approved-args.enc.json), from just
 * before the ticket request until the run starts.
 *
 * Window 2. The gateway has written "started" and called the connector. Whether the action happened cannot be told from the
 * gateway's side, so both cases are tested: the connector ran it and its answer was lost, and the connector never saw the call.
 * In both the restarted gateway must ask for no ticket, call nothing, and say that the result is not known.
 *
 * Real Authority Server, real control plane + MCP server (secret over fd 3, as bundle/server.js), real records connector (its
 * own database is the effect oracle), no simulation. Two test doubles, both pipes that pass everything on and hold back one
 * message: src/helpers/as-relay.ts on the gateway's Authority Server address, and for window 2 test/fixtures/stdio-relay.mjs in
 * front of the connector process. Runs in both device-keys legs; the content-deletion assertion applies only where the switch
 * is on. The person has no device chain here, so the approval is the API key's.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execSync, type ChildProcess } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { canonicalize } from '@humanagencyp/hap-core';
import { ProcessManager } from '../src/helpers/process-manager';
import { SPClient } from '../src/helpers/sp-client';
import { GatewayClient } from '../src/helpers/gateway-client';
import { startAsRelay, type AsRelay } from '../src/helpers/as-relay';
import {
  GATEWAY_SUPPORTED_VERSIONS, GW_DIR, ROOT, RECORDS_DIST, RECORDS_INTEGRATION, RECORDS_PROFILE_ID,
  ControlPlaneClient, asKeyEnv, ed25519Keypair, grantRecordsMandate, newSecret,
  recordTitles, sleep, stackEnv, textOf, writesCounted, type StackOptions,
} from '../src/helpers/gateway-stack';
import { sha256Hash } from '../src/helpers/crypto.js';
import { e2ePort } from '../src/helpers/ports.js';

const AS_PORT = e2ePort(18350);
const RELAY_PORT = e2ePort(18351);
const CP_PORT = e2ePort(18352);
const MCP_PORT = e2ePort(18353);
const REAL_AS = `http://localhost:${AS_PORT}`;
const DEVICE_KEYS_ON = process.env.SUVEREN_DEVICE_KEYS === 'on';

const KEY = ed25519Keypair();
const pm = new ProcessManager();
const dataDir = mkdtempSync(join(tmpdir(), 'hap-e2e-crash-window-'));
const stack: StackOptions = { dataDir, ports: { cp: CP_PORT, mcp: MCP_PORT }, secret: newSecret(), asUrl: `http://localhost:${RELAY_PORT}` };
const sp = new SPClient(REAL_AS);
const cp = new ControlPlaneClient(`http://localhost:${CP_PORT}`);
const mcpInternal = new GatewayClient(`http://localhost:${MCP_PORT}`, stack.secret);
let apiKey = '';
let did = '';
let groupId = '';
let authorizationId = '';
let agent: Client | null = null;
const halves: Record<'cp' | 'mcp', ChildProcess | null> = { cp: null, mcp: null };

let relay: AsRelay;

// ── The gateway's two halves, started as bundle/server.js does (one secret over fd 3, one data folder) ──────────────
async function startGateway(): Promise<void> {
  halves.cp = await pm.startManaged('cp', process.execPath, ['apps/control-plane/dist/index.mjs'], {
    cwd: GW_DIR, env: stackEnv(stack), healthUrl: `http://localhost:${CP_PORT}/health`, port: CP_PORT, fd3Secret: stack.secret,
  });
  halves.mcp = await pm.startManaged('mcp', process.execPath, ['apps/mcp-server/dist/http.mjs'], {
    cwd: GW_DIR, env: stackEnv(stack), healthUrl: `http://localhost:${MCP_PORT}/health`, port: MCP_PORT, fd3Secret: stack.secret,
  });
}

/** SIGKILL both process groups at once, then wait until both ports are closed. */
async function killGateway(): Promise<void> {
  for (const p of [halves.mcp, halves.cp]) {
    if (p?.pid) { try { process.kill(-p.pid, 'SIGKILL'); } catch { /* already gone */ } }
  }
  await pm.stopProcess('mcp', { confirmDownUrl: `http://localhost:${MCP_PORT}/health` });
  await pm.stopProcess('cp', { confirmDownUrl: `http://localhost:${CP_PORT}/health` });
  halves.cp = null;
  halves.mcp = null;
}

async function connectAgent(): Promise<Client> {
  const c = new Client({ name: 'hap-e2e-crash-window-agent', version: '0.1.0' }, { capabilities: {} });
  await c.connect(new SSEClientTransport(new URL(`http://localhost:${MCP_PORT}/sse`)));
  return c;
}

function journalRowsFor(proposalId: string): Array<{ ticketId: string; state: string; outcome?: string }> {
  const file = join(dataDir, 'execution-journal.json');
  if (!existsSync(file)) return [];
  const parsed = JSON.parse(readFileSync(file, 'utf8')) as { entries: Array<{ ticketId: string; proposalId?: string; state: string; outcome?: string }> };
  return parsed.entries.filter(e => e.proposalId === proposalId);
}

async function proposalOnServer(id: string): Promise<Record<string, unknown>> {
  const res = await fetch(`${REAL_AS}/api/proposals/${id}`, { headers: { 'X-API-Key': apiKey } });
  expect(res.status).toBe(200);
  return ((await res.json()) as { proposal: Record<string, unknown> }).proposal;
}

async function waitFor<T>(what: string, read: () => Promise<T>, ok: (v: T) => boolean, timeoutMs: number): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let v = await read();
  while (!ok(v)) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}: last ${JSON.stringify(v)}`);
    await sleep(1_000);
    v = await read();
  }
  return v;
}

beforeAll(async () => {
  if (!existsSync(RECORDS_DIST)) {
    execSync('npm run build', { cwd: join(ROOT, 'hap-records-mcp'), stdio: 'pipe', timeout: 120_000 });
  }
  pm.buildGateway();
  await pm.startSP(AS_PORT, { env: asKeyEnv(KEY) });
  // a person of their own (a personal mandate: the owner alone approves); the seeded operator has no personal group
  const user = await sp.register('CrashWindowUser', `crash-window-${Date.now()}@test.com`);
  apiKey = user.apiKey;
  did = user.user.did;
  relay = await startAsRelay({ port: RELAY_PORT, asPort: AS_PORT });
  await startGateway();
  const login = await cp.login(apiKey);
  expect(login.status, JSON.stringify(login.body)).toBe(200);

  groupId = await sp.getPersonalGroupId(apiKey); // a personal mandate: the owner alone approves
  const m = await grantRecordsMandate(sp, { apiKey, did, intent: 'crash-window e2e', mode: 'review', groupId, writeDailyMax: 10, supportedVersions: GATEWAY_SUPPORTED_VERSIONS });
  expect(m.version).toBe('0.8');
  authorizationId = m.authorizationId;
  await mcpInternal.pushGateContent(
    { authorizationId: m.authorizationId, boundsHash: m.boundsHash, contextHash: m.scopeHash, context: {} },
    RECORDS_PROFILE_ID,
    m.gateContent,
  );
  await mcpInternal.addIntegration(RECORDS_INTEGRATION);
  await mcpInternal.waitForIntegration('records');
  agent = await connectAgent();
}, 240_000);

afterAll(async () => {
  if (agent) await agent.close().catch(() => {});
  await relay?.close();
  await pm.killAll();
  rmSync(dataDir, { recursive: true, force: true });
});

const argsFor = (title: string) => ({ type: 'note', title, content: 'crash-window e2e' });

/** The AI asks for a record; under the review mandate that is a proposal. */
async function askForRecord(title: string): Promise<string> {
  const text = textOf(await agent!.callTool({ name: 'records__create_record', arguments: argsFor(title) }));
  const id = /Proposal ID: ([\w-]+)/.exec(text)?.[1] ?? '';
  expect(id, text).not.toBe('');
  return id;
}

/** The person approves. Under v0.8 a decision names what it was taken on: the fingerprint of the AI's arguments, worked out here. */
async function approve(proposalId: string, title: string): Promise<void> {
  const res = await fetch(`${REAL_AS}/api/proposals/${proposalId}/resolve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
    body: JSON.stringify({ action: 'commit', domain: 'owner', proposalContentHash: sha256Hash(canonicalize(argsFor(title))) }),
  });
  expect(res.ok, await res.clone().text()).toBe(true);
}

async function within<T>(what: string, p: Promise<T>, ms: number): Promise<T> {
  let t: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([p, new Promise<never>((_, reject) => { t = setTimeout(() => reject(new Error(`timed out waiting for ${what}`)), ms); })]);
  } finally { clearTimeout(t); }
}

const countOf = async (title: string) => (await recordTitles(dataDir)).filter(t => t === title).length;
const ticketsFor = async (proposalId: string) => (await sp.getGroupTickets(apiKey, groupId)).tickets.filter(t => t.proposalId === proposalId);
const requestsFor = (proposalId: string) => relay.ticketRequests.filter(r => r.proposalId === proposalId).length;
const counted = () => writesCounted(REAL_AS, apiKey, authorizationId);

/** Start both halves again, sign in, and bring the records connector back; then connect the AI. */
async function restartGateway(): Promise<void> {
  await startGateway();
  const login = await cp.login(apiKey);
  expect(login.status, JSON.stringify(login.body)).toBe(200);
  // The test runs records from its local build (RECORDS_INTEGRATION), which a restarted gateway refuses as "not a
  // program of the package"; given again, as at the first start (the shipped gateway would start its own install).
  await mcpInternal.addIntegration(RECORDS_INTEGRATION);
  await mcpInternal.waitForIntegration('records');
  agent = await connectAgent();
  // Right after the sign-in the gateway reads its mandates again from the Authority Server; until then a call is refused ("no
  // mandate covers ..."). Wait until the AI is offered the mandate, as it is before the kill.
  await waitFor('the mandate after the restart', async () => textOf(await agent!.callTool({ name: 'list-authorizations', arguments: {} })),
    t => t.includes(`Mandate id: ${authorizationId}`), 30_000);
}

/** Wait for an END state of the row. 'intent' is written just before the tool is called and turns into 'done' or 'failed' when it
 *  answers; reading in between saw 'intent' (e2e main push run 52680014683). */
const waitForEnd = (proposalId: string, timeoutMs: number) =>
  waitFor('the run to end', async () => journalRowsFor(proposalId), r => r.length > 0 && ['done', 'failed'].includes(r[r.length - 1].state), timeoutMs);

describe('v0.8, killed after the ticket was issued and before the action started', () => {
  const TITLE = `crash-window ${Date.now()}`;
  let proposalId = '';
  let ticketId = '';
  let countedBefore = 0;

  it('approved, ticket issued and counted, gateway killed: nothing ran yet, and the approved arguments are kept, not as plain text', async () => {
    countedBefore = await counted();
    proposalId = await askForRecord(TITLE);
    await agent!.close().catch(() => {});
    agent = null;

    const answer = relay.withholdNextTicketAnswer(killGateway);
    await approve(proposalId, TITLE);
    // the gateway's poll loop (5 s) asks for the ticket; the relay kills the gateway with the answer held
    const { body } = await within('the kill on the ticket answer', answer, 60_000);
    expect(body.ticket.version).toBe('0.8');
    expect(body.ticket.proposalId).toBe(proposalId);
    ticketId = body.ticket.id;

    const onServer = await proposalOnServer(proposalId);
    expect(onServer.status).toBe('executed');
    if (DEVICE_KEYS_ON) {
      // what production does: the content went with the ticket
      expect(onServer.toolArgs ?? null).toBeNull();
      expect(onServer.content ?? null).toBeNull();
    }
    expect(journalRowsFor(proposalId).map(r => r.state)).toEqual(['requested']);
    expect(await countOf(TITLE)).toBe(0);
    expect(await counted()).toBe(countedBefore + 1); // the ticket is counted although nothing ran (rule 6)
    const sealed = readFileSync(join(dataDir, 'approved-args.enc.json'), 'utf8');
    expect(sealed).not.toContain(TITLE);
  }, 120_000);

  it('after the restart and sign-in: one effect, under the original ticket, one ticket and one count, and the copy is gone', async () => {
    const before = requestsFor(proposalId);
    await restartGateway();

    const rows = await waitForEnd(proposalId, 150_000);
    expect(rows.map(r => r.state)).toEqual(['done']);
    await sleep(6_000); // one more poll tick: nothing runs again
    expect(await countOf(TITLE)).toBe(1);
    expect(requestsFor(proposalId)).toBeGreaterThan(before); // it asked again, and below: got the original ticket back, no new one

    const tickets = await ticketsFor(proposalId);
    expect(tickets.map(t => t.id)).toEqual([ticketId]);
    expect(rows[0].ticketId).toBe(ticketId);
    expect(await counted()).toBe(countedBefore + 1); // the replay was not counted again
    expect(existsSync(join(dataDir, 'approved-args.enc.json'))).toBe(false);

    const later = textOf(await agent!.callTool({ name: 'check-pending-commitments', arguments: { proposal_id: proposalId } }));
    expect(later).toMatch(/approved and executed/);
    expect(later).not.toMatch(/neither tool_args nor content/);
  }, 240_000);
});

describe('v0.8, killed after the action started and before its result was known: never run a second time', () => {
  const control = join(dataDir, 'stdio-relay');
  const HELD = join(control, 'held');
  /** The same real connector process, behind the pipe that can hold back one message. */
  const RECORDS_BEHIND_RELAY = {
    ...RECORDS_INTEGRATION,
    args: [join(import.meta.dirname, 'fixtures', 'stdio-relay.mjs'), control, ...RECORDS_INTEGRATION.args],
  };

  it.each([
    { hold: 'hold-answer', effects: 1, what: 'the connector ran it and its answer was lost' },
    { hold: 'hold-request', effects: 0, what: 'the connector never saw the call' },
  ])('$what: after the restart still $effects effect(s), no new ticket request, and "not known" is what the AI hears', async ({ hold, effects }) => {
    const title = `ambiguous ${hold} ${Date.now()}`;
    rmSync(control, { recursive: true, force: true });
    mkdirSync(control);
    await mcpInternal.addIntegration(RECORDS_BEHIND_RELAY);
    await mcpInternal.waitForIntegration('records');
    const countedBefore = await counted();
    const proposalId = await askForRecord(title);
    await agent!.close().catch(() => {});
    agent = null;

    writeFileSync(join(control, hold), title);
    await approve(proposalId, title);
    await waitFor('the held connector message', async () => existsSync(HELD), v => v, 60_000);
    if (hold === 'hold-answer') expect(readFileSync(HELD, 'utf8')).toContain('"result"'); // the connector did answer
    expect(journalRowsFor(proposalId).map(r => r.state)).toEqual(['intent']);
    await killGateway();
    expect(await countOf(title)).toBe(effects);
    const [ticket, ...others] = await ticketsFor(proposalId);
    expect(others).toEqual([]);
    expect(ticket.version).toBe('0.8');
    const requests = requestsFor(proposalId);

    await restartGateway();
    // The control: the restarted gateway does run approved actions. Without it, "nothing ran" would also pass on a gateway whose
    // loop is not running at all.
    const control2 = `control ${hold} ${Date.now()}`;
    const controlId = await askForRecord(control2);
    await approve(controlId, control2);
    expect((await waitForEnd(controlId, 60_000)).map(r => r.state)).toEqual(['done']);
    expect(await countOf(control2)).toBe(1);
    // Asked directly as well, the other trigger that runs approved actions, twice; then one more poll tick (5 s).
    const told: string[] = [];
    for (let i = 0; i < 2; i++) {
      told.push(textOf(await agent!.callTool({ name: 'check-pending-commitments', arguments: { proposal_id: proposalId } })));
    }
    await sleep(6_000);

    expect(await countOf(title)).toBe(effects);
    expect(journalRowsFor(proposalId)).toMatchObject([{ state: 'intent', ticketId: ticket.id }]);
    expect(requestsFor(proposalId)).toBe(requests);
    expect((await ticketsFor(proposalId)).map(t => t.id)).toEqual([ticket.id]);
    expect(await counted()).toBe(countedBefore + 2); // this action once, the control once
    for (const t of told) {
      expect(t).toMatch(/it is not known whether it happened/);
      expect(t).not.toMatch(/approved and executed|already been EXECUTED|nothing ran/i);
    }
  }, 300_000);
});

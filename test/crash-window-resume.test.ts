/**
 * The crash window on the review path, through the real wiring (gateway re-check R2 F1, 2026-12-29).
 *
 * An approved request: the gateway asks the Authority Server for its ticket, the server issues it (and marks the
 * proposal executed), and the gateway is killed (SIGKILL, both halves, as a power cut would) before the answer arrives.
 * After the restart and sign-in the gateway must run the action exactly once under the original ticket.
 *
 * With device keys on (production since 2026-11-26) the Authority Server deletes the proposal's content in the same
 * step that issues the ticket. Before the fix the gateway had nothing to resume with, and the action never ran. The
 * gateway now keeps the approved arguments itself, sealed with its vault key (approved-args.enc.json), from just
 * before the ticket request until the run starts.
 *
 * Real Authority Server, real control plane + MCP server (secret over fd 3, as bundle/server.js), real records
 * connector (its own database is the effect oracle). The only test double is a relay on the gateway's Authority Server
 * address that forwards everything and, once, holds the ticket answer while the gateway is killed. Runs in both
 * device-keys legs; the content-deletion assertion applies only where the switch is on.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execSync, type ChildProcess } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, request as httpRequest, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { ProcessManager } from '../src/helpers/process-manager';
import { SPClient } from '../src/helpers/sp-client';
import { GatewayClient } from '../src/helpers/gateway-client';
import {
  GW_DIR, ROOT, RECORDS_DIST, RECORDS_INTEGRATION, RECORDS_PROFILE_ID,
  ControlPlaneClient, asKeyEnv, ed25519Keypair, grantRecordsMandate, newSecret,
  recordTitles, sleep, stackEnv, textOf, type StackOptions,
} from '../src/helpers/gateway-stack';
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
let agent: Client | null = null;
const halves: Record<'cp' | 'mcp', ChildProcess | null> = { cp: null, mcp: null };

// ── The relay: forwards everything; when armed, the first ticket answer is held and the gateway killed ────────────
const relayState = {
  armed: false,
  /** Ticket requests that reached the real Authority Server through the relay. */
  ticketRequests: 0,
  /** Set once the gateway was killed with the ticket answer held. */
  killedOnTicket: false,
};
let relay: Server;

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
  });
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readBody(req);
  const url = req.url ?? '/';
  const isTicket = req.method === 'POST' && url.startsWith('/api/as/ticket');
  if (isTicket) relayState.ticketRequests++;
  const up = httpRequest(
    { host: '127.0.0.1', port: AS_PORT, path: url, method: req.method, headers: { ...req.headers, host: `localhost:${AS_PORT}` } },
    (ur) => {
      if (isTicket && relayState.armed) {
        relayState.armed = false;
        // The server has issued the ticket (and, device keys on, deleted the content). Read its answer in full, kill
        // the gateway, and never deliver it.
        const chunks: Buffer[] = [];
        ur.on('data', (c: Buffer) => chunks.push(c));
        ur.on('end', () => { void killGateway().then(() => { relayState.killedOnTicket = true; res.destroy(); }); });
        return;
      }
      res.writeHead(ur.statusCode ?? 502, ur.headers);
      ur.pipe(res);
    },
  );
  up.on('error', (e) => { res.writeHead(502, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: String(e) })); });
  up.end(body);
}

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
  relay = createServer((req, res) => { void handle(req, res); });
  await new Promise<void>((r) => relay.listen(RELAY_PORT, '127.0.0.1', () => r()));
  await startGateway();
  const login = await cp.login(apiKey);
  expect(login.status, JSON.stringify(login.body)).toBe(200);

  groupId = await sp.getPersonalGroupId(apiKey); // a personal mandate: the owner alone approves
  const m = await grantRecordsMandate(sp, { apiKey, did, intent: 'crash-window e2e', mode: 'review', groupId, writeDailyMax: 5 });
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
  await new Promise<void>((r) => (relay ? relay.close(() => r()) : r()));
  await pm.killAll();
  rmSync(dataDir, { recursive: true, force: true });
});

describe('the gateway is killed after the ticket was issued and before it started the action', () => {
  const TITLE = `crash-window ${Date.now()}`;
  let proposalId = '';

  it('approved, ticket issued, gateway killed: nothing ran yet, and the approved arguments are kept sealed', async () => {
    const r = await agent!.callTool({ name: 'records__create_record', arguments: { type: 'note', title: TITLE, content: 'crash-window e2e' } });
    const text = textOf(r);
    proposalId = /Proposal ID: ([\w-]+)/.exec(text)?.[1] ?? '';
    expect(proposalId, text).not.toBe('');
    await agent!.close().catch(() => {});
    agent = null;

    relayState.armed = true;
    const res = await fetch(`${REAL_AS}/api/proposals/${proposalId}/resolve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
      body: JSON.stringify({ action: 'commit', domain: 'owner' }),
    });
    expect(res.ok, await res.clone().text()).toBe(true);
    // the gateway's poll loop (5 s) asks for the ticket; the relay kills it with the answer held
    await waitFor('the kill on the ticket answer', async () => relayState.killedOnTicket, v => v, 60_000);

    const onServer = await proposalOnServer(proposalId);
    expect(onServer.status).toBe('executed');
    if (DEVICE_KEYS_ON) {
      // what production does: the content went with the ticket
      expect(onServer.toolArgs ?? null).toBeNull();
      expect(onServer.content ?? null).toBeNull();
    }
    expect(journalRowsFor(proposalId).map(r => r.state)).toEqual(['requested']);
    expect(await recordTitles(dataDir)).not.toContain(TITLE);
    const sealed = readFileSync(join(dataDir, 'approved-args.enc.json'), 'utf8');
    expect(sealed).not.toContain(TITLE);
  }, 120_000);

  it('after the restart and sign-in it runs exactly once, under the original ticket, and the copy is gone', async () => {
    const before = relayState.ticketRequests;
    await startGateway();
    const login = await cp.login(apiKey);
    expect(login.status, JSON.stringify(login.body)).toBe(200);
    // The test runs records from its local build (RECORDS_INTEGRATION), which a restarted gateway refuses as "not a
    // program of the package"; given again, as at the first start (the shipped gateway would start its own install).
    await mcpInternal.addIntegration(RECORDS_INTEGRATION);
    await mcpInternal.waitForIntegration('records');

    // Wait for an END state of the row. 'intent' is written just before the tool is called and turns into 'done' or
    // 'failed' when it answers; reading in between saw 'intent' (e2e main push run 52680014683).
    const rows = await waitFor('the resumed run', async () => journalRowsFor(proposalId), r => r.length > 0 && ['done', 'failed'].includes(r[r.length - 1].state), 150_000);
    expect(rows.map(r => r.state)).toEqual(['done']);
    await sleep(6_000); // one more poll tick: nothing runs again
    expect((await recordTitles(dataDir)).filter(t => t === TITLE)).toHaveLength(1);
    expect(relayState.ticketRequests - before).toBe(1); // one replay of the original ticket, no new one

    const { tickets } = await sp.getGroupTickets(apiKey, groupId);
    const forProposal = tickets.filter(t => t.proposalId === proposalId);
    expect(forProposal).toHaveLength(1);
    expect(forProposal[0].id).toBe(rows[0].ticketId);
    expect(existsSync(join(dataDir, 'approved-args.enc.json'))).toBe(false);

    agent = await connectAgent();
    const later = textOf(await agent.callTool({ name: 'check-pending-commitments', arguments: { proposal_id: proposalId } }));
    expect(later).toMatch(/approved and executed/);
    expect(later).not.toMatch(/neither tool_args nor content/);
  }, 240_000);
});

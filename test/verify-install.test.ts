/**
 * `suveren-gateway verify-install`, the read-only part, through the real npm CLI against a real stack.
 *
 * The command runs as the person on the computer where the gateway runs, reads what the gateway and its Authority Server
 * say about themselves, prints one line per item and keeps a result file in the data folder. This suite runs the CLI from
 * the assembled npm bundle (bundle/dist/bin/suveren-gateway.js), as a person types it, against a real Authority Server and
 * the whole gateway (control plane + MCP server, started the way bundle/server.js starts them). Nothing is mocked.
 *
 * What it proves (exit codes: 0 all passed, 1 something failed, 2 could not run, 3 nothing failed but something was not
 * checked):
 *  - a healthy, signed-in gateway: every read-only check passes, nothing fails, and the exit is 3 (never 0) because the
 *    signed part is not checked; `--read-only` is 3 too, never 0;
 *  - the result file: one new file per run, in the documented format, with no API key, internal secret, signing key or
 *    record contents in it;
 *  - the command changes nothing: the data folder and the person's saved settings are the same before and after, apart
 *    from the new result file, and no ticket is issued;
 *  - a locked gateway: the vault item is "not checked", never passed;
 *  - the Authority Server stopped: its health item FAILED, exit 1, and no server item passes;
 *  - the Authority Server's signing key replaced after the gateway paired with it: the key item FAILED, exit 1;
 *  - the gateway stopped: the gateway item FAILED, exit 1, and nothing that needs the gateway passes;
 *  - a gateway set to Suveren's hosted server, without --hosted: not run against it;
 *  - text from the server and the IT policy (a team name, a policy key) with terminal escape codes is printed cleaned;
 *  - run as root: refused (Linux with passwordless sudo, i.e. a CI runner; skipped elsewhere, loudly).
 *
 * Not covered here: the signed part (not built in this step), Windows "run as administrator", TLS trust and pinning
 * (R8, the server here is plain http on localhost), company connectors (R15) and the shipped connector file list (R17).
 *
 * Item ids follow the spec's list (R1 … R17, S1 … S9). An id may carry a suffix ("R7-as-health"); the helper matches the
 * number only.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { execFileSync, spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdtempSync, readFileSync, readdirSync, readlinkSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';

import { ProcessManager, waitForReaderKey } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import {
  ControlPlaneClient, GW_DIR, PROFILES_DIR, RECORDS_DIST, RECORDS_INTEGRATION, RECORDS_PROFILE_ID,
  asKeyEnv, ed25519Keypair, grantRecordsMandate, newSecret, readPairingFile, recordTitles, startControlPlane,
  startMcpServer, textOf, type StackOptions,
} from '../src/helpers/gateway-stack.js';
import { AS_IMAGE_MODE } from '../src/helpers/as-image.js';
import { e2ePort } from '../src/helpers/ports.js';

// 18770–18779 belong to this file.
const AS_PORT = e2ePort(18770);
const AS_URL = `http://localhost:${AS_PORT}`;
const A = { cp: e2ePort(18771), mcp: e2ePort(18772) }; // the healthy gateway
const B = { cp: e2ePort(18773), mcp: e2ePort(18774) }; // a managed gateway: IT policy + a team whose name carries escape codes
const C = { cp: e2ePort(18775), mcp: e2ePort(18776) }; // a gateway set to Suveren's hosted server
const HOSTED_URL = 'https://suveren.ai';

const CLI = join(GW_DIR, 'bundle', 'dist', 'bin', 'suveren-gateway.js');

/** Terminal control characters: C0 (except tab and newline), DEL and C1. ESC (\x1b) and the 8-bit CSI (\x9b) are in here. */
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/;

const PAIRED_KEY = ed25519Keypair();
const OTHER_KEY = ed25519Keypair();

const pm = new ProcessManager();
const sp = new SPClient(AS_URL);
const tmpDirs: string[] = [];
const fresh = (prefix: string) => { const d = realpathSync(mkdtempSync(join(tmpdir(), prefix))); tmpDirs.push(d); return d; };

interface Stack { opts: StackOptions; home: string; policyFile?: string; cp: ControlPlaneClient; gw: GatewayClient }
let stackA: Stack;
let stackB: Stack | undefined;
let stackC: Stack;
let owner: { apiKey: string; user: { id: string; did: string } };
let agent: Client | undefined;

/** A unique marker written into a record before V runs. It must never reach V's result file. */
const RECORD_MARKER = `verify-install-record-${Date.now()}-${Math.random().toString(36).slice(2)}`;

function makeStack(name: string, ports: { cp: number; mcp: number }, asUrl: string, extraEnv: Record<string, string> = {}, policy?: unknown): Stack {
  const dataDir = fresh(`hap-e2e-verify-${name}-`);
  const home = fresh(`hap-e2e-verify-home-${name}-`);
  let policyFile: string | undefined;
  if (policy !== undefined) {
    policyFile = join(fresh(`hap-e2e-verify-policy-${name}-`), 'gateway-policy.json');
    writeFileSync(policyFile, JSON.stringify(policy));
  }
  const opts: StackOptions = {
    dataDir, ports, secret: newSecret(), asUrl,
    extraEnv: { SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', ...(policyFile ? { SUVEREN_POLICY_FILE: policyFile } : {}), ...extraEnv },
  };
  return { opts, home, policyFile, cp: new ControlPlaneClient(`http://localhost:${ports.cp}`), gw: new GatewayClient(`http://localhost:${ports.mcp}`, opts.secret) };
}

async function startStack(s: Stack, name: string): Promise<void> {
  await startControlPlane(pm, s.opts, `${name}-cp`);
  await startMcpServer(pm, s.opts, `${name}-mcp`);
}
async function stopStack(s: Stack, name: string): Promise<void> {
  await pm.stopProcess(`${name}-cp`, { confirmDownUrl: `http://localhost:${s.opts.ports.cp}/health` });
  await pm.stopProcess(`${name}-mcp`, { confirmDownUrl: `http://localhost:${s.opts.ports.mcp}/health` });
}

/**
 * The person's shell: the data folder and ports of the gateway under test (as a person who set them would have them),
 * a HOME of its own so no saved setting of this machine is read or written, and nothing else that could decide the
 * outcome for us.
 */
function cliEnv(s: Stack, extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const k of Object.keys(env)) if (k.startsWith('SUVEREN_') || k.startsWith('HAP_')) delete env[k];
  for (const k of ['NODE_EXTRA_CA_CERTS', 'XDG_CONFIG_HOME', 'APPDATA', 'LOCALAPPDATA']) delete env[k];
  return {
    ...env,
    HOME: s.home,
    USERPROFILE: s.home,
    SUVEREN_DATA_DIR: s.opts.dataDir,
    SUVEREN_CP_PORT: String(s.opts.ports.cp),
    SUVEREN_MCP_PORT: String(s.opts.ports.mcp),
    // The gateway under test got its server this way; the person's CLI sees the same setting.
    ...(s.opts.asUrl ? { SUVEREN_AS_URL: s.opts.asUrl } : {}),
    ...(s.policyFile ? { SUVEREN_POLICY_FILE: s.policyFile } : {}),
    ...extra,
  };
}

interface Item { id: string; status: string; text: string }
interface ResultFile {
  format: string; formatVersion: number; gatewayVersion?: string; asUrl?: string | null;
  startedAt: string; finishedAt: string; items: Item[]; exitCode: number;
}
interface Run { r: SpawnSyncReturns<string>; out: string; file: string | null; result: ResultFile | null; raw: string | null }

const resultDir = (s: Stack) => join(s.opts.dataDir, 'verify-install');
const resultFiles = (s: Stack): string[] => (existsSync(resultDir(s)) ? readdirSync(resultDir(s)).filter((f) => f.endsWith('.json')).sort() : []);

/** `suveren-gateway verify-install [args]`, with no terminal attached, and the result file it wrote (if any). */
function verifyInstall(s: Stack, args: string[] = [], extraEnv: Record<string, string> = {}): Run {
  const before = new Set(resultFiles(s));
  const r = spawnSync(process.execPath, [CLI, 'verify-install', ...args], {
    env: cliEnv(s, extraEnv), encoding: 'utf-8', timeout: 120_000, stdio: ['ignore', 'pipe', 'pipe'],
  });
  const out = `${r.stdout ?? ''}${r.stderr ?? ''}`;
  const added = resultFiles(s).filter((f) => !before.has(f));
  expect(added.length, `at most one result file per run, got: ${added.join(', ')}`).toBeLessThanOrEqual(1);
  const file = added[0] ? join(resultDir(s), added[0]) : null;
  const raw = file ? readFileSync(file, 'utf8') : null;
  return { r, out, file, raw, result: raw ? JSON.parse(raw) as ResultFile : null };
}

/** The item with spec id `id` ("R7"), matched on the number so "R7-as-health" counts too. */
function item(run: Run, id: string): Item {
  expect(run.result, `no result file was written. Output:\n${run.out}`).not.toBeNull();
  const re = new RegExp(`^${id}(?![0-9])`, 'i');
  const found = run.result!.items.filter((i) => re.test(i.id));
  expect(found.length, `exactly one item ${id} in the result file; items: ${run.result!.items.map((i) => i.id).join(', ')}`).toBe(1);
  return found[0];
}
const statusOf = (run: Run, id: string) => item(run, id).status;
const show = (run: Run) => `exit ${run.r.status}\n${run.out}\n${run.raw ?? '(no result file)'}`;

/** Every file under `dir` (relative path → sha256; links by target), skipping `skip` (relative folder names). */
function snapshot(dir: string, skip: string[] = []): Map<string, string> {
  const out = new Map<string, string>();
  const walk = (d: string) => {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      const rel = relative(dir, p);
      if (skip.some((s) => rel === s || rel.startsWith(`${s}/`))) continue;
      const st = lstatSync(p);
      if (st.isSymbolicLink()) out.set(rel, `link:${readlinkSync(p)}`);
      else if (st.isDirectory()) { out.set(`${rel}/`, 'dir'); walk(p); }
      else if (st.isFile()) out.set(rel, createHash('sha256').update(readFileSync(p)).digest('hex'));
    }
  };
  if (existsSync(dir)) walk(dir);
  return out;
}
function diff(a: Map<string, string>, b: Map<string, string>): string[] {
  const changed: string[] = [];
  for (const [k, v] of b) if (a.get(k) !== v) changed.push(a.has(k) ? `changed ${k}` : `added ${k}`);
  for (const k of a.keys()) if (!b.has(k)) changed.push(`removed ${k}`);
  return changed.sort();
}

const ticketCount = async (apiKey: string): Promise<number> => (await sp.getMyTicketsPage(apiKey, { limit: 100 })).tickets.length;

async function signIn(s: Stack, apiKey: string): Promise<void> {
  const login = await s.cp.login(apiKey);
  expect(login.status, JSON.stringify(login.body)).toBe(200);
  await waitForReaderKey(AS_URL, apiKey);
}

beforeAll(async () => {
  pm.buildGateway();
  // The command ships in the npm bundle: assemble it from the build output, as as-url-cli.test.ts does.
  if (!(process.env.HAP_E2E_SKIP_BUILD === '1' && existsSync(CLI))) {
    execFileSync(process.execPath, ['bundle/build.mjs'], {
      cwd: GW_DIR, stdio: 'pipe', timeout: 300_000, env: { ...process.env, HAP_PROFILES_SRC: PROFILES_DIR },
    });
  }
  if (!existsSync(RECORDS_DIST)) {
    execFileSync('npm', ['run', 'build'], { cwd: join(GW_DIR, '..', 'hap-records-mcp'), stdio: 'pipe', timeout: 120_000 });
  }

  await pm.startSP(AS_PORT, { env: asKeyEnv(PAIRED_KEY) });
  owner = await sp.register('Verify Install Owner', `verify-install-${Date.now()}@test.local`);

  // A: the healthy gateway, signed in, with one record written under a records mandate.
  stackA = makeStack('a', A, AS_URL);
  await startStack(stackA, 'a');
  await signIn(stackA, owner.apiKey);
  expect(readPairingFile(stackA.opts.dataDir)?.publicKeyHex, 'sign-in pinned the server key').toBe(PAIRED_KEY.publicKeyHex);

  const m = await grantRecordsMandate(sp, { apiKey: owner.apiKey, did: owner.user.did, intent: 'verify-install e2e: a record to keep out of the result file', mode: 'automatic' });
  await stackA.gw.pushGateContent({ authorizationId: m.authorizationId, boundsHash: m.boundsHash, contextHash: m.scopeHash, context: {} }, RECORDS_PROFILE_ID, m.gateContent);
  if (!(await stackA.gw.integrations()).some((i) => i.id === 'records')) await stackA.gw.addIntegration(RECORDS_INTEGRATION);
  await stackA.gw.waitForIntegration('records');
  agent = new Client({ name: 'hap-e2e-verify-install-agent', version: '0.1.0' }, { capabilities: {} });
  await agent.connect(new SSEClientTransport(new URL(`http://localhost:${A.mcp}/sse`)));
  const created = await agent.callTool({ name: 'records__create_record', arguments: { type: 'note', title: RECORD_MARKER, content: `${RECORD_MARKER} body` } });
  expect(created.isError, textOf(created)).toBeFalsy();
  expect(await recordTitles(stackA.opts.dataDir)).toContain(RECORD_MARKER);

  // C: a gateway set to Suveren's hosted server. Not signed in; nothing is sent to that server by this suite.
  stackC = makeStack('c', C, HOSTED_URL);
  await startStack(stackC, 'c');
}, 600_000);

afterAll(async () => {
  if (agent) await agent.close().catch(() => {});
  await pm.killAll();
  for (const d of tmpDirs) rmSync(d, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
}, 60_000);

describe('a healthy, signed-in gateway', () => {
  let full: Run;
  let readOnly: Run;

  it('every read-only check passes, nothing fails, and the exit is 3: the signed part is not checked', () => {
    full = verifyInstall(stackA);
    expect(full.r.status, show(full)).toBe(3);
    expect(full.result, show(full)).not.toBeNull();
    // The checks that can pass on this stack do pass: gateway, server address, server health, protocol, paired key,
    // connected account, vault, MCP endpoint.
    for (const id of ['R1', 'R5', 'R7', 'R9', 'R10', 'R11', 'R12', 'R16']) expect(statusOf(full, id), `${id}\n${show(full)}`).toBe('passed');
    // Where this copy came from has no signature to check: never "passed".
    expect(statusOf(full, 'R3'), show(full)).toBe('not-checked');
    expect(full.result!.items.filter((i) => i.status === 'failed'), show(full)).toEqual([]);
    // Every status is one of the four words.
    for (const i of full.result!.items) expect(['passed', 'failed', 'not-checked', 'note'], i.id).toContain(i.status);
    // The signed part: nothing in it passed, at least one item says "not checked".
    const signed = full.result!.items.filter((i) => /^S[0-9]/i.test(i.id));
    expect(signed.filter((i) => i.status === 'passed'), show(full)).toEqual([]);
    expect(full.result!.items.some((i) => i.status === 'not-checked')).toBe(true);
    expect(full.out).toMatch(/not checked/);
    expect(full.out).not.toMatch(/FAILED/);
  }, 180_000);

  it('--read-only exits 3, never 0, and runs no signed item', () => {
    readOnly = verifyInstall(stackA, ['--read-only']);
    expect(readOnly.r.status, show(readOnly)).toBe(3);
    expect(readOnly.result!.exitCode).toBe(3);
    const signed = readOnly.result!.items.filter((i) => /^S[0-9]/i.test(i.id));
    for (const i of signed) expect(i.status, `${i.id}\n${show(readOnly)}`).not.toBe('passed');
    for (const id of ['R1', 'R7', 'R10', 'R12']) expect(statusOf(readOnly, id), show(readOnly)).toBe('passed');
  }, 180_000);

  it('the result file: one per run, in the documented format, its exit code the process\'s', async () => {
    for (const run of [full, readOnly]) {
      expect(run.raw, show(run)).not.toBeNull();
      expect(run.file).toMatch(/[\\/]verify-install[\\/]verify-[^\\/]+\.json$/);
      const res = run.result!;
      expect(res.format).toBe('suveren-verify-install');
      expect(res.formatVersion).toBe(1);
      expect(res.exitCode).toBe(run.r.status);
      expect(res.asUrl).toBe(AS_URL);
      expect(res.gatewayVersion).toBe((await stackA.cp.health() as unknown as { version: string }).version);
      expect(Number.isNaN(Date.parse(res.startedAt))).toBe(false);
      expect(Date.parse(res.finishedAt)).toBeGreaterThanOrEqual(Date.parse(res.startedAt));
      expect(res.items.length).toBeGreaterThan(0);
      for (const i of res.items) expect(typeof i.text, i.id).toBe('string');
    }
    expect(full.file).not.toBe(readOnly.file);
  });

  it('the result file holds no API key, internal secret, signing key, session or record contents', () => {
    const secrets: Array<[string, string]> = [
      ['the API key', owner.apiKey],
      ['the gateway\'s internal secret', stackA.opts.secret],
      ['the server\'s private signing key', PAIRED_KEY.privateKeyHex],
      ['a record\'s title and body', RECORD_MARKER],
    ];
    for (const run of [full, readOnly]) {
      expect(run.raw, show(run)).not.toBeNull();
      for (const [what, value] of secrets) {
        expect(run.raw!.includes(value), `${what} is in ${run.file}`).toBe(false);
        expect(run.out.includes(value), `${what} is in the printed output`).toBe(false);
      }
      expect(run.raw!).not.toMatch(/"(apiKey|api_key|cookie|token|secret|password|sessionCookie)"\s*:/i);
      expect(run.raw!).not.toMatch(/(sv_session|connect\.sid|hap_session)=/i);
    }
  });

  it('changes nothing: the data folder and the person\'s saved settings are the same apart from the new result file; no ticket is issued', async () => {
    const before = { data: snapshot(stackA.opts.dataDir, ['verify-install']), home: snapshot(stackA.home) };
    const healthBefore = await stackA.cp.health() as unknown as Record<string, unknown>;
    const settingsBefore = await (await stackA.cp.authed(owner.apiKey, 'GET', '/api/gateway-settings')).text();
    const ticketsBefore = await ticketCount(owner.apiKey);
    const filesBefore = resultFiles(stackA);

    const run = verifyInstall(stackA, ['--read-only']);
    expect(run.r.status, show(run)).toBe(3);

    const after = { data: snapshot(stackA.opts.dataDir, ['verify-install']), home: snapshot(stackA.home) };
    expect(diff(before.data, after.data), 'the data folder changed outside verify-install/').toEqual([]);
    expect(diff(before.home, after.home), 'the person\'s home folder (saved settings) changed').toEqual([]);
    const added = resultFiles(stackA).filter((f) => !filesBefore.includes(f));
    expect(added).toHaveLength(1);
    const healthAfter = await stackA.cp.health() as unknown as Record<string, unknown>;
    for (const k of ['vaultUnlocked', 'spUrl', 'asConfigured', 'simulation', 'policyLocked', 'installMethod', 'mcpPort']) {
      expect(healthAfter[k], k).toEqual(healthBefore[k]);
    }
    expect(await (await stackA.cp.authed(owner.apiKey, 'GET', '/api/gateway-settings')).text()).toBe(settingsBefore);
    expect(await ticketCount(owner.apiKey), 'a ticket was issued during the read-only part').toBe(ticketsBefore);
    expect(readPairingFile(stackA.opts.dataDir)?.publicKeyHex).toBe(PAIRED_KEY.publicKeyHex);
  }, 180_000);
});

describe('a locked gateway', () => {
  it('the vault item is "not checked", never passed; the exit is not 0', async () => {
    const out = await stackA.cp.authed(owner.apiKey, 'POST', '/auth/logout');
    expect(out.status).toBe(200);
    expect((await stackA.cp.waitForHealth((h) => !h.vaultUnlocked)).vaultUnlocked).toBe(false);

    const run = verifyInstall(stackA, ['--read-only']);
    expect(run.r.status, show(run)).not.toBe(0);
    expect([1, 3]).toContain(run.r.status);
    expect(statusOf(run, 'R12'), show(run)).toBe('not-checked');
    expect(statusOf(run, 'R1'), show(run)).toBe('passed');

    await signIn(stackA, owner.apiKey);
    expect((await stackA.cp.health()).vaultUnlocked).toBe(true);
  }, 180_000);
});

describe('a gateway set to Suveren\'s hosted server', () => {
  it('without --hosted the command does not run its server checks against it, says so, and does not exit 0 or 1', () => {
    const run = verifyInstall(stackC, ['--read-only']);
    expect([2, 3], show(run)).toContain(run.r.status);
    expect(run.out).not.toMatch(/Unknown command/);
    expect(run.out).toContain('--hosted');
    if (run.result) {
      expect(['not-checked', 'failed'], show(run)).toContain(statusOf(run, 'R6'));
      for (const id of ['R7', 'R8', 'R9', 'R10']) {
        const found = run.result.items.find((i) => new RegExp(`^${id}(?![0-9])`, 'i').test(i.id));
        if (found) expect(found.status, `${id}\n${show(run)}`).not.toBe('passed');
      }
    }
  }, 180_000);
});

describe.skipIf(AS_IMAGE_MODE)('text from the server and the IT policy is printed cleaned', () => {
  // A team name and a policy key carrying a screen clear, a title change, a colour, a hyperlink, a bell and 8-bit CSI.
  const ESCAPES = '\u001b[2J\u001b]0;owned\u0007\u001b[31mred\u001b[0m\u001b]8;;https://example.invalid\u0007link\u001b]8;;\u0007\u009b2J\r';
  let member: { apiKey: string };

  beforeAll(async () => {
    const admin = await sp.register('Verify Install Team Admin', `verify-install-admin-${Date.now()}@test.local`);
    member = await sp.register('Verify Install Member', `verify-install-member-${Date.now()}@test.local`);
    const team = await sp.createGroup(admin.apiKey, `Acme ${ESCAPES} team`) as { group: { id: string }; inviteCode: string };
    await sp.joinGroup(member.apiKey, team.inviteCode, admin.apiKey);
    // The premise: the server really holds the raw name (else there is nothing to clean).
    const groups = await (await fetch(`${AS_URL}/api/groups`, { headers: { 'X-API-Key': member.apiKey } })).json() as { groups: Array<{ id: string; name: string }> };
    expect(groups.groups.find((g) => g.id === team.group.id)?.name).toContain('\u001b[2J');

    stackB = makeStack('b', B, AS_URL, {}, { Team: team.group.id, InstallMethod: 'managed', [`Note${ESCAPES}`]: `value${ESCAPES}` });
    await startStack(stackB, 'b');
    await signIn(stackB, member.apiKey);
  }, 300_000);

  it('no terminal control character reaches the output', () => {
    const run = verifyInstall(stackB!, ['--read-only']);
    expect([1, 3], show(run)).toContain(run.r.status);
    const bad = run.out.split('\n').filter((l) => CONTROL.test(l));
    expect(bad.map((l) => JSON.stringify(l)), 'printed lines with terminal control characters').toEqual([]);
    // The team the account is in was looked at (connected account and IT's team).
    expect(['passed', 'failed', 'not-checked']).toContain(statusOf(run, 'R11'));
    for (const i of run.result!.items) expect(CONTROL.test(i.text), `${i.id} text in the result file: ${JSON.stringify(i.text)}`).toBe(false);
  }, 180_000);
});

const CAN_ROOT = process.platform === 'linux' && typeof process.getuid === 'function'
  && (process.getuid() === 0 || spawnSync('sudo', ['-n', 'true']).status === 0);
if (!CAN_ROOT) console.error('[verify-install] the "run as root" case is SKIPPED: needs Linux with passwordless sudo (a CI runner).');

describe.skipIf(!CAN_ROOT)('run as root', () => {
  it('is refused (exit 2), and writes no result file', () => {
    const before = resultFiles(stackA);
    const env = cliEnv(stackA);
    const pass = ['HOME', 'USERPROFILE', 'PATH', 'SUVEREN_DATA_DIR', 'SUVEREN_CP_PORT', 'SUVEREN_MCP_PORT', 'SUVEREN_AS_URL']
      .filter((k) => env[k] !== undefined).map((k) => `${k}=${env[k]}`);
    const asRoot = process.getuid!() === 0 ? [] : ['sudo', '-n'];
    const cmd = [...asRoot, 'env', ...pass, process.execPath, CLI, 'verify-install', '--read-only'];
    const r = spawnSync(cmd[0], cmd.slice(1), { encoding: 'utf-8', timeout: 60_000 });
    expect(r.status, `${r.stdout}${r.stderr}`).toBe(2);
    expect(`${r.stdout}${r.stderr}`.trim().length).toBeGreaterThan(0);
    const added = resultFiles(stackA).filter((f) => !before.includes(f));
    if (added.length && asRoot.length) for (const f of added) spawnSync('sudo', ['-n', 'rm', '-f', join(resultDir(stackA), f)]);
    expect(added, 'a result file was written as root').toEqual([]);
  }, 120_000);
});

describe('the Authority Server stopped', () => {
  it('its health item FAILED, exit 1, and no item about the server passes', async () => {
    await pm.stopProcess('as', { confirmDownUrl: `${AS_URL}/api/as/pubkey` });
    const run = verifyInstall(stackA, ['--read-only']);
    expect(run.r.status, show(run)).toBe(1);
    expect(run.result!.exitCode).toBe(1);
    expect(statusOf(run, 'R7'), show(run)).toBe('failed');
    expect(run.out).toMatch(/FAILED/);
    // Not reachable means not checked or failed, never passed (a timeout is not a pass).
    for (const id of ['R9', 'R10']) expect(statusOf(run, id), `${id}\n${show(run)}`).not.toBe('passed');
    expect(statusOf(run, 'R1'), show(run)).toBe('passed');
  }, 180_000);
});

describe('the Authority Server\'s signing key replaced after pairing', () => {
  it('the key item FAILED, exit 1; the pairing file is left as it was', async () => {
    // Same address, same port, a different key (and a fresh store): what a rebuilt or substituted server looks like.
    await pm.startSP(AS_PORT, { env: asKeyEnv(OTHER_KEY) });
    expect(((await (await fetch(`${AS_URL}/api/as/pubkey`)).json()) as { publicKey: string }).publicKey).toBe(OTHER_KEY.publicKeyHex);

    const run = verifyInstall(stackA, ['--read-only']);
    expect(run.r.status, show(run)).toBe(1);
    expect(statusOf(run, 'R10'), show(run)).toBe('failed');
    expect(statusOf(run, 'R7'), show(run)).toBe('passed'); // the server itself is up and healthy: only the key is wrong
    expect(run.out).toMatch(/FAILED/);
    expect(readPairingFile(stackA.opts.dataDir)?.publicKeyHex, 'verify-install re-paired').toBe(PAIRED_KEY.publicKeyHex);
  }, 300_000);
});

describe('the gateway stopped', () => {
  it('the gateway item FAILED, exit 1, and nothing that needs the gateway passes', async () => {
    if (agent) { await agent.close().catch(() => {}); agent = undefined; }
    await stopStack(stackA, 'a');
    const run = verifyInstall(stackA, ['--read-only']);
    expect(run.r.status, show(run)).toBe(1);
    expect(statusOf(run, 'R1'), show(run)).toBe('failed');
    for (const id of ['R11', 'R12', 'R16']) expect(statusOf(run, id), `${id}\n${show(run)}`).not.toBe('passed');
  }, 180_000);
});

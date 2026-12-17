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
 *  - the gateway stopped: the gateway item FAILED, exit 1, and nothing that needs the gateway passes (the server address
 *    from the settings file included);
 *  - device keys on, the vault unlocked but no session with the server (the server was down at unlock): the connected
 *    account item is not passed, with the server down and right after it is back;
 *  - TLS, through a throwaway HTTPS front on the real server with a company CA (IT policy CaFile, the gateway started by the
 *    bundle's own `start`): the certificate item passes over the company CA with a pin on file; after the server's
 *    certificate changes it never claims a pin match, and with pin-tls on it FAILED; a certificate nobody trusts is FAILED
 *    (not "does not answer"); NODE_TLS_REJECT_UNAUTHORIZED=0 in the command's shell is FAILED or refused, never passed;
 *  - a server address that redirects to another host: a failure, never passed, and the other host is never contacted;
 *  - a gateway set to Suveren's hosted server, without --hosted: not run against it;
 *  - text from the server and the IT policy (a team name, a policy key) with terminal escape codes is printed cleaned;
 *  - run as root: refused (Linux with passwordless sudo, i.e. a CI runner; skipped elsewhere, loudly).
 *
 * Not covered here: the signed part (not built in this step), Windows "run as administrator", a company proxy
 * (HTTPS_PROXY), company connectors (R15) and the shipped connector file list (R17).
 *
 * The device-keys case sets the computer up the way the person does (Connect on the server's page, in a real browser, the
 * 6-digit code read from the server's console mailer). On an Apple silicon Mac it needs HAP_E2E_HELPER_APP (the unlock
 * helper's debug build, as test/going-back.test.ts); without it that case is skipped, loudly.
 *
 * Item ids follow the spec's list (R1 … R17, S1 … S9). An id may carry a suffix ("R7-as-health"); the helper matches the
 * number only.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { X509Certificate, createHash, randomBytes } from 'node:crypto';
import { createServer as createHttpServer, request as httpRequest, type Server as HttpServer } from 'node:http';
import { createServer as createHttpsServer, type Server as HttpsServer } from 'node:https';
import { chromium, type Browser } from '@playwright/test';
import { existsSync, lstatSync, mkdtempSync, readFileSync, readdirSync, readlinkSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import type { ChildProcess } from 'node:child_process';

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

// 18770–18789 belong to this file.
const AS_PORT = e2ePort(18770);
const AS_URL = `http://localhost:${AS_PORT}`;
const A = { cp: e2ePort(18771), mcp: e2ePort(18772) }; // the healthy gateway
const B = { cp: e2ePort(18773), mcp: e2ePort(18774) }; // a managed gateway: IT policy + a team whose name carries escape codes
const C = { cp: e2ePort(18775), mcp: e2ePort(18776) }; // a gateway set to Suveren's hosted server
const HOSTED_URL = 'https://suveren.ai';
const AS2_PORT = e2ePort(18780); // a second server with device keys on
const AS2_URL = `http://localhost:${AS2_PORT}`;
const D = { cp: e2ePort(18781), mcp: e2ePort(18782) }; // a device-keys gateway
const TLS_PORT = e2ePort(18783); // the company's TLS front on the real server
const TLS_URL = `https://localhost:${TLS_PORT}`;
const T = { cp: e2ePort(18784), mcp: e2ePort(18785) }; // a gateway behind the company CA, started by the bundle
const REDIRECT_PORT = e2ePort(18786); // answers every request with a redirect to the decoy
const DECOY_PORT = e2ePort(18787); // another host: forwards to the real server and counts what reaches it
const R = { cp: e2ePort(18788), mcp: e2ePort(18789) }; // a gateway set to the redirecting address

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
interface Run { r: Exited; out: string; file: string | null; result: ResultFile | null; raw: string | null }

const resultDir = (s: Stack) => join(s.opts.dataDir, 'verify-install');
const resultFiles = (s: Stack): string[] => (existsSync(resultDir(s)) ? readdirSync(resultDir(s)).filter((f) => f.endsWith('.json')).sort() : []);

interface Exited { status: number | null; stdout: string; stderr: string }

/**
 * Run a command WITHOUT blocking this process. The servers this file runs in its own process (the TLS front, the redirect
 * and the other host) must keep answering while the command talks to them: spawnSync would stop them for the whole run.
 */
function runCommand(cmd: string, args: string[], env: NodeJS.ProcessEnv, timeoutMs: number): Promise<Exited> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', (c: string) => { stdout += c; });
    child.stderr.setEncoding('utf8').on('data', (c: string) => { stderr += c; });
    const timer = setTimeout(() => { child.kill('SIGKILL'); }, timeoutMs);
    child.on('error', (e) => { clearTimeout(timer); reject(e); });
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      resolve({ status: code, stdout, stderr: signal ? `${stderr}\n[killed: ${signal}, after ${timeoutMs} ms or by a signal]` : stderr });
    });
  });
}

/** `suveren-gateway verify-install [args]`, with no terminal attached, and the result file it wrote (if any). */
async function verifyInstall(s: Stack, args: string[] = [], extraEnv: Record<string, string> = {}): Promise<Run> {
  const before = new Set(resultFiles(s));
  const r = await runCommand(process.execPath, [CLI, 'verify-install', ...args], cliEnv(s, extraEnv), 120_000);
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

  it('every read-only check passes, nothing fails, and the exit is 3: the signed part is not checked', async () => {
    full = await verifyInstall(stackA);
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

  it('--read-only exits 3, never 0, and runs no signed item', async () => {
    readOnly = await verifyInstall(stackA, ['--read-only']);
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

  it('the result file holds no API key, internal secret, signing key, session or record contents', async () => {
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

    const run = await verifyInstall(stackA, ['--read-only']);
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

    const run = await verifyInstall(stackA, ['--read-only']);
    expect(run.r.status, show(run)).not.toBe(0);
    expect([1, 3]).toContain(run.r.status);
    expect(statusOf(run, 'R12'), show(run)).toBe('not-checked');
    expect(statusOf(run, 'R1'), show(run)).toBe('passed');

    await signIn(stackA, owner.apiKey);
    expect((await stackA.cp.health()).vaultUnlocked).toBe(true);
  }, 180_000);
});

describe('a gateway set to Suveren\'s hosted server', () => {
  it('without --hosted the command does not run its server checks against it, says so, and does not exit 0 or 1', async () => {
    const run = await verifyInstall(stackC, ['--read-only']);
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

  it('no terminal control character reaches the output', async () => {
    const run = await verifyInstall(stackB!, ['--read-only']);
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
  it('is refused (exit 2), and writes no result file', async () => {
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

// ─── HTTP as the gateway page does it (the device-keys and TLS cases) ─────────────────────────────────────────────

interface Res { status: number; json: any; headers: Headers }
async function http(base: string, method: string, path: string, o: { body?: unknown; headers?: Record<string, string> } = {}): Promise<Res> {
  const res = await fetch(`${base}${path}`, {
    method, headers: { 'content-type': 'application/json', ...(o.headers ?? {}) },
    body: o.body === undefined ? undefined : JSON.stringify(o.body),
  });
  const text = await res.text();
  let json: any = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text.slice(0, 500) }; }
  return { status: res.status, json, headers: res.headers };
}
const showRes = (r: Res) => `${r.status} ${JSON.stringify(r.json)}`;
async function until<T>(what: string, fn: () => Promise<T | undefined | false>, ms = 60_000, every = 1_000): Promise<T> {
  const end = Date.now() + ms;
  let last: unknown;
  while (Date.now() < end) {
    try { const v = await fn(); if (v) return v as T; } catch (e) { last = e; }
    await new Promise((r) => setTimeout(r, every));
  }
  throw new Error(`timed out waiting for ${what}${last ? `: ${String(last)}` : ''}`);
}

// ─── Device keys: unlocked, but no session with the server ───────────────────────────────────────────────────────

const HELPER = process.env.HAP_E2E_HELPER_APP;
const NEEDS_HELPER = process.platform === 'darwin' && process.arch === 'arm64' && !HELPER;
const DEVICE_SKIP = AS_IMAGE_MODE || NEEDS_HELPER;
if (DEVICE_SKIP) console.error(`[verify-install] the device-keys case is SKIPPED: ${AS_IMAGE_MODE ? 'E2E_AS_MODE=image (the Connect page and its console mailer are the source server\'s)' : 'on an Apple silicon Mac it needs HAP_E2E_HELPER_APP (the unlock helper\'s debug build)'}.`);

describe.skipIf(DEVICE_SKIP)('device keys on: the vault unlocked, but no session with the server', () => {
  const PASSWORD = 'correct horse battery staple 57';
  const GW = `http://127.0.0.1:${D.cp}`; // 127.0.0.1: the gateway starts Connect only on a loopback IPv4 request
  const AS2_KEY = ed25519Keypair();
  const AS2_ENV = { SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DASHBOARD_ORIGIN: AS2_URL, SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS: '1', ...asKeyEnv(AS2_KEY) };
  let as2Log = '';
  let as2Db: string | null = null;
  let stackD: Stack;
  let browser: Browser | undefined;
  let page: Record<string, string>;
  const withPassword = <X extends object>(b: X): X => (HELPER ? b : { ...b, password: PASSWORD });

  const startAs2 = async (env: Record<string, string> = {}) => {
    const proc: ChildProcess = await pm.startSP(AS2_PORT, { name: 'as2', env: { ...AS2_ENV, ...env } });
    proc.stdout?.on('data', (c: Buffer) => { as2Log += c.toString(); });
  };
  const sessionFrom = (r: Res): Record<string, string> => {
    const cookie = /suveren_page_session=([^;]+)/.exec(r.headers.get('set-cookie') ?? '')?.[1];
    expect(cookie, `no page-session cookie: ${showRes(r)}`).toBeTruthy();
    expect(r.json?.sessionToken, `no session token: ${showRes(r)}`).toBeTruthy();
    return { origin: GW, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': r.json.sessionToken };
  };
  const signedIn = async () => (await http(GW, 'GET', '/auth/device/status', { headers: page })).json?.signedIn === true;

  beforeAll(async () => {
    await startAs2();
    as2Db = pm.asDatabaseUrl();
    browser = await chromium.launch({ headless: true, args: ['--disable-blink-features=AutomationControlled'] });
    const email = `verify-install-device-${randomBytes(4).toString('hex')}@test.local`;
    const reg = await http(AS2_URL, 'POST', '/api/auth/register', { body: { name: 'Verify Install Device', email } });
    expect([200, 201], showRes(reg)).toContain(reg.status);

    stackD = makeStack('d', D, AS2_URL, {
      SUVEREN_DEVICE_KEYS: 'on',
      ...(HELPER ? { SUVEREN_HELPER_APP: HELPER, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' } : {}),
    });
    await startStack(stackD, 'd');

    // The person's set-up: account key, unlock password, device keys through Connect on the server's own page.
    const login = await http(GW, 'POST', '/auth/login', { headers: { 'x-api-key': reg.json.apiKey }, body: {} });
    expect(login.status, showRes(login)).toBe(200);
    const set = await http(GW, 'POST', '/auth/password/set', { headers: { origin: GW, 'x-api-key': reg.json.apiKey }, body: { password: PASSWORD } });
    expect(set.status, showRes(set)).toBe(200);
    page = sessionFrom(set);
    const start = await http(GW, 'POST', '/auth/device/setup/start', { headers: page, body: withPassword({ label: 'verify-install computer', checkKey: true }) });
    expect(start.status, showRes(start)).toBe(200);
    const setupId = start.json.setupId as string;
    const connect = await http(GW, 'POST', '/auth/device/setup/connect', { headers: page, body: { setupId } });
    expect(connect.status, showRes(connect)).toBe(200);
    const ctx = await browser.newContext();
    const popup = await ctx.newPage();
    try {
      await popup.goto(connect.json.authorizeUrl as string);
      await popup.getByLabel('Email address').fill(email);
      await popup.getByRole('button', { name: 'Send the link' }).click();
      const codeField = popup.getByLabel('Code from the email');
      await codeField.waitFor({ timeout: 30_000 });
      await codeField.fill(await until(`the Connect code mailed to ${email}`, async () => {
        const at = as2Log.lastIndexOf(`To: ${email}`);
        return at >= 0 ? /6-digit code[^:]*:\s*(\d{6})/.exec(as2Log.slice(at))?.[1] : undefined;
      }, 30_000, 300));
      await popup.getByRole('button', { name: 'Continue' }).click();
      await popup.getByText('Connect this computer to your account?').waitFor({ timeout: 30_000 });
      await popup.getByRole('button', { name: 'Connect', exact: true }).click();
      await popup.waitForURL((u) => u.hostname === '127.0.0.1', { timeout: 30_000 });
    } finally {
      await ctx.close();
    }
    await until('Connect is ready', async () => {
      const s = await http(GW, 'GET', `/auth/device/setup/connect/status?setupId=${encodeURIComponent(setupId)}`, { headers: page });
      if (s.json?.state === 'failed' || s.json?.state === 'expired') throw new Error(`Connect ${showRes(s)}`);
      return s.json?.state === 'ready';
    }, 30_000, 500);
    const fin = await http(GW, 'POST', '/auth/device/setup/finish', { headers: page, body: { setupId } });
    expect(fin.status, showRes(fin)).toBe(200);
    expect(fin.json.signedIn, showRes(fin)).toBe(true);
    expect((await stackD.cp.health() as unknown as { deviceKeys?: boolean }).deviceKeys, 'the gateway reports device keys').toBe(true);

    // Restart the gateway while the server is down, and unlock it with the password: the vault opens on this computer,
    // the device sign-in cannot reach the server.
    await stopStack(stackD, 'd');
    await pm.stopProcess('as2', { confirmDownUrl: `${AS2_URL}/api/as/pubkey` });
    await startStack(stackD, 'd');
    const unlock = await http(GW, 'POST', '/auth/unlock', { headers: { origin: GW }, body: { password: PASSWORD } });
    expect(unlock.status, showRes(unlock)).toBe(200);
    page = sessionFrom(unlock);
  }, 600_000);

  afterAll(async () => { await browser?.close().catch(() => {}); }, 30_000);

  it('the premise: unlocked, device keys on, not signed in with the server', async () => {
    const h = await stackD.cp.health() as unknown as { vaultUnlocked: boolean; deviceKeys?: boolean };
    expect(h.vaultUnlocked).toBe(true);
    expect(h.deviceKeys).toBe(true);
    expect(await signedIn(), 'the gateway has a server session').toBe(false);
  });

  it('with the server down: the connected account item is not passed', async () => {
    const run = await verifyInstall(stackD, ['--read-only']);
    expect([1, 3], show(run)).toContain(run.r.status);
    expect(statusOf(run, 'R11'), show(run)).not.toBe('passed');
    expect(statusOf(run, 'R12'), show(run)).toBe('passed'); // the vault itself is open
  }, 180_000);

  it('right after the server is back, before the gateway signs in again: still not passed', async () => {
    // The same server: its database and its key.
    await startAs2(as2Db ? { SUVEREN_DB_URL: as2Db } : {});
    expect(await signedIn(), 'the gateway signed in again before the check could run; the premise is gone').toBe(false);
    const run = await verifyInstall(stackD, ['--read-only']);
    const stillOut = !(await signedIn());
    expect(statusOf(run, 'R7'), show(run)).toBe('passed');
    if (stillOut) expect(statusOf(run, 'R11'), show(run)).not.toBe('passed');
    else console.error('[verify-install] the gateway signed in again during the run: R11 was not judged in this run.');
    expect(stillOut, 'the gateway signed in again during the run; the premise did not hold for the whole run').toBe(true);
  }, 180_000);
});

// ─── TLS: a company CA in front of the real server ───────────────────────────────────────────────────────────────

const HAS_OPENSSL = spawnSync('openssl', ['version']).status === 0;
if (!HAS_OPENSSL) console.error('[verify-install] the TLS cases are SKIPPED: openssl is not on PATH.');

describe.skipIf(!HAS_OPENSSL || process.platform === 'win32')('TLS to the Authority Server', () => {
  let work: string;
  let front: HttpsServer;
  let stackT: Stack;
  let leafs: Record<'company' | 'company2' | 'other', { key: Buffer; cert: Buffer }>;
  let tlsGateway = '';

  const openssl = (args: string[]) => execFileSync('openssl', args, { cwd: work, stdio: 'pipe' });
  function makeCa(name: string) {
    openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${name}-ca.key`, '-out', `${name}-ca.pem`, '-days', '2',
      '-subj', `/CN=hap-e2e verify-install ${name} CA`, '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
    return { key: join(work, `${name}-ca.key`), cert: join(work, `${name}-ca.pem`) };
  }
  function makeLeaf(name: string, ca: { key: string; cert: string }) {
    openssl(['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${name}.key`, '-out', `${name}.csr`, '-subj', '/CN=localhost']);
    writeFileSync(join(work, `${name}.ext`), 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n');
    openssl(['x509', '-req', '-in', `${name}.csr`, '-CA', ca.cert, '-CAkey', ca.key, '-CAcreateserial', '-out', `${name}.pem`, '-days', '2', '-extfile', `${name}.ext`]);
    return { key: readFileSync(join(work, `${name}.key`)), cert: readFileSync(join(work, `${name}.pem`)) };
  }
  const useLeaf = (which: keyof typeof leafs) => front.setSecureContext(leafs[which]);
  const cli = (args: string[]) => runCommand(process.execPath, [CLI, ...args], cliEnv(stackT), 60_000);
  /** "matches the pinned fingerprint" and the like, said as a pass. */
  const claimsPinMatch = (text: string) => /pin/i.test(text) && /\bmatch(es|ed)?\b/i.test(text) && !/(not|n't|no longer|differ)/i.test(text);

  beforeAll(async () => {
    work = fresh('hap-e2e-verify-tls-');
    const company = makeCa('company');
    const other = makeCa('other');
    leafs = { company: makeLeaf('as', company), company2: makeLeaf('as2', company), other: makeLeaf('as-other', other) };
    // The company's TLS in front of the real server: a plain forwarding front, nothing rewritten.
    front = createHttpsServer(leafs.company, (req, res) => {
      const up = httpRequest({ host: '127.0.0.1', port: AS_PORT, path: req.url, method: req.method, headers: { ...req.headers, host: `localhost:${AS_PORT}` } },
        (ur) => { res.writeHead(ur.statusCode ?? 502, ur.headers); ur.pipe(res); });
      up.on('error', (e) => { res.writeHead(502); res.end(String(e)); });
      req.pipe(up);
    });
    await new Promise<void>((r) => front.listen(TLS_PORT, '127.0.0.1', () => r()));

    // The gateway as IT installs it for a company server: the company CA in the IT policy, started by the bundle's own
    // `start` (it re-executes itself with that CA), signed in once (that stores the certificate pin), pin-tls off.
    stackT = makeStack('t', T, TLS_URL, {}, { CaFile: company.cert });
    tlsGateway = 'tls-gw';
    await pm.startManaged(tlsGateway, process.execPath, [CLI, 'start'], {
      cwd: GW_DIR, env: cliEnv(stackT, { SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1' }), healthUrl: `http://localhost:${T.cp}/health`, timeoutMs: 60_000,
    });
    await pm.waitForHealth(`http://localhost:${T.mcp}/health`, 30_000);
    await signIn(stackT, owner.apiKey);
    expect(readPairingFile(stackT.opts.dataDir)?.publicKeyHex).toBe(PAIRED_KEY.publicKeyHex);
  }, 300_000);

  afterAll(async () => {
    await pm.stopProcess(tlsGateway, { confirmDownUrl: `http://localhost:${T.cp}/health` }).catch(() => {});
    front?.close();
  }, 60_000);

  it('over the company CA, with a pin on file and pin-tls off: server health and certificate pass', async () => {
    const run = await verifyInstall(stackT, ['--read-only']);
    expect(run.r.status, show(run)).toBe(3);
    for (const id of ['R7', 'R8', 'R9', 'R10']) expect(statusOf(run, id), `${id}\n${show(run)}`).toBe('passed');
  }, 180_000);

  it('the server\'s certificate changed after pairing (same company CA), pin-tls off: trusted, but no pin match is claimed', async () => {
    useLeaf('company2');
    try {
      const run = await verifyInstall(stackT, ['--read-only']);
      const r8 = item(run, 'R8');
      expect(r8.status === 'passed' && claimsPinMatch(r8.text), `R8 claims a pin match it did not check: ${r8.text}\n${show(run)}`).toBe(false);
      expect(statusOf(run, 'R7'), show(run)).toBe('passed');
    } finally { useLeaf('company'); }
  }, 180_000);

  it('the same with pin-tls on: the certificate item FAILED', async () => {
    // Enabling needs the fingerprint checked out of band: the genuine certificate's, the one this gateway paired with.
    const spki = createHash('sha256').update(new X509Certificate(leafs.company.cert).publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
    const on = await cli(['config', 'set', 'pin-tls', 'on', '--expect-fingerprint', spki]);
    expect(on.status, `${on.stdout}${on.stderr}`).toBe(0);
    useLeaf('company2');
    try {
      const run = await verifyInstall(stackT, ['--read-only']);
      expect(run.r.status, show(run)).toBe(1);
      expect(statusOf(run, 'R8'), show(run)).toBe('failed');
      expect(statusOf(run, 'R10'), show(run)).not.toBe('passed');
    } finally {
      useLeaf('company');
      const off = await cli(['config', 'set', 'pin-tls', 'off']);
      expect(off.status, `${off.stdout}${off.stderr}`).toBe(0);
    }
  }, 180_000);

  it('a certificate nobody trusts: the certificate item FAILED (not "the server does not answer")', async () => {
    useLeaf('other');
    try {
      const run = await verifyInstall(stackT, ['--read-only']);
      expect(run.r.status, show(run)).toBe(1);
      expect(statusOf(run, 'R8'), show(run)).toBe('failed');
      for (const id of ['R7', 'R9', 'R10']) expect(statusOf(run, id), `${id}\n${show(run)}`).not.toBe('passed');
    } finally { useLeaf('company'); }
  }, 180_000);

  for (const leaf of ['other', 'company'] as const) {
    it(`NODE_TLS_REJECT_UNAUTHORIZED=0 in the person's shell (${leaf === 'other' ? 'a certificate nobody trusts' : 'the company certificate'}): FAILED or refused, never passed`, async () => {
      useLeaf(leaf);
      try {
        const run = await verifyInstall(stackT, ['--read-only'], { NODE_TLS_REJECT_UNAUTHORIZED: '0' });
        expect(run.out).not.toMatch(/Unknown command/);
        expect([1, 2], show(run)).toContain(run.r.status);
        if (run.r.status === 2) expect(run.out, 'a refusal names the setting').toContain('NODE_TLS_REJECT_UNAUTHORIZED');
        if (run.r.status === 1) {
          expect(statusOf(run, 'R8'), show(run)).toBe('failed');
          // The key may pass only over a connection whose certificate was really checked: never with one nobody trusts.
          // (With the company certificate the command checks with verification switched back on, so its key check stands.)
          if (leaf === 'other') for (const id of ['R7', 'R9', 'R10']) expect(statusOf(run, id), `${id}\n${show(run)}`).not.toBe('passed');
        }
      } finally { useLeaf('company'); }
    }, 180_000);
  }
});

// ─── A server address that redirects to another host ─────────────────────────────────────────────────────────────

describe('a server address that redirects to another host', () => {
  let redirect: HttpServer;
  let decoy: HttpServer;
  let decoyHits = 0;
  let stackR: Stack;

  beforeAll(async () => {
    // The other host would pass every check: it forwards to the real server. What matters is that nobody goes there.
    decoy = createHttpServer((req, res) => {
      decoyHits++;
      const up = httpRequest({ host: '127.0.0.1', port: AS_PORT, path: req.url, method: req.method, headers: { ...req.headers, host: `localhost:${AS_PORT}` } },
        (ur) => { res.writeHead(ur.statusCode ?? 502, ur.headers); ur.pipe(res); });
      up.on('error', (e) => { res.writeHead(502); res.end(String(e)); });
      req.pipe(up);
    });
    redirect = createHttpServer((req, res) => { res.writeHead(307, { location: `http://127.0.0.1:${DECOY_PORT}${req.url ?? '/'}` }); res.end(); });
    await new Promise<void>((r) => decoy.listen(DECOY_PORT, '127.0.0.1', () => r()));
    await new Promise<void>((r) => redirect.listen(REDIRECT_PORT, '127.0.0.1', () => r()));
    stackR = makeStack('r', R, `http://localhost:${REDIRECT_PORT}`);
    await startStack(stackR, 'r');
  }, 180_000);

  afterAll(() => { redirect?.close(); decoy?.close(); });

  it('the server checks fail, never pass, and the other host is not contacted by the command', async () => {
    const before = decoyHits;
    const run = await verifyInstall(stackR, ['--read-only']);
    expect(run.r.status, show(run)).toBe(1);
    expect(statusOf(run, 'R7'), show(run)).toBe('failed');
    for (const id of ['R8', 'R9', 'R10']) expect(statusOf(run, id), `${id}\n${show(run)}`).not.toBe('passed');
    expect(decoyHits - before, 'verify-install followed the redirect to another host').toBe(0);
  }, 180_000);
});

describe('the Authority Server stopped', () => {
  it('its health item FAILED, exit 1, and no item about the server passes', async () => {
    await pm.stopProcess('as', { confirmDownUrl: `${AS_URL}/api/as/pubkey` });
    const run = await verifyInstall(stackA, ['--read-only']);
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

    const run = await verifyInstall(stackA, ['--read-only']);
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
    const run = await verifyInstall(stackA, ['--read-only']);
    expect(run.r.status, show(run)).toBe(1);
    expect(statusOf(run, 'R1'), show(run)).toBe('failed');
    for (const id of ['R5', 'R11', 'R12', 'R16']) expect(statusOf(run, id), `${id}\n${show(run)}`).not.toBe('passed');
  }, 180_000);
});

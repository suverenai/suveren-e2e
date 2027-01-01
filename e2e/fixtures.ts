/**
 * Shared fixtures for Playwright e2e tests.
 *
 * Global setup starts SP + gateway. Tests use ALICE/BOB (registered on first use)
 * and helpers for common operations.
 */

import { HOSTED_LIKE_AS_ENV } from '../src/helpers/as-settings.js';
import { test as base, expect, type Page, type Browser, type APIRequestContext, type Locator } from '@playwright/test';
import { spawn, execSync, type ChildProcess, type StdioOptions } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, mkdirSync, rmSync, readFileSync, readdirSync, writeFileSync, cpSync, openSync, closeSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { AS_DIR, resolveNextBin } from '../src/helpers/as-dir';
import { localProfilesForAs } from '../src/helpers/local-profiles';
import { profileHashFor, executionContextHashFor } from '../src/helpers/profiles';
import { GATEWAY_SUPPORTED_VERSIONS } from '../src/helpers/hap-version';
import { assertMappedVersion } from '../src/helpers/version-guard';
import { payloadOf } from '../src/helpers/version-leg';
import { encryptProposalContent } from '@humanagencyp/hap-core';
import { assertPortFree, stopGroup, stopTracked, trackProcess, untrack } from '../src/helpers/process-registry';
import { typeTitle } from '../src/helpers/give-page';
import { e2ePort, worldDbName, PORT_OFFSET } from '../src/helpers/ports.js';
import { AS_IMAGE_MODE, imageAsReady, pauseImageAs, registerAccount, startImageAs, unpauseImageAs } from '../src/helpers/as-image.js';
import { asKeyEnv, ed25519Keypair, npmLimits } from '../src/helpers/gateway-stack.js';
import { buildGatewayAsReleased } from '../src/helpers/released-build.js';
import { settleAfterSignIn } from '../src/helpers/gateway-ui.js';
import pg from 'pg';

/**
 * The Playwright run's database. Offset 0: the given URL, unchanged. Another world
 * (HAP_E2E_PORT_OFFSET) gets its own database next to it, created when missing, so
 * two worlds never share one.
 */
async function worldDbUrl(url: string): Promise<string> {
  if (PORT_OFFSET === 0) return url;
  const u = new URL(url);
  const name = worldDbName(u.pathname.replace(/^\//, '') || 'suveren_as');
  if (!/^[a-z0-9_]+$/.test(name)) throw new Error(`world database name "${name}" is not plain`);
  const admin = new URL(url);
  admin.pathname = '/postgres';
  const c = new pg.Client({ connectionString: admin.toString() });
  await c.connect();
  try {
    const { rowCount } = await c.query('select 1 from pg_database where datname = $1', [name]);
    if (!rowCount) await c.query(`create database ${name}`);
  } finally { await c.end(); }
  u.pathname = `/${name}`;
  return u.toString();
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const ROOT = join(__dirname, '..', '..');
// suveren-authority-server/apps/as/ (or HAP_E2E_AS_REPO_DIR) — see src/helpers/as-dir.ts.
const SP_DIR = AS_DIR;
const GW_DIR = join(ROOT, 'suveren-gateway');
const PROFILES_DIR = join(ROOT, 'hap-profiles');

/**
 * The profile version the gateway grants under for a short profile name
 * ("customers") — the LAST matching entry in hap-profiles/index.json, because the
 * gateway's profile loader registers short names in index order and the last one
 * wins. Team approvers are configured per profile VERSION, so a journey that
 * enables a hard-coded older version stops matching the moment a newer version is
 * published (journeys 1 + 5 broke this way when customers@0.8 shipped).
 */
export function latestProfileId(short: string): string {
  const index = JSON.parse(readFileSync(join(PROFILES_DIR, 'index.json'), 'utf8')) as { profiles: Record<string, string> };
  const ids = Object.keys(index.profiles).filter((id) => id.endsWith('/' + short) || id.includes('/' + short + '@'));
  if (ids.length === 0) throw new Error(`No profile "${short}" in ${PROFILES_DIR}/index.json`);
  return ids[ids.length - 1];
}

// ─── Ports ───────────────────────────────────────────────────────────────────

// Default 19100; HAP_E2E_PW_AS_PORT moves it when a stray process of another run holds it.
export const SP_PORT = process.env.HAP_E2E_PW_AS_PORT ? Number(process.env.HAP_E2E_PW_AS_PORT) : e2ePort(19100);
export const GW_CP_PORT = e2ePort(19402);
export const GW_MCP_PORT = e2ePort(19430);

export const SP_URL = `http://localhost:${SP_PORT}`;
export const GW_URL = `http://localhost:${GW_CP_PORT}`;
export const GW_MCP_URL = `http://localhost:${GW_MCP_PORT}`;

// Shared CP↔MCP internal secret so the control plane and MCP server trust each
// other's /internal/* calls (both must agree on the value).
export const INTERNAL_SECRET = 'e2e-internal-secret';

// ─── Test users ──────────────────────────────────────────────────────────────

export const ALICE = { name: 'Alice', apiKey: '', id: '', did: '', email: '' };
export const BOB = { name: 'Bob', apiKey: '', id: '', did: '', email: '' };

// In global setup: register users and write to file.
// In test workers: load from file.
export async function ensureUsersRegistered(force = false): Promise<void> {
  if (!force) {
    if (ALICE.apiKey) return;

    // Try loading from file first (test worker — global setup wrote fresh keys
    // for the currently-running AS).
    try {
      const { readFileSync } = await import('node:fs');
      const data = JSON.parse(readFileSync(join(__dirname, '.test-users.json'), 'utf-8'));
      Object.assign(ALICE, data.alice);
      Object.assign(BOB, data.bob);
      if (ALICE.apiKey) return;
    } catch { /* not saved yet — register */ }
  }

  // Register fresh against the current AS. The AS is in-memory (no Redis), so
  // accounts don't survive a server restart — global setup must always register
  // fresh (force=true) and never trust a stale .test-users.json from a prior run.
  for (const user of [ALICE, BOB]) {
    // registerAccount: POST /api/auth/register, or with E2E_AS_MODE=image `suveren-as create-admin` (as-image.ts).
    const data = await registerAccount(SP_URL, user.name, `${user.name.toLowerCase()}-${Date.now()}@test.com`)
      .catch((e: Error) => { throw new Error(`Failed to register ${user.name}: ${e.message}`); });
    user.apiKey = data.apiKey;
    user.id = data.user.id;
    user.did = data.user.did;
    user.email = data.user.email;
  }
}

// Auto-load users when imported in test workers
try {
  const data = JSON.parse(readFileSync(join(__dirname, '.test-users.json'), 'utf-8'));
  Object.assign(ALICE, data.alice);
  Object.assign(BOB, data.bob);
} catch { /* global setup hasn't run yet */ }

// ─── Profile IDs ─────────────────────────────────────────────────────────────

// Resolved from the local hap-profiles checkout at import time (same rule as
// latestProfileId's own doc comment warns about: a hardcoded version here
// goes stale the moment a newer one is published -- it already did, twice).
export const PROFILE_IDS = [
  latestProfileId('charge'),
  latestProfileId('purchase'),
  latestProfileId('email'),
  latestProfileId('customers'),
  latestProfileId('calendar'),
  latestProfileId('publish'),
  latestProfileId('records'),
] as const;

// ─── Process management ──────────────────────────────────────────────────────

const processes: ChildProcess[] = [];
let dataDir: string | null = null;
let serversReady = false;

function pipe(proc: ChildProcess, tag: string): void {
  proc.stdout?.on('data', (c: Buffer) => c.toString().split('\n').filter(Boolean).forEach(l => console.error(`[${tag}] ${l}`)));
  proc.stderr?.on('data', (c: Buffer) => c.toString().split('\n').filter(Boolean).forEach(l => console.error(`[${tag}] ${l}`)));
}

async function waitFor(url: string, ms: number): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < ms) {
    try { const r = await fetch(url); if (r.ok) return; } catch { /* retry */ }
    await new Promise(r => setTimeout(r, 1000));
  }
  throw new Error(`Timeout waiting for ${url}`);
}

/**
 * A gateway is EITHER in simulation mode OR in production. The default
 * Playwright config runs the production gateway; playwright.simulation.config.ts
 * sets HAP_E2E_PW_SIMULATION=1 for the specs that use the practice CRM / ERP /
 * mailbox (e2e/simulation-specs.ts).
 */
function simulationEnv(): Record<string, string> {
  return process.env.HAP_E2E_PW_SIMULATION === '1' ? { SUVEREN_SIMULATION: '1' } : {};
}

/**
 * Playwright does not run globalTeardown when globalSetup throws, so a server
 * that came up before a later one failed would be left behind. Clean up here.
 */
export async function startServers(): Promise<void> {
  try {
    await startServersInner();
  } catch (err) {
    await stopServers();
    throw err;
  }
}

/**
 * Where a server that outlives this process writes its output: the Playwright output folder (uploaded by CI with the
 * other logs), or `test-results` when no test is running.
 */
function outlivingLogFile(name: string): string {
  let dir = join(__dirname, '..', 'test-results');
  try { dir = base.info().project.outputDir; } catch { /* not inside a test */ }
  mkdirSync(dir, { recursive: true });
  return join(dir, `gateway-${name}-${Date.now()}-${process.pid}.log`);
}

/**
 * Spawn as its own process group (so stopServers reaches forked workers) and track it.
 * A server that outlives this process gets a log file instead of pipes: a pipe to this process closes when Playwright
 * replaces the worker after a failed test, and the server's next log line then fails (EPIPE) and ends it.
 */
function launch(name: string, command: string, args: string[], options: Parameters<typeof spawn>[2], outlivesThisProcess = false, fd3Secret?: string): ChildProcess {
  const extra: 'pipe'[] = fd3Secret !== undefined ? ['pipe'] : [];
  let stdio: StdioOptions = ['pipe', 'pipe', 'pipe', ...extra];
  let logFd: number | undefined;
  if (outlivesThisProcess) {
    const logFile = outlivingLogFile(name);
    logFd = openSync(logFile, 'a');
    stdio = ['ignore', logFd, logFd, ...extra];
    console.error(`[E2E] ${name} output goes to ${logFile}`);
  }
  const proc = spawn(command, args, { ...options, detached: true, stdio });
  if (logFd !== undefined) closeSync(logFd); // the child holds its own copy
  if (fd3Secret !== undefined) {
    // As bundle/server.js: the secret on a pipe at fd 3, then the pipe closed. Never in the environment.
    const p = proc.stdio[3] as NodeJS.WritableStream & { on(e: 'error', f: () => void): void };
    p.on('error', () => {});
    p.end(fd3Secret);
  }
  processes.push(proc);
  trackProcess(proc, name, `${command} ${args.join(' ')}`, { outlivesThisProcess });
  return proc;
}

/**
 * Start the gateway's two halves (MCP server, then control plane) on the shared data folder. Called once by the global setup, and
 * again by `startOverForAnotherAccount` once the data has been moved aside.
 */
async function launchGateway(outlivesThisProcess = false): Promise<void> {
  const dataDir = gatewayDataDir();
  const ERP_COMPANY_FILE = join(dataDir, 'erp-company.json');
  // Written at every start: a start over for another account moves the data folder's files aside, this one with them.
  // AU8 (temp/briefs/au8-brief.md) — a company file for the erp connector's
  // own ERP_COMPANY_FILE mechanism: any command seeds it into the (otherwise
  // empty, since erp-mcp 0.4.0) local database on first open, with NO
  // mandate/ticket needed (same technique hap-e2e's
  // test/erp-quote-revisions.test.ts uses, via erp-mcp's own CLI, instead
  // applied to the shared Playwright gateway). No other spec here activates
  // ERP, so this is additive — nothing else is affected.
  writeFileSync(ERP_COMPANY_FILE, JSON.stringify({
    name: 'AU8 E2E Co', currency: 'EUR',
    items: [
      { id: 'item-1', sku: 'KB-4410', name: 'Keilriemen SPB 2000', unit: 'pcs', list_price: 38.5, stock: 40 },
    ],
    customers: [
      { id: 'cust-1', name: 'Steiner Landtechnik GmbH', email: 'einkauf@steiner-landtechnik.example', country: 'AT', credit_limit: 10000, open_balance: 1200, payment_terms: 'NET30' },
    ],
  }));

  // Start gateway MCP server
  const mcp = launch('mcp', 'node', ['apps/mcp-server/dist/http.mjs'], {
    cwd: GW_DIR,
    env: {
      ...process.env,
      SUVEREN_MCP_PORT: String(GW_MCP_PORT),
      SUVEREN_AS_URL: SP_URL,
      SUVEREN_PROFILES_DIR: PROFILES_DIR,
      // Read-only manifest source; runtime installs go to a separate dir.
      SUVEREN_MANIFESTS_DIR: join(GW_DIR, 'content', 'integrations'),
      SUVEREN_INTEGRATIONS_DIR: join(dataDir, 'integrations'),
      SUVEREN_DATA_DIR: dataDir,
      ...npmLimits(),
      SUVEREN_INTERNAL_SECRET: undefined, // never inherited: the halves read it from fd 3, as installed
      SUVEREN_INTERNAL_SECRET_FD: '3',
      // The specs add their own fixture connectors; the installed gateway runs only shipped manifests.
      SUVEREN_ALLOW_CUSTOM_CONNECTORS: '1',
      // Its own control plane. Without this the MCP server falls back to the
      // default 3402 — on a developer machine that is the running dev gateway,
      // so encrypt/decrypt and every other MCP→CP call went to the wrong one.
      SUVEREN_CP_PORT: String(GW_CP_PORT),
      SUVEREN_CP_INTERNAL_URL: `http://127.0.0.1:${GW_CP_PORT}`,
      ...simulationEnv(),
      // erp.json declares `passEnv: ["ERP_COMPANY_FILE"]` — the connector
      // seeds this company into its empty database on first open.
      ERP_COMPANY_FILE,
    },
  }, outlivesThisProcess, INTERNAL_SECRET);
  pipe(mcp, 'MCP');
  await waitFor(`${GW_MCP_URL}/health`, 30_000);
  console.error('[E2E] MCP ready.');

  // Start gateway control plane
  const cp = launch('cp', 'node', ['apps/control-plane/dist/index.mjs'], {
    cwd: GW_DIR,
    env: {
      ...process.env,
      SUVEREN_CP_PORT: String(GW_CP_PORT),
      SUVEREN_AS_URL: SP_URL,
      SUVEREN_MCP_INTERNAL_URL: `http://127.0.0.1:${GW_MCP_PORT}`,
      SUVEREN_DATA_DIR: dataDir,
      ...npmLimits(),
      SUVEREN_INTERNAL_SECRET: undefined, // never inherited: the halves read it from fd 3, as installed
      SUVEREN_INTERNAL_SECRET_FD: '3',
      HAP_UI_DIST: join(GW_DIR, 'apps/ui/dist'), // still HAP_-prefixed in v0.4
      ...simulationEnv(),
    },
  }, outlivesThisProcess, INTERNAL_SECRET);
  pipe(cp, 'CP');
  await waitFor(`${GW_URL}/health`, 15_000);
  console.error('[E2E] Control plane ready.');
}

async function startServersInner(): Promise<void> {
  if (serversReady) return;

  // Fail before spawning: an old process on a fixed port would let the new one
  // die with EADDRINUSE while the old one answers the health checks.
  await assertPortFree(SP_PORT, 'the Authority Server (HAP_E2E_PW_AS_PORT moves it)');
  await assertPortFree(GW_MCP_PORT, 'the gateway MCP server');
  await assertPortFree(GW_CP_PORT, 'the gateway control plane');

  console.error('[E2E] Building gateway...');
  // As released, and checked to be React's production build (src/helpers/released-build.ts).
  buildGatewayAsReleased(GW_DIR, 180_000);
  if (!AS_IMAGE_MODE) {
    console.error('[E2E] Building Authority Server...');
    execSync('npm run build', {
      cwd: SP_DIR,
      stdio: 'pipe',
      timeout: 300_000,
      env: process.env,
    });
  }
  console.error('[E2E] Build complete.');

  // Start the Authority Server (formerly "SP") in production mode, matching
  // the vitest harness. Worth doing even though this suite starts servers only
  // once: `next dev` and `next start` are not the same server, and the
  // difference is not academic — a route prerendered at build time served a
  // stale signing key, which only production mode revealed.
  // Serve the local hap-profiles checkout's v0.7 profile versions, same as
  // the vitest harness (process-manager.ts) -- the default (GitHub main)
  // has no v0.7 versions yet, so every mandate would fail PROFILE_INVALID /
  // PROFILE_HASH_MISMATCH. next start is still pointed at SP_DIR; only the
  // cwd (bundled-profiles/migrations source) changes.
  const localProfiles = localProfilesForAs(PROFILES_DIR);
  const dbUrl = await worldDbUrl(process.env.SUVEREN_DB_URL ?? 'postgres://postgres:suveren_test@localhost:55432/suveren_as');
  if (AS_IMAGE_MODE) {
    // E2E_AS_MODE=image: the shipped self-hosted image (src/helpers/as-image.ts), same database, same profiles.
    const { proc, container } = startImageAs({ port: SP_PORT, dbUrl, bundledProfilesDir: join(localProfiles.cwd, 'bundled-profiles') });
    processes.push(proc);
    trackProcess(proc, 'as', `docker run (self-hosted image) -p ${SP_PORT}`);
    process.env.HAP_E2E_PW_AS_CONTAINER = container; // as-frozen-retry.spec pauses it (freezeAs)
    pipe(proc, 'AS');
    await waitFor(`${SP_URL}/api/as/pubkey`, 90_000);
    await imageAsReady(SP_PORT);
    console.error('[E2E] Authority Server (self-hosted image) ready.');
  } else {
    // Resolve the `next` CLI directly rather than through `npx` — see
    // resolveNextBin's doc comment in src/helpers/as-dir.ts. It also finds a
    // hoisted `next` if SP_DIR is the nested apps/as/ layout.
    const nextBin = resolveNextBin(SP_DIR);
    const sp = launch('as', process.execPath, [nextBin, 'start', SP_DIR, '-p', String(SP_PORT)], {
      cwd: localProfiles.cwd,
      env: {
        ...process.env,
        // suveren.ai's settings (src/helpers/as-settings.ts): the server this suite tests in source mode.
        ...HOSTED_LIKE_AS_ENV,
        ALLOW_REGISTRATION: 'true',
        SUVEREN_TEST_DIRECT_REGISTER: 'true',
        SP_KV_REST_API_URL: '',
        SP_KV_REST_API_TOKEN: '',
        // A production build signs only with a configured key: a throwaway one
        // for this run (unless the caller's environment names one).
        ...(process.env.SP_PRIVATE_KEY || process.env.SUVEREN_SIGNING_KEY_FILE ? {} : asKeyEnv(ed25519Keypair())),
        // This AS build refuses to start with no durable store — point it at
        // the local test Postgres (already running) rather than loosening that
        // refusal.
        SUVEREN_DB_URL: dbUrl,
        ...localProfiles.env,
      },
    });
    process.env.HAP_E2E_PW_AS_PID = String(sp.pid); // as-frozen-retry.spec freezes this process
    pipe(sp, 'AS');
    await waitFor(`${SP_URL}/api/as/pubkey`, 60_000);
    console.error('[E2E] Authority Server ready.');
  }

  dataDir = mkdtempSync(join(tmpdir(), 'hap-e2e-'));
  // Playwright workers inherit the env set during globalSetup (gatewayDataDir).
  process.env.HAP_E2E_GATEWAY_DATA_DIR = dataDir;

  // AU10 — same mechanism src/helpers/process-manager.ts's vitest harness
  // already supports, wired here too so a Playwright spec can run against an
  // unpublished connector build: HAP_E2E_PREINSTALLED_INTEGRATIONS=<dir>
  // (a ready `<dir>/node_modules/...`) is copied in as this gateway's
  // integrations dir; with SUVEREN_OFFLINE=1 (passed through via
  // `...process.env` below) the gateway runs those instead of installing
  // from npm. Package versions must equal the manifests' npmVersion pins.
  {
    const preinstalled = process.env.HAP_E2E_PREINSTALLED_INTEGRATIONS;
    if (preinstalled) cpSync(preinstalled, join(dataDir, 'integrations'), { recursive: true });
  }

  await launchGateway();

  // Register test users
  await ensureUsersRegistered();
  console.error('[E2E] Test users registered.');

  serversReady = true;
}

/** The running gateway's data folder (its connectors' local databases live
 *  here). Lets a spec write a record the way a person in that system would,
 *  without going through the gateway — e.g. a colleague's CRM call note. */
export function gatewayDataDir(): string {
  const dir = dataDir ?? process.env.HAP_E2E_GATEWAY_DATA_DIR;
  if (!dir) throw new Error('servers not started');
  return dir;
}

/**
 * Freeze the shared Authority Server (it accepts connections and answers nothing — what a lost answer looks like),
 * and thaw it. Source mode: SIGSTOP / SIGCONT to its process. E2E_AS_MODE=image: `docker pause` / `unpause`.
 */
export function freezeAs(): void {
  if (AS_IMAGE_MODE) {
    if (!process.env.HAP_E2E_PW_AS_CONTAINER) throw new Error('the shared stack did not record the Authority Server container');
    pauseImageAs(SP_PORT);
    return;
  }
  const pid = process.env.HAP_E2E_PW_AS_PID;
  if (!pid) throw new Error('the shared stack did not record the Authority Server process');
  execSync(`kill -STOP ${pid}`);
}

export function thawAs(): void {
  if (AS_IMAGE_MODE) { unpauseImageAs(SP_PORT); return; }
  execSync(`kill -CONT ${process.env.HAP_E2E_PW_AS_PID}`);
}

export async function stopServers(): Promise<void> {
  // The halves started since by a start over are not in `processes`.
  await stopGatewayHalves().catch(() => undefined);
  // Whole process groups, SIGCONT first (as-frozen-retry freezes the AS with
  // SIGSTOP), waiting until nothing of them is left.
  for (const proc of [...processes].reverse()) await stopTracked(proc, 3_000);
  processes.length = 0;
  if (dataDir) { try { rmSync(dataDir, { recursive: true, force: true }); } catch { /* */ } dataDir = null; }
  serversReady = false;
}

// ─── Browser helpers ─────────────────────────────────────────────────────────

/**
 * Create an authenticated page — logs in via SP API session endpoint,
 * sets the session cookie, and returns the page.
 */
export async function authenticatedPage(browser: Browser, apiKey: string, baseURL?: string): Promise<Page> {
  const url = baseURL ?? SP_URL;
  const context = await browser.newContext({ baseURL: url });
  const page = await context.newPage();

  // Create session via API — if 401, re-register with fresh email
  // (Next.js dev recompilation may reset in-memory store)
  let res = await page.request.post(`${url}/api/auth/session`, {
    headers: { 'X-API-Key': apiKey },
  });
  if (!res.ok()) {
    console.error(`[E2E] Session 401 for key ${apiKey.slice(0,8)}..., re-registering...`);
    // Find which user this key belongs to and re-register with fresh email
    const user = apiKey === ALICE.apiKey ? ALICE : BOB;
    const data = await registerAccount(SP_URL, user.name, `${user.name.toLowerCase()}-${Date.now()}@test.com`).catch(() => null);
    if (data) {
      user.apiKey = data.apiKey;
      user.id = data.user.id;
      user.did = data.user.did;
      user.email = data.user.email;
      writeFileSync(join(__dirname, '.test-users.json'), JSON.stringify({ alice: ALICE, bob: BOB }));
    }
    // Retry with new key
    res = await page.request.post(`${url}/api/auth/session`, {
      headers: { 'X-API-Key': user.apiKey },
    });
    if (!res.ok()) throw new Error(`Login failed after re-register: ${res.status()}`);
  }

  // Extract session cookie from response headers
  const cookies = res.headers()['set-cookie'];
  if (cookies) {
    const match = cookies.match(/hap-session=([^;]+)/);
    if (match) {
      await context.addCookies([{
        name: 'hap-session',
        value: match[1],
        domain: new URL(url).hostname,
        path: '/',
      }]);
    }
  }

  return page;
}

// One helper for the vitest browser tests and these journeys (src/helpers/gateway-ui.ts).
export { settleAfterSignIn };

/**
 * Sign in to the gateway through the browser login form.
 * Waits for the URL to leave /login rather than checking .sidebar (hidden on mobile).
 *
 * Also tolerates the gateway's own `/auth/login` rate limit (loginRateLimit
 * in apps/control-plane/src/index.ts: 10 attempts per 60s, per IP) — real,
 * deliberate defense against API-key brute forcing, never weakened here.
 * This suite runs every journey's every test against ONE long-running
 * gateway, each with a fresh page (no persisted session — "API key in React
 * state, no cookies"), all from the same loopback IP. That volume of
 * sign-ins can legitimately cross 10-per-60s well before any single test
 * would on its own — a real person's browser never does (one sign-in, at
 * most a second to confirm an account-switch wipe). Before this fixture
 * recognized the limiter's response, a rate-limited login looked exactly
 * like a hang: the UI shows an inline "Too many login attempts" message and
 * never leaves /login, so the old wipe-only race waited out its full 45s
 * twice (any 429 never resolves the race, so it falls through to the second,
 * unconditional `leftLogin` wait) before failing with a misleading timeout.
 */
// The key this worker last signed in to the shared gateway with (workers: 1).
// Since the account-switch fix (gateway: a different account is refused while
// one is signed in — "This gateway is signed in to another account. Sign out
// first, then sign in with the new one."), switching accounts means signing the
// previous one out first, exactly as a person does.
// Kept in a file beside the shared gateway's data, not in module memory: after any failed test
// Playwright starts a new worker, module memory starts empty, the gateway is still signed in, and
// every later sign-in with another key was refused — one failure cascaded into a dozen.
const lastKeyFile = () => {
  const dir = process.env.HAP_E2E_GATEWAY_DATA_DIR;
  return dir ? join(dir, '..', `${dir.split('/').pop()}.e2e-last-key`) : null;
};
let lastGatewayKeyMemory: string | null = null;
const readLastGatewayKey = (): string | null => {
  const f = lastKeyFile();
  if (!f) return lastGatewayKeyMemory;
  try { return readFileSync(f, 'utf8') || null; } catch { return null; }
};
const writeLastGatewayKey = (key: string): void => {
  lastGatewayKeyMemory = key;
  const f = lastKeyFile();
  if (f) writeFileSync(f, key, { mode: 0o600 });
};
const ANOTHER_ACCOUNT = 'This gateway is signed in to another account';

/**
 * DEC-98: Dashboard, Settings, Connectors, Devices, Mandates and the give page hold their content behind one page gate
 * (grey until every part is in, at most ~4 s). Wait until this page's gate is open before reading what it shows, so a
 * short assertion timeout never races the gate. The gate says it in `data-gate` (loading | open). A page without a gate
 * (an older gateway) passes at once.
 */
export async function waitForPageGate(page: Page, timeout = 30_000): Promise<void> {
  await page.waitForFunction(() => {
    const gates = Array.from(document.querySelectorAll('.load-gate'));
    return gates.every((g) => g.getAttribute('data-gate') !== 'loading');
  }, undefined, { timeout });
}

/** Stop the gateway's two halves as the pid records name them (the ones the global setup started, or the ones started since). */
async function stopGatewayHalves(): Promise<void> {
  const dir = process.env.HAP_E2E_PID_DIR;
  if (!dir) throw new Error('no pid directory: the gateway was not started by this harness');
  for (const f of readdirSync(dir)) {
    let rec: { pid?: number; name?: string } = {};
    try { rec = JSON.parse(readFileSync(join(dir, f), 'utf8')); } catch { continue; }
    if ((rec.name === 'mcp' || rec.name === 'cp') && typeof rec.pid === 'number') {
      await stopGroup(rec.pid, 5_000);
      untrack(rec.pid);
    }
  }
}

/**
 * A person who wants this gateway for another account starts it over on the computer (`suveren-gateway reset-data`): the data is
 * moved aside, never deleted, and the gateway starts empty. The page no longer wipes it (security batch, "no wipe over HTTP").
 * This does the same for the shared test gateway, with the gateway's own code: stop both halves, let `applyPendingReset`
 * (bundle/lib/reset-pending.mjs, what the supervisor runs at start) move the data aside, start both again.
 */
async function startOverForAnotherAccount(): Promise<void> {
  await stopGatewayHalves();
  const reset = await import(pathToFileURL(join(GW_DIR, 'bundle', 'lib', 'reset-pending.mjs')).href) as {
    writeResetMarker: (dataDir: string) => void;
    applyPendingReset: (dataDir: string) => { moved?: boolean; failed?: string };
  };
  reset.writeResetMarker(gatewayDataDir());
  const done = reset.applyPendingReset(gatewayDataDir());
  if (!done.moved) throw new Error(`the gateway data could not be moved aside: ${done.failed ?? 'no reset was pending'}`);
  await launchGateway(true); // started by a worker: it must outlive that worker, which Playwright replaces after a failed test
}

export async function signInToGateway(page: Page, apiKey: string): Promise<void> {
  const lastGatewayKey = readLastGatewayKey();
  if (lastGatewayKey && lastGatewayKey !== apiKey) {
    // A fresh connection, and one retry on a reset socket: at the end of a long run the request
    // context reused a keep-alive connection the control plane had just closed (ECONNRESET,
    // zz-connector-mode-switch). Signing out is idempotent, and a second 401 reads as "already gone".
    const logout = () => page.request.post(`${GW_URL}/auth/logout`, { headers: { 'X-API-Key': lastGatewayKey, connection: 'close' } });
    const out = await logout().catch(async (err: unknown) => {
      if (!/ECONNRESET|socket hang up/i.test(String(err))) throw err;
      return logout();
    });
    // 401 = that session is already gone (expired, or signed out elsewhere): nothing to undo.
    if (!out.ok() && out.status() !== 401) {
      throw new Error(`signing the previous account out failed: ${out.status()} ${await out.text()}`);
    }
    // Signing out leaves the first account's data in the gateway, and the gateway refuses another account over it.
    await startOverForAnotherAccount();
  }
  // `?account-key`: the ordinary sign-in, never moved on to the one-time start page of a new gateway (DEC-93).
  await page.goto(`${GW_URL}/login?account-key`, { waitUntil: 'networkidle' });
  await page.locator('input[type="password"]').waitFor({ state: 'visible', timeout: 10_000 });
  await page.locator('input[type="password"]').fill(apiKey);

  const leftLogin = (timeout: number) =>
    page.waitForURL(url => !url.toString().includes('/login'), { timeout });
  const rateLimited = page.locator('.error-message', { hasText: 'Too many login attempts' });
  const signInBtn = page.locator('button:has-text("Sign In")');
  const anotherAccount = page.locator('.error-message', { hasText: ANOTHER_ACCOUNT });

  await signInBtn.click();

  // After submit, EITHER login succeeds (URL leaves /login), OR the gateway refuses another account (the page shows its words;
  // switching accounts starts the gateway over first, above), OR the gateway's rate limiter answers 429. Race all three
  // rather than using a fixed short timeout.
  //
  // Bounded retry (at most 2 extra attempts): a real rate-limited user would
  // also just wait and retry, but an unbounded retry loop would turn an
  // actual product regression into another silent hang instead of a failure.
  for (let attempt = 0; attempt < 5; attempt++) {
    // (Single submit per iteration — a re-click would queue a late navigate('/').)
    await Promise.race([
      leftLogin(45_000).catch(() => {}),
      rateLimited.waitFor({ state: 'visible', timeout: 45_000 }).catch(() => {}),
      anotherAccount.waitFor({ state: 'visible', timeout: 45_000 }).catch(() => {}),
    ]);

    if (await anotherAccount.isVisible().catch(() => false)) {
      // Fail visibly with the gateway's own words, not after a 45 s timeout.
      throw new Error(`gateway refused the sign-in: ${(await anotherAccount.innerText()).trim()}`);
    }

    if (await rateLimited.isVisible().catch(() => false)) {
      // Extend this test's own timeout — the wait-out below (outlasting the
      // limiter's fixed 60s window) plus the retry easily exceeds the
      // suite's default per-test budget otherwise.
      test.info().setTimeout(test.info().timeout + 90_000);
      await page.waitForTimeout(61_000);
      // Start from a fresh login page: the old "Too many login attempts"
      // message would otherwise still be visible and be read as a new 429.
      // `?account-key`: the ordinary sign-in, never moved on to the one-time start page of a new gateway (DEC-93).
  await page.goto(`${GW_URL}/login?account-key`, { waitUntil: 'networkidle' });
      await page.locator('input[type="password"]').fill(apiKey);
      await signInBtn.click();
      continue;
    }
    break;
  }
  await leftLogin(45_000);
  writeLastGatewayKey(apiKey);
  await settleAfterSignIn(page);
  await expect(page.locator('.page-title')).toBeVisible({ timeout: 15_000 });
  // The gateway registers its end-to-end key with the AS in the background after sign-in. A proposal
  // made before that is refused ("No recipient … has a registered end-to-end key"; AU10 setup, 5 of 8
  // runs, 2026-11-19): wait until the AS has the key.
  await expect.poll(async () => {
    const r = await page.request.get(`${SP_URL}/api/users/me/pubkey`, { headers: { 'x-api-key': apiKey } }).catch(() => null);
    if (!r?.ok()) return false;
    const b = await r.json().catch(() => ({})) as { pubkey?: unknown };
    return typeof b.pubkey === 'string' && b.pubkey.length > 0;
  }, { timeout: 30_000, message: 'the gateway registered its end-to-end key with the AS after sign-in' }).toBe(true);
}

/**
 * Sign in to the SP dashboard through the browser login form.
 */
export async function signInToSP(page: Page, apiKey: string): Promise<void> {
  await page.goto(`${SP_URL}/login`);
  // With device keys on, the API key field sits behind "Sign in with an API key instead" (sign-in page, 2026-11-27).
  { const k = page.getByTestId('api-key-signin'); if (await k.count()) await k.locator('summary').click(); }
  await page.waitForSelector('input#apiKey', { timeout: 10_000 });
  await page.fill('input#apiKey', apiKey);
  await page.click('form button[type=submit]');
  await page.waitForURL(url => url.toString().includes('/dashboard'), { timeout: 15_000 });
}

export async function handleOnboarding(page: Page): Promise<void> {
  if (page.url().includes('/onboarding')) {
    await page.waitForURL(url => !url.toString().includes('/onboarding'), { timeout: 10_000 });
  }
}

/**
 * Activate an integration through the browser UI.
 * Skips activation if the integration is already running (e.g. personalDefault
 * integrations auto-register on gateway startup).
 */
/** The integration card's title: the name, optionally followed by " · <system>". */
export function cardTitlePattern(integrationName: string): RegExp {
  const aliases: Record<string, string[]> = { 'Email (simulation)': ['Email (simulation)', 'Email'] };
  const names = (aliases[integrationName] ?? [integrationName]).map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  return new RegExp(`^(${names.join('|')})( · .+)?$`);
}

export async function activateIntegration(page: Page, integrationName: string): Promise<void> {
  // Let the app shell settle (auth/mode resolved, initial Dashboard rendered)
  // before navigating — clicking too early races the first render and the route
  // reverts to Dashboard.
  await page.waitForLoadState('networkidle');
  await expect(page.locator('.page-title')).toBeVisible({ timeout: 10_000 });
  await page.click('.sidebar-item:has-text("Connectors")');
  await waitForPageGate(page);
  // Wait for the route + page to settle before looking for cards — otherwise we
  // race the SPA navigation and match `.card` on the Dashboard "Get Started" panel.
  await page.waitForURL('**/integrations');
  await expect(page.locator('.page-title')).toHaveText('Connectors', { timeout: 10_000 });

  // Exact title match: a substring match ("text=ERP") also hits other cards
  // whose text merely mentions the name, and then "already running" is never seen.
  // Gateway >= 0.35.1 appends the system behind the connector to the title
  // ("CRM · Test data", "ERP · Local") and renamed "Email (simulation)" to
  // "Email" — match the name alone or followed by " · <label>".
  const card = page.locator('.card', { has: page.locator('.card-title', { hasText: cardTitlePattern(integrationName) }) }).first();
  // Right after a gateway starts, the connector list is still being read from its manifests
  // (approval-outcome setup missed the CRM card at 10 s): wait for the card, with a bound that is
  // a ceiling, not a pause.
  await card.waitFor({ state: 'visible', timeout: 45_000 });
  await card.scrollIntoViewIfNeeded();

  // Wait for the card to know its state — "Running" or an Activate button —
  // instead of reading it once, before the integration status has loaded.
  const running = card.locator('text=Running');
  const activateBtn = card.locator('button:has-text("Activate")');
  await expect(running.or(activateBtn).first()).toBeVisible({ timeout: 30_000 });
  if (await running.isVisible()) return;

  await activateBtn.click();
  await card.locator('text=Running').waitFor({ state: 'visible', timeout: 60_000 });
}

/**
 * Register a new user via the SP API (HAP_TEST_DIRECT_REGISTER mode).
 * Returns the plain API key.
 */
export async function registerOnSP(page: Page, name: string): Promise<string> {
  const email = `${name.toLowerCase().replace(/\s/g, '')}-${Date.now()}@test.com`;
  void page;
  const data = await registerAccount(SP_URL, name, email).catch((e: Error) => { throw new Error(`Registration failed: ${e.message}`); });
  if (!data.apiKey) throw new Error('No API key in registration response');
  return data.apiKey;
}

/**
 * Navigate through the gate wizard and create an authorization.
 * Page must be logged into the gateway with integrations running.
 */
/**
 * Make sure the group the gateway will grant in can actually grant this profile.
 *
 * Since the 2026-09-04 hardening the Authority Server refuses a team ceremony
 * unless the caller is a configured approver for that profile, and refuses
 * outright when the team has no approver configuration at all
 * (PROFILE_NOT_ENABLED_FOR_GROUP). Personal workspaces are exempt — the sole
 * member is the authority.
 *
 * The browser suite runs sequentially against one Authority Server and shares
 * the ALICE account, so `group-journey.spec.ts` creates a team and makes it
 * Alice's active group before `journey-1` ever runs. The wizard then grants in
 * that team, and the gate refuses. That is the gate working; the fixture simply
 * had not caught up with it. This does what a team admin does before anyone
 * grants anything.
 */
export async function ensureProfileEnabledForActiveGroups(
  apiKey: string,
  profileId: string,
  userId: string,
): Promise<void> {
  const headers = { 'x-api-key': apiKey, 'Content-Type': 'application/json' };
  const gr = await fetch(`${SP_URL}/api/groups`, { headers });
  if (!gr.ok) return;
  const { groups = [] } = (await gr.json()) as {
    groups?: Array<{ id: string; isPersonal?: boolean; allowLazyEnable?: boolean }>;
  };

  for (const g of groups) {
    if (g.isPersonal || g.allowLazyEnable) continue; // exempt by design
    const res = await fetch(
      `${SP_URL}/api/groups/${g.id}/profile-config/${encodeURIComponent(profileId)}`,
      { method: 'PUT', headers, body: JSON.stringify({ approvers: [userId] }) },
    );
    // A non-admin caller cannot configure the group; that is not this helper's
    // problem to solve, and the ceremony will fail loudly if it mattered.
    if (!res.ok && res.status !== 403) {
      // eslint-disable-next-line no-console
      console.warn(`[fixtures] could not enable ${profileId} for group ${g.id}: ${res.status}`);
    }
  }
}

export async function createAuthorization(
  page: Page,
  opts: {
    profileName: string;
    bounds: Record<string, string>;
    intent: string;
    title: string;
    commitMode: 'now' | 'per-action';
  },
): Promise<void> {
  // Let the app shell settle before navigating (avoids the initial-render race).
  await page.waitForLoadState('networkidle');
  await expect(page.locator('.page-title')).toBeVisible({ timeout: 10_000 });

  // Open the mandate picker from the Mandates page (the dedicated
  // "Authorize" nav item was removed in v0.4).
  await page.click('.sidebar-item:has-text("Mandates")');
  await page.waitForURL('**/mandates**');
  await page.click('button:has-text("New mandate")');
  await page.waitForSelector('.profile-grid', { timeout: 10_000 });

  // Click "Give a mandate" on the matching profile card
  const profileCard = page.locator('.card', { has: page.locator(`text=${opts.profileName}`) }).first();
  await profileCard.locator('button:has-text("Give a mandate")').click();

  // No template picker since 2026-09-22: the wizard opens directly.

  // Wait for /mandates/new/intent (bounds step)
  await page.waitForURL(url => url.toString().includes('/mandates/new/intent'), { timeout: 10_000 });

  // Bounds step: each named limit into its own field. (This used to click the LAST stepper
  // n times, whichever limit that was, and leave the named one empty — harmless while an
  // empty required limit was signed as 0; since 2026-11-23 the form keeps Continue off then.)
  for (const [key, value] of Object.entries(opts.bounds)) {
    await page.locator(`#bounds-field-${key}`).fill(value);
  }
  await expect(page.getByTestId('required-limits-empty'), 'a required limit is still empty').toHaveCount(0);
  await page.locator('button:has-text("Next")').click();

  // Intent step — target the intent textarea specifically (the assistant draft
  // panel also renders a textarea, and `textarea` alone matches it first, so
  // the intent state never updates and "Continue to Review" stays disabled).
  await page.waitForSelector('.intent-textarea', { timeout: 5_000 });
  await page.fill('.intent-textarea', opts.intent);
  await page.locator('button:has-text("Continue to Review")').click();

  // Wait for /mandates/new/sign
  await page.waitForURL(url => url.toString().includes('/mandates/new/sign'), { timeout: 10_000 });

  // Review: choose commitment mode
  if (opts.commitMode === 'per-action') {
    await page.locator('button', { hasText: 'Review Each Action' }).click();
  } else {
    await page.locator('button', { hasText: 'Automatic' }).click();
  }

  // Fill title
  await typeTitle(page, opts.title);

  // The form makes the person choose how long; these tests take the shortest common choice.
  if (await page.getByTestId('duration-needed').isVisible().catch(() => false)) await page.locator('button', { hasText: /^24 hours$/ }).click();

  // Click the sign button ("Sign mandate" / "Sign mandate (asks first)")
  const authorizeBtns = page.locator('button', { hasText: /^Sign mandate/ });
  await authorizeBtns.last().click();

  // Success: the review page creates the mandate and redirects to the
  // Mandates list (?highlight=<hash>) — no standalone "created" screen.
  await page.waitForURL(url => url.toString().includes('/mandates'), { timeout: 15_000 });
}

// ─── SP API helpers ──────────────────────────────────────────────────────────

export async function spApiAttest(
  request: APIRequestContext,
  apiKey: string,
  data: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  // Normalize v0.3 → v0.4: map defer_commitment → commitment_mode, drop the
  // removed `path` field, and inject the caller's active-workspace group_id
  // (now required) when not supplied. v0.7: context_hash → scope_hash, and
  // profile_hash (new, required) is computed from the SAME local
  // hap-profiles bytes the spawned AS reads (localProfilesForAs in
  // startServers) when the caller doesn't supply one.
  const body: Record<string, unknown> = { ...data };
  if (body.authorization_id === undefined) {
    body.authorization_id = `authz_${randomUUID()}`;
  }
  if ('defer_commitment' in body) {
    if (body.commitment_mode === undefined) {
      body.commitment_mode = body.defer_commitment ? 'review' : 'automatic';
    }
    delete body.defer_commitment;
  }
  if (body.commitment_mode === undefined) body.commitment_mode = 'automatic';
  delete body.path;
  if ('context_hash' in body && body.scope_hash === undefined) {
    body.scope_hash = body.context_hash;
    delete body.context_hash;
  }
  if (body.group_id === undefined) {
    // The caller's ACTIVE workspace: its team if it has one, else Personal.
    // Since WS1 an account is Personal OR in one team, and while it is in a
    // team its Personal workspace is paused (403 PERSONAL_PAUSED), so the
    // active workspace is the only group a new mandate can target.
    const me = await request.get(`${SP_URL}/api/groups/me`, { headers: { 'x-api-key': apiKey } });
    const team = me.ok() ? ((await me.json()).group as { id: string } | null) : null;
    if (team) {
      body.group_id = team.id;
    } else {
      const gr = await request.get(`${SP_URL}/api/groups`, { headers: { 'x-api-key': apiKey } });
      const groups = ((await gr.json()).groups ?? []) as Array<{ id: string; allowLazyEnable?: boolean; isPersonal?: boolean }>;
      const personal = groups.find(g => g.allowLazyEnable || g.isPersonal) ?? groups[0];
      body.group_id = personal?.id;
    }
  }
  if (body.profile_hash === undefined && typeof body.profile_id === 'string') {
    body.profile_hash = profileHashFor(body.profile_id, PROFILES_DIR);
  }
  // v0.8, as a released gateway asks for it (src/helpers/hap-version.ts). An older gateway's v0.7 mandate is
  // asked for by name: supported_versions: V07_ONLY.
  if (body.supported_versions === undefined) body.supported_versions = GATEWAY_SUPPORTED_VERSIONS;
  if (body.execution_context_hash === undefined && typeof body.profile_id === 'string') {
    body.execution_context_hash = executionContextHashFor(body.profile_id, PROFILES_DIR);
  }
  const res = await request.post(`${SP_URL}/api/as/mandate`, {
    headers: { 'x-api-key': apiKey },
    data: body,
  });
  if (!res.ok()) {
    const body = await res.json().catch(() => ({}));
    throw new Error(`Attest failed: ${res.status()} ${JSON.stringify(body)}`);
  }
  const given = await res.json() as Record<string, unknown>;
  if (given.blob) assertMappedVersion(base.info().file, given.blob);
  return given;
}

/**
 * File a proposal under a v0.8 mandate as the owner's gateway would (content/0.8/protocol.md, *Proposals*, rules 2 and 5): sealed
 * to the owner and every signed approver, with a fingerprint, never in the clear. A person is a reader once their gateway has
 * published their reader key, which happens when they sign in there; until then they are listed as `unreadable`.
 */
export async function spApiPropose(
  request: APIRequestContext,
  apiKey: string,
  p: {
    mandate: Record<string, unknown>; approverIds?: string[]; profileId: string; tool: string; actionType: string;
    args: Record<string, unknown>; executionContext: Record<string, unknown>; pendingDomains?: string[];
  },
): Promise<{ id: string; status: string; proposalContentHash: string }> {
  const signed = payloadOf(p.mandate.blob);
  const readers: Array<{ did: string; publicKey: Uint8Array }> = [];
  const unreadable: string[] = [];
  for (const did of new Set([signed.mandate_owners[0].did, ...(signed.above_cap_approvers ?? [])])) {
    const res = await request.get(`${SP_URL}/api/users/${encodeURIComponent(did)}/pubkey`, { headers: { 'x-api-key': apiKey } });
    if (res.ok()) readers.push({ did, publicKey: new Uint8Array(Buffer.from((await res.json() as { pubkey: string }).pubkey, 'base64')) });
    else if (res.status() === 404) unreadable.push(did);
    else throw new Error(`reader key of ${did}: ${res.status()}`);
  }
  const sealed = await encryptProposalContent(p.args, readers, { unreadable });
  const res = await request.post(`${SP_URL}/api/proposals`, {
    headers: { 'x-api-key': apiKey },
    data: {
      authorization_id: p.mandate.authorization_id, mandateId: signed.mandate_id, boundsHash: signed.bounds_hash, profile_id: p.profileId,
      tool: p.tool, action: p.tool, actionType: p.actionType, execution_context: p.executionContext, executionContext: p.executionContext,
      content: sealed.content, proposalContentHash: sealed.proposalContentHash,
      ...(p.pendingDomains ? { pending_domains: p.pendingDomains } : {}),
      ...(p.approverIds ? { pending_approvers: p.approverIds } : {}),
    },
  });
  if (!res.ok()) throw new Error(`Propose failed: ${res.status()} ${await res.text()}`);
  const { proposal } = await res.json() as { proposal: { id: string; status: string } };
  return { ...proposal, proposalContentHash: sealed.proposalContentHash };
}

export async function spApiReceipt(
  request: APIRequestContext,
  apiKey: string,
  data: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  // v0.7: /api/as/receipt is retired (410) -- moved to /api/as/ticket. Field
  // names are unchanged (camelCase was already the wire shape; see
  // sp-client.ts's postTicket doc comment for why).
  const res = await request.post(`${SP_URL}/api/as/ticket`, {
    headers: { 'x-api-key': apiKey },
    data,
  });
  const body = await res.json().catch(() => ({}));
  return { status: res.status(), body };
}

export const test = base;
export { expect };

/**
 * Back to the Approvals list (approval card v3, UI spec §17.1): the card view's
 * "‹ Approvals N" button, or Esc. A no-op when the list is already there, on a
 * wide window (list beside the card) and on older gateways.
 */
export async function backToApprovalList(page: Page): Promise<void> {
  const back = page.getByTestId('back-to-list');
  if (await back.isVisible().catch(() => false)) await back.click({ timeout: 15_000 });
}

/**
 * The Approvals page's one "Show" menu (UI spec §17.1: For me / Others / All),
 * which replaced the Awaiting me / Awaiting others / All tabs. Falls back to the
 * tabs on older gateways. From a card it goes back to the list first (the menu
 * lives in the list header).
 */
export async function selectQueueView(page: Page, view: 'me' | 'others' | 'all'): Promise<void> {
  const menu = page.getByTestId('queue-view');
  const legacy = { me: 'Awaiting me', others: 'Awaiting others', all: 'All' }[view];
  const tab = page.locator(`.nav-tab:has-text("${legacy}")`);
  // The page shows "Loading…" until both queues answered and a lone item has opened (UI spec §17.1).
  await expect(page.locator('.av3-empty', { hasText: 'Loading…' })).toHaveCount(0, { timeout: 30_000 });
  await expect(menu.or(tab).or(page.getByTestId('back-to-list')).first()).toBeVisible({ timeout: 30_000 });
  if (!(await menu.isVisible().catch(() => false))) await backToApprovalList(page);
  if (await menu.count()) { await menu.selectOption(view); return; }
  await tab.click();
}

/**
 * Per-user gateway setting "open approvals automatically" (control plane
 * `/api/gateway-settings`). A waiting approval "for me" slides a panel over
 * whatever page the person is on; a spec that works on other pages while
 * approvals are pending turns it off first (never suite-wide: the panel opening
 * by itself is covered by approval-panel.spec.ts).
 */
export async function setOpenApprovalsAutomatically(page: Page, apiKey: string, on: boolean): Promise<void> {
  const res = await page.request.put(`${GW_URL}/api/gateway-settings`, {
    headers: { 'x-api-key': apiKey },
    data: { openApprovalsAutomatically: on },
  });
  expect(res.ok(), await res.text()).toBe(true);
}

/**
 * Show one approval in the approval PANEL and return its card.
 *
 * The panel (UI: approval panel, PR #185) holds the approvals "for me", one card
 * at a time, with Previous / Next. It opens by itself; after "Later" it is a
 * strip; the Approvals page is a list only, and a row opens the panel. This goes
 * through whichever way is available: the card is already shown → done;
 * panel open → walk Previous/Next from the first; strip → open it; otherwise a
 * list row opens it.
 */
async function showApprovalInPanel(page: Page, hasText: string | RegExp): Promise<Locator> {
  const panel = page.getByTestId('approval-panel');
  // Only an OPEN panel counts: a panel sent away (e.g. by going to another page) keeps its card in the DOM
  // while it slides out — a card found there passes a few checks and then detaches (CI 2026-11-07, AU10 A).
  const card = page.locator('[data-testid="approval-panel"][aria-hidden="false"]').getByTestId('approval-card').filter({ hasText }).first();
  const isOpen = async () => (await panel.getAttribute('aria-hidden').catch(() => 'true')) === 'false';
  // A card shows its content only once it has decrypted it ("Decrypting…" until then). Checking a
  // card's text before that made the walk step past the right card on every pass (AU10 C, "No
  // approval containing unknown@au10-bad.de"): settle each card before reading it.
  const openCards = page.locator('[data-testid="approval-panel"][aria-hidden="false"]').getByTestId('approval-card');
  const settled = () => expect(openCards.getByTestId('proposal-decrypting').filter({ hasText: 'Decrypting' })).toHaveCount(0, { timeout: 15_000 }).catch(() => {});
  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline) {
    await settled();
    if (await card.isVisible().catch(() => false)) return card;
    if (await isOpen()) {
      const prev = page.getByTestId('approval-prev');
      const next = page.getByTestId('approval-next');
      if (!(await next.count())) { await page.waitForTimeout(500); continue; } // one approval, still loading
      // Walk from the first to the last.
      for (let i = 0; i < 50 && (await prev.isEnabled().catch(() => false)); i++) await prev.click();
      for (let i = 0; i < 50; i++) {
        await settled();
        // The panel slides a card in: a single visibility check right after "next" can miss it (AU10 C,
        // "Missing Message", 2026-11-19). Give each card a moment to show before moving on.
        if (await card.waitFor({ state: 'visible', timeout: 1_500 }).then(() => true, () => false)) return card;
        if (!(await next.isEnabled().catch(() => false))) break;
        const before = await openCards.first().getAttribute('data-proposal-id').catch(() => null);
        await next.click();
        // The next card is a different proposal: wait until it is the one shown, then until it decrypted.
        await expect(openCards.first()).not.toHaveAttribute('data-proposal-id', before ?? '', { timeout: 5_000 }).catch(() => {});
      }
    } else {
      const strip = page.getByTestId('approval-strip-open');
      const row = page.getByTestId('approval-row').first().locator('.appr-item-head');
      if (await strip.isVisible().catch(() => false)) await strip.click();
      else if (await row.isVisible().catch(() => false)) await row.click();
    }
    await page.waitForTimeout(500);
  }
  throw new Error(`No approval containing ${String(hasText)} in the approval panel`);
}

/** The approval card (in the panel) whose content contains `hasText`. */
export async function openApprovalCard(page: Page, hasText: string | RegExp): Promise<Locator> {
  return showApprovalInPanel(page, hasText);
}

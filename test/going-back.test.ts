/**
 * Going back: a person runs a newer gateway, uses it, then goes back to the previous version ON THE SAME DATA FOLDER.
 * Run for every release candidate (plan item 1b): NEW = the candidate, OLD = the release people have today.
 *
 *   HAP_E2E_GOING_BACK_NEW=@suveren/gateway@0.56.0 HAP_E2E_GOING_BACK_OLD=@suveren/gateway@0.55.0 \
 *     npx vitest run test/going-back.test.ts
 *
 * Each value is anything `npm install` takes: a published version, or the tarball of a candidate that is not published
 * (`npm pack` of the built bundle). Both are installed from npm into their own temp prefix, and each start runs the
 * installed `server.js`, exactly as the login service does: it spawns the control plane and the MCP server and hands them
 * the internal secret over fd 3. Nothing is built from source on the gateway side.
 *
 * Two legs, each on its own fresh data folder (HAP_E2E_GOING_BACK_LEGS, default "old,new"):
 *   old  set up on OLD → update to NEW → use it → back to OLD   (a person who updated, like the owner's live gateway)
 *   new  set up on NEW → use it → back to OLD                  (a person who started on the new version)
 *
 * "Use it" on NEW: an approved write (a ticket, the note is written), and a second write left WAITING for approval.
 * After going back to OLD, each of these must hold:
 *   1. OLD starts on the folder NEW left behind;
 *   2. the vault opens with the unlock password, and the device key signs this computer in again;
 *   3. the mandate given earlier is still listed for the AI, and a read runs;
 *   4. the write that was waiting is approved on OLD's page: the Authority Server issues a ticket and the note is written once;
 *   5. a fresh write made on OLD is approved and runs with its own ticket;
 *   6. the data folder before and after is compared and printed (files NEW added, files OLD changed or removed).
 * Anything OLD refuses must be refused visibly (a failed check with the gateway's own output), never skipped.
 *
 * Real: the Authority Server from source (`next start`, its own Postgres database, device keys on), the gateways from npm,
 * the records connector the gateway itself installs from npm, the AS's Connect page in a real browser (email sign-in; the
 * 6-digit code is read from the AS's console mailer, as the phone suite does), the gateway's own page in a real browser for
 * approvals, the AI as an MCP client of the gateway's MCP address. The ticket count is READ from the AS database.
 *
 * Check key: on an Apple silicon Mac the gateway asks for Touch ID, so HAP_E2E_HELPER_APP must name the unlock helper's
 * DEBUG build (software backend, no prompt; `CONFIG=debug ./build-app.sh` in suveren-gateway/packages/unlock-helper/macos).
 * Elsewhere (Linux and Windows) the check key is the unlock password. Touch ID itself (the Secure Enclave, a real finger)
 * is not covered, nor Windows Hello, a phone, a team, or connectors other than records.
 *
 * In CI: the gateway repository's workflow `upgrade-going-back.yml` runs this file on Linux, Windows and macOS, with OLD the
 * release before the candidate (from npm) and NEW the candidate packed from the pull request.
 *
 * Every gateway process gets its own HOME, so nothing of the person's own install settings (~/Library/Application
 * Support/Suveren, ~/.suveren) is read or written.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync, type ChildProcess } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import pg from 'pg';
import { chromium, type Browser, type Page } from '@playwright/test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { npmLimits } from '../src/helpers/gateway-stack.js';
import { e2ePort } from '../src/helpers/ports.js';

const NEW = process.env.HAP_E2E_GOING_BACK_NEW;
const OLD = process.env.HAP_E2E_GOING_BACK_OLD;
const LEGS = (process.env.HAP_E2E_GOING_BACK_LEGS ?? 'old,new').split(',').map((s) => s.trim()).filter(Boolean) as Array<'old' | 'new'>;
const HELPER = process.env.HAP_E2E_HELPER_APP;
const TOUCH_ID_MAC = process.platform === 'darwin' && process.arch === 'arm64';

const skipReason = !NEW || !OLD
  ? 'set HAP_E2E_GOING_BACK_NEW and HAP_E2E_GOING_BACK_OLD (npm specs) to run the going-back test'
  : !process.env.SUVEREN_DB_URL
    ? 'SUVEREN_DB_URL is not set (the Authority Server needs a Postgres)'
    : TOUCH_ID_MAC && !HELPER
      ? 'on an Apple silicon Mac the gateway asks for Touch ID: set HAP_E2E_HELPER_APP to the debug unlock helper'
      : LEGS.some((l) => l !== 'old' && l !== 'new') ? `HAP_E2E_GOING_BACK_LEGS must list "old" and/or "new" (got ${LEGS.join(',')})` : '';
if (skipReason) console.error(`[going-back] SKIPPED: ${skipReason}`);
// CI sets this: a run that was meant to test going back must not pass by skipping it.
if (skipReason && process.env.HAP_E2E_GOING_BACK_REQUIRED === '1') throw new Error(`[going-back] required, but: ${skipReason}`);

// Outside every lane of the machine map and outside the ranges other suites use.
const AS_PORT = e2ePort(19970);
const AS_URL = `http://localhost:${AS_PORT}`;
const CP_PORT = e2ePort(19971);
const MCP_PORT = e2ePort(19972);
// 127.0.0.1, not localhost: the gateway starts Connect only on a loopback IPv4 request.
const GW = `http://127.0.0.1:${CP_PORT}`;
const MCP = `http://127.0.0.1:${MCP_PORT}`;
const PASSWORD = 'correct horse battery staple 42';

const pm = new ProcessManager();
const work = mkdtempSync(join(process.env.HAP_E2E_GOING_BACK_DIR ?? tmpdir(), 'hap-e2e-going-back-'));
let asLog = '';
let browser: Browser;
let db: pg.Client;
const installs: Record<'new' | 'old', { spec: string; dir: string; version: string }> = {} as never;

// ─── Installing and starting the gateway as a person's computer does ─────────────────────────────────────────

function install(which: 'new' | 'old', spec: string): void {
  const prefix = join(work, `install-${which}`);
  mkdirSync(prefix, { recursive: true });
  // On Windows npm is npm.cmd, which Node only starts through a shell (CVE-2024-27980); the arguments are ours, no quoting needed.
  execFileSync(process.platform === 'win32' ? 'npm.cmd' : 'npm', ['install', '--prefix', prefix, '--no-audit', '--no-fund', '--no-save', spec], {
    stdio: 'pipe', timeout: 300_000, env: { ...process.env, ...npmLimits() }, shell: process.platform === 'win32',
  });
  const dir = join(prefix, 'node_modules', '@suveren', 'gateway');
  const version = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')).version as string;
  installs[which] = { spec, dir, version };
  console.error(`[going-back] ${which.toUpperCase()} = ${spec} → installed ${version}`);
  // CI names the version it packed; the tarball must be that build, not something npm resolved instead.
  const expected = which === 'new' ? process.env.HAP_E2E_GOING_BACK_NEW_VERSION : process.env.HAP_E2E_GOING_BACK_OLD_VERSION;
  if (expected && version !== expected) throw new Error(`[going-back] ${which.toUpperCase()} installed ${version}, expected ${expected}`);
}

interface Running { name: string; which: 'new' | 'old'; out: string[]; proc: ChildProcess }

async function startGateway(which: 'new' | 'old', dataDir: string, home: string): Promise<Running> {
  const env: NodeJS.ProcessEnv = {};
  // Nothing of the caller's Suveren settings leaks in; the ones a person's install would have are set below.
  for (const [k, v] of Object.entries(process.env)) if (!/^(SUVEREN_|HAP_UI_DIST|NODE_EXTRA_CA_CERTS)/.test(k)) env[k] = v;
  Object.assign(env, {
    HOME: home,
    // Windows reads the home folder from USERPROFILE, not HOME, and per-user settings from APPDATA and LOCALAPPDATA (the
    // gateway passes these on to connectors, connector-env.ts). All three point into the test's own folder.
    ...(process.platform === 'win32' ? { USERPROFILE: home, APPDATA: join(home, 'AppData', 'Roaming'), LOCALAPPDATA: join(home, 'AppData', 'Local') } : {}),
    npm_config_cache: process.env.npm_config_cache ?? join(homedir(), '.npm'),
    SUVEREN_DATA_DIR: dataDir,
    SUVEREN_CP_PORT: String(CP_PORT),
    SUVEREN_MCP_PORT: String(MCP_PORT),
    SUVEREN_AS_URL: AS_URL,
    ...npmLimits(),
    ...(HELPER ? { SUVEREN_HELPER_APP: HELPER, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' } : {}),
  });
  if (process.platform === 'win32') for (const d of [env.APPDATA!, env.LOCALAPPDATA!]) mkdirSync(d, { recursive: true });
  const name = `gw-${which}-${Date.now()}`;
  const { dir } = installs[which];
  const proc = await pm.startManaged(name, process.execPath, [join(dir, 'server.js')], {
    cwd: dir, env, healthUrl: `${GW}/health`, port: CP_PORT, timeoutMs: 60_000,
  });
  const out: string[] = [];
  const keep = (c: Buffer) => { for (const l of c.toString().split('\n')) if (l.trim()) out.push(l); };
  proc.stdout?.on('data', keep);
  proc.stderr?.on('data', keep);
  await pm.waitForHealth(`${MCP}/health`, 60_000);
  // The gateway that answers is the one this step installed (where /health names its version).
  const said = (await (await fetch(`${GW}/health`)).json().catch(() => ({}))) as { version?: unknown };
  if (typeof said.version === 'string' && said.version !== installs[which].version) {
    throw new Error(`[going-back] ${which.toUpperCase()} should be ${installs[which].version}, but /health says ${said.version}`);
  }
  return { name, which, out, proc };
}

async function stopGateway(g: Running): Promise<void> {
  await pm.stopProcess(g.name, { confirmDownUrl: `${GW}/health` });
  await pm.waitForDown(`${MCP}/health`, 20_000);
}

/** Lines of the gateway's own output that say something went wrong: shown with every failed check. */
const trouble = (g: Running) => g.out.filter((l) => /error|refus|cannot|could not|unknown|invalid|failed|unsupported/i.test(l));

// ─── HTTP as the gateway page does it ───────────────────────────────────────────────────────────────────────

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
const show = (r: Res) => `${r.status} ${JSON.stringify(r.json)}`;

function sessionFrom(r: Res): Record<string, string> {
  const cookie = /suveren_page_session=([^;]+)/.exec(r.headers.get('set-cookie') ?? '')?.[1];
  expect(cookie, `no page-session cookie: ${show(r)}`).toBeTruthy();
  expect(r.json?.sessionToken, `no session token: ${show(r)}`).toBeTruthy();
  return { origin: GW, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': r.json.sessionToken };
}
const withPassword = <T extends object>(b: T): T => (HELPER ? b : { ...b, password: PASSWORD });

async function until<T>(what: string, fn: () => Promise<T | undefined | false>, ms = 60_000, every = 1_000): Promise<T> {
  const end = Date.now() + ms;
  let last: unknown;
  while (Date.now() < end) {
    try { const v = await fn(); if (v) return v as T; } catch (e) { last = e; }
    await new Promise((r) => setTimeout(r, every));
  }
  throw new Error(`timed out waiting for ${what}${last ? `: ${String(last)}` : ''}`);
}

// ─── The person's account and the computer's set-up (Connect on the Authority Server's page) ────────────────────

interface Person { name: string; email: string; apiKey: string }

async function newPerson(name: string): Promise<Person> {
  const email = `going-back-${randomBytes(4).toString('hex')}@test.local`;
  const r = await http(AS_URL, 'POST', '/api/auth/register', { body: { name, email } });
  expect([200, 201], show(r)).toContain(r.status);
  return { name, email, apiKey: r.json.apiKey as string };
}

async function connectCode(email: string): Promise<string> {
  return until(`the Connect code mailed to ${email}`, async () => {
    const at = asLog.lastIndexOf(`To: ${email}`);
    return at >= 0 ? /6-digit code[^:]*:\s*(\d{6})/.exec(asLog.slice(at))?.[1] : undefined;
  }, 30_000, 300);
}

/** Sign in with the account key, set the unlock password, set up device keys through Connect, Touch ID unlock on where there is a helper. */
async function setUpComputer(p: Person): Promise<Record<string, string>> {
  const login = await http(GW, 'POST', '/auth/login', { headers: { 'x-api-key': p.apiKey }, body: {} });
  expect(login.status, show(login)).toBe(200);
  const set = await http(GW, 'POST', '/auth/password/set', { headers: { origin: GW, 'x-api-key': p.apiKey }, body: { password: PASSWORD } });
  expect(set.status, show(set)).toBe(200);
  const h = sessionFrom(set);

  const start = await http(GW, 'POST', '/auth/device/setup/start', { headers: h, body: withPassword({ label: 'Going-back computer', checkKey: true }) });
  expect(start.status, show(start)).toBe(200);
  const setupId = start.json.setupId as string;
  const connect = await http(GW, 'POST', '/auth/device/setup/connect', { headers: h, body: { setupId } });
  expect(connect.status, show(connect)).toBe(200);

  // The Authority Server's own /connect page, in a browser that never signed in there.
  const ctx = await browser.newContext();
  const popup = await ctx.newPage();
  try {
    await popup.goto(connect.json.authorizeUrl as string);
    await popup.getByLabel('Email address').fill(p.email);
    await popup.getByRole('button', { name: 'Send the link' }).click();
    const codeField = popup.getByLabel('Code from the email');
    await codeField.waitFor({ timeout: 30_000 });
    await codeField.fill(await connectCode(p.email));
    await popup.getByRole('button', { name: 'Continue' }).click();
    await popup.getByText('Connect this computer to your account?').waitFor({ timeout: 30_000 });
    await popup.getByRole('button', { name: 'Connect', exact: true }).click();
    await popup.waitForURL((u) => u.hostname === '127.0.0.1', { timeout: 30_000 });
  } finally {
    await ctx.close();
  }
  await until('Connect is ready', async () => {
    const s = await http(GW, 'GET', `/auth/device/setup/connect/status?setupId=${encodeURIComponent(setupId)}`, { headers: h });
    if (s.json?.state === 'failed' || s.json?.state === 'expired') throw new Error(`Connect ${show(s)}`);
    return s.json?.state === 'ready';
  }, 30_000, 500);
  const fin = await http(GW, 'POST', '/auth/device/setup/finish', { headers: h, body: { setupId } });
  expect(fin.status, show(fin)).toBe(200);
  expect(fin.json.signedIn, show(fin)).toBe(true);
  if (HELPER) {
    const en = await http(GW, 'POST', '/auth/platform/enable', { headers: h, body: { password: PASSWORD } });
    expect(en.status, show(en)).toBe(200);
  }
  return h;
}

/** A Records mandate in REVIEW mode (every write waits for the person), given on the page: prepare, then sign. */
async function giveRecordsMandate(h: Record<string, string>): Promise<string> {
  const request = {
    profile: 'records', limits: { read_access: 'unlimited', write_daily_max: 10, delete_access: 'none', archive_access: 'none' }, scope: {},
    intent: 'Keep the notes of customer calls.', mode: 'review', ttlSeconds: 86_400, title: 'Notes (going back)', team: 'personal',
  };
  const prepared = await http(GW, 'POST', '/api/mandate/prepare', { headers: h, body: request });
  expect(prepared.status, show(prepared)).toBe(200);
  expect(prepared.json.blocked, show(prepared)).toBeFalsy();
  const signed = await http(GW, 'POST', '/api/mandate/sign', { headers: h, body: withPassword({ ...request, planHash: prepared.json.planHash }) });
  expect(signed.status, show(signed)).toBe(200);
  return signed.json.authorizationId as string;
}

// ─── The AI ─────────────────────────────────────────────────────────────────────────────────────────────────────

async function agent(): Promise<Client> {
  const c = new Client({ name: 'going-back-ai', version: '1.0.0' }, { capabilities: {} });
  await c.connect(new SSEClientTransport(new URL(`${MCP}/sse`)));
  return c;
}
async function callToolOnce(c: Client, name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const r = await c.callTool({ name, arguments: args }, undefined, { timeout: 120_000 });
  const content = (r.content ?? []) as Array<{ text?: string }>;
  return { text: content.map((x) => x.text ?? '').join('\n'), isError: r.isError === true };
}
/**
 * Unlocking (the page, or a start on the folder) while the vault is open makes the gateway sign in again by its device
 * key. In that moment the MCP server holds no session and tells the AI it is reconnecting, that nothing ran, and to try
 * again (control-plane session-reasons.ts `reconnecting`, mcp-server locked-notice.ts). An AI that follows that does what
 * this does: it tries again. Only that notice is retried, for at most 90 s; every other answer is returned as it came.
 */
async function callTool(c: Client, name: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  let r = await callToolOnce(c, name, args);
  for (const end = Date.now() + 90_000; r.isError && /reconnecting by itself\. Nothing ran\./.test(r.text) && Date.now() < end;) {
    await new Promise((res) => setTimeout(res, 3_000));
    r = await callToolOnce(c, name, args);
  }
  return r;
}
async function noteTitles(c: Client): Promise<string[]> {
  const r = await callTool(c, 'records__list_records', { limit: 1000 });
  expect(r.isError, `the read was refused: ${r.text}`).toBe(false);
  return [...r.text.matchAll(/"title"\s*:\s*"([^"]*)"/g)].map((m) => m[1]);
}
async function write(c: Client, title: string): Promise<string> {
  const w = await callTool(c, 'records__create_record', { title, content: `${title}.`, type: 'note' });
  expect(w.isError, w.text).toBe(false);
  const id = /Proposal ID: (\S+?)\./.exec(w.text)?.[1];
  expect(id, `the write did not wait for approval: ${w.text}`).toBeTruthy();
  return id!;
}
async function ticketsOf(authorizationId: string): Promise<number> {
  return (await db.query(`select count(*)::int as n from receipts where authorization_id = $1`, [authorizationId])).rows[0].n as number;
}

// ─── The person on the gateway page ─────────────────────────────────────────────────────────────────────────────

async function openPage(): Promise<Page> {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto(GW);
  const touch = page.getByRole('button', { name: 'Unlock with Touch ID' });
  const pw = page.locator('input[type="password"]').first();
  await touch.or(pw).first().waitFor({ state: 'visible', timeout: 30_000 });
  if (await touch.isVisible()) await touch.click();
  else { await pw.fill(PASSWORD); await pw.press('Enter'); }
  await page.locator('.page-title').first().waitFor({ state: 'visible', timeout: 60_000 });
  return page;
}

async function approveOnPage(page: Page, id: string): Promise<void> {
  const goIn = (path: string) => page.evaluate((to) => { window.history.pushState({}, '', to); window.dispatchEvent(new PopStateEvent('popstate')); }, path);
  const card = page.locator(`[data-testid="approval-card"][data-proposal-id="${id}"]`).filter({ visible: true });
  for (let k = 0; k < 20 && !(await card.isVisible({ timeout: 2_000 }).catch(() => false)); k++) {
    const next = page.getByTestId('approval-next');
    if (await next.isVisible().catch(() => false)) {
      if (await next.isEnabled().catch(() => false)) { await next.click(); continue; }
      await page.getByTestId('approval-later').click().catch(() => undefined);
    }
    await goIn('/approvals');
    await page.waitForTimeout(1_500);
    const row = page.locator(`[data-testid="approval-row"][data-proposal-id="${id}"] button`).first();
    if (!(await card.isVisible().catch(() => false)) && (await row.isVisible({ timeout: 3_000 }).catch(() => false))) await row.click({ timeout: 5_000 }).catch(() => undefined);
  }
  await card.waitFor({ state: 'visible', timeout: 30_000 });
  // Since B3 an approval on the page needs this computer's check: where the check is the unlock password the card asks for it
  // (a Touch ID computer is asked by the helper, which the debug build answers without a prompt). An older release has no field.
  // The card asks the gateway which check this computer has before it draws the field, and the button stays disabled until
  // then. A 3-second look missed the field once on a Windows runner and the button stayed disabled. So wait for the card to settle:
  // either the password field shows, or the button is enabled without one (an older release, a Touch ID computer).
  const field = card.locator('input[type="password"]');
  const approve = card.getByTestId('btn-approve');
  const settled = await until('the approval card shows its check', async () => {
    if (await field.isVisible().catch(() => false)) return 'field';
    if (await approve.isEnabled().catch(() => false)) return 'button';
    return undefined;
  }, 30_000, 250).catch(async (e) => {
    throw new Error(`${String(e)}\nThe card said: ${(await card.innerText().catch(() => '(unreadable)')).replace(/\s+/g, ' ').slice(0, 600)}`);
  });
  if (settled === 'field') await field.fill(PASSWORD);
  // click() waits until the button is visible, stable and enabled.
  await approve.click({ timeout: 30_000 });
}

async function approvedAndRan(c: Client, page: Page, id: string, title: string, authorizationId: string): Promise<void> {
  const before = await ticketsOf(authorizationId);
  expect(await noteTitles(c), 'nothing runs before the approval').not.toContain(title);
  await approveOnPage(page, id);
  await until(`"${title}" is written`, async () => (await noteTitles(c)).includes(title), 90_000, 2_000);
  await new Promise((r) => setTimeout(r, 6_000));
  expect((await noteTitles(c)).filter((t) => t === title), 'written exactly once').toHaveLength(1);
  expect(await ticketsOf(authorizationId), 'exactly one new ticket from the Authority Server').toBe(before + 1);
}

// ─── The data folder ────────────────────────────────────────────────────────────────────────────────────────────

type Snapshot = Map<string, string>;
function snapshot(dir: string): Snapshot {
  const out: Snapshot = new Map();
  (function walk(d: string) {
    for (const n of readdirSync(d)) {
      const p = join(d, n);
      const rel = relative(dir, p);
      // The connector programs npm installed: their content is npm's, not the gateway's data.
      if (n === 'node_modules' || /^integrations\/[^/]+\/(lib|package-lock\.json)/.test(rel)) { out.set(`${rel}/`, 'dir'); continue; }
      // The folder is live: the gateway writes a file as <name>.tmp and renames it, so a file can be gone by the time it is
      // looked at. Such a file is not part of the folder's state.
      if (n.endsWith('.tmp')) continue;
      let s;
      try { s = statSync(p); } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') continue; throw e; }
      if (s.isDirectory()) walk(p);
      else {
        let bytes: Buffer;
        try { bytes = readFileSync(p); } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') continue; throw e; }
        out.set(rel, createHash('sha256').update(bytes).digest('hex').slice(0, 12));
      }
    }
  })(dir);
  return out;
}
function diff(a: Snapshot, b: Snapshot): { added: string[]; removed: string[]; changed: string[] } {
  return {
    added: [...b.keys()].filter((k) => !a.has(k)).sort(),
    removed: [...a.keys()].filter((k) => !b.has(k)).sort(),
    changed: [...b.keys()].filter((k) => a.has(k) && a.get(k) !== b.get(k)).sort(),
  };
}

// ─── Suite ──────────────────────────────────────────────────────────────────────────────────────────────────────

describe.skipIf(!!skipReason)(`going back: ${NEW} → ${OLD} on the same data folder`, () => {
  beforeAll(async () => {
    install('new', NEW!);
    install('old', OLD!);
    const as = await pm.startSP(AS_PORT, {
      name: 'as-going-back',
      env: { SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DASHBOARD_ORIGIN: AS_URL, SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS: '1' },
    });
    // The console mailer prints every email; the Connect code is read from it.
    as.stdout?.on('data', (c: Buffer) => { asLog += c.toString(); });
    db = new pg.Client({ connectionString: pm.asDatabaseUrl()! });
    await db.connect();
    browser = await chromium.launch({ headless: true, args: ['--disable-blink-features=AutomationControlled'] });
  }, 600_000);

  afterAll(async () => {
    await browser?.close().catch(() => undefined);
    await db?.end().catch(() => undefined);
    await pm.killAll();
    if (process.env.HAP_E2E_GOING_BACK_KEEP !== '1') rmSync(work, { recursive: true, force: true });
    else console.error(`[going-back] kept ${work}`);
  }, 120_000);

  for (const leg of LEGS) {
    describe(`set up on ${leg.toUpperCase()}`, () => {
      const dataDir = join(work, `data-${leg}`);
      const home = join(work, `home-${leg}`);
      let gw: Running;
      let ai: Client;
      let page: Page;
      let person: Person;
      let authorizationId = '';
      let waiting = '';
      let waitingFromOld = '';
      const snaps: Record<string, Snapshot> = {};
      const fail = (what: string) => `${what}\n${gw ? `${gw.which.toUpperCase()} gateway said:\n  ${trouble(gw).slice(-25).join('\n  ')}` : ''}`;

      afterAll(async () => {
        await ai?.close().catch(() => undefined);
        await page?.context().close().catch(() => undefined);
        if (gw) await stopGateway(gw).catch(() => undefined);
      }, 60_000);

      it(`${leg.toUpperCase()} is set up: account, unlock password, device keys through Connect, a Records mandate`, async () => {
        mkdirSync(dataDir, { recursive: true });
        mkdirSync(home, { recursive: true });
        gw = await startGateway(leg, dataDir, home);
        person = await newPerson(`Going back ${leg}`);
        const h = await setUpComputer(person);
        authorizationId = await giveRecordsMandate(h);
        ai = await agent();
        await until('the Records mandate and connector are live for the AI', async () =>
          /records@/.test((await callTool(ai, 'list-authorizations', {})).text) && !(await callTool(ai, 'records__list_records', { limit: 1 })).isError, 240_000, 3_000);
        snaps.setUp = snapshot(dataDir);
      }, 600_000);

      if (leg === 'old') {
        it('on OLD, before the update: one write approved (ticket, written once), a second write left waiting', async () => {
          page = await openPage();
          const first = await write(ai, `Approved on OLD ${installs.old.version}`);
          await approvedAndRan(ai, page, first, `Approved on OLD ${installs.old.version}`, authorizationId);
          waitingFromOld = await write(ai, 'Waiting across the update');
          expect((await callTool(ai, 'check-pending-commitments', { proposal_id: waitingFromOld })).text).toMatch(/pending/i);
          await page.context().close();
        }, 300_000);

        it('the person updates to NEW: it starts on the same folder, unlocks with the password, signs in by device key', async () => {
          await ai.close().catch(() => undefined);
          await stopGateway(gw);
          gw = await startGateway('new', dataDir, home);
          const u = await http(GW, 'POST', '/auth/unlock', { headers: { origin: GW }, body: { password: PASSWORD } });
          expect(u.status, fail(show(u))).toBe(200);
          const h = sessionFrom(u);
          await until('NEW signed in by device key', async () => (await http(GW, 'GET', '/auth/device/status', { headers: h })).json?.signedIn === true, 60_000);
          ai = await agent();
          await until('the mandate is live on NEW', async () => /records@/.test((await callTool(ai, 'list-authorizations', {})).text), 120_000, 2_000);
        }, 300_000);

        it('on NEW: the note written on OLD is listed, and the write that waited across the update is approved and runs once', async () => {
          expect(await noteTitles(ai), fail('the note written on OLD is readable on NEW')).toContain(`Approved on OLD ${installs.old.version}`);
          const pending = await callTool(ai, 'check-pending-commitments', { proposal_id: waitingFromOld });
          expect(pending.text, fail(`the waiting proposal on NEW: ${pending.text}`)).toMatch(/pending/i);
          page = await openPage();
          await approvedAndRan(ai, page, waitingFromOld, 'Waiting across the update', authorizationId);
          await page.context().close();
        }, 300_000);
      }

      it('on NEW: one write approved (ticket, written once), a second write left waiting', async () => {
        expect(gw.which).toBe('new');
        page = await openPage();
        const first = await write(ai, `Approved on NEW ${installs.new.version}`);
        await approvedAndRan(ai, page, first, `Approved on NEW ${installs.new.version}`, authorizationId);
        waiting = await write(ai, 'Waiting across the downgrade');
        const pending = await callTool(ai, 'check-pending-commitments', { proposal_id: waiting });
        expect(pending.text).toMatch(/pending/i);
        await page.context().close();
        await ai.close();
        snaps.onNew = snapshot(dataDir);
      }, 300_000);

      it('back to OLD: it starts on the folder NEW left behind', async () => {
        await stopGateway(gw);
        try {
          gw = await startGateway('old', dataDir, home);
        } catch (e) {
          throw new Error(`OLD did not start on NEW's data folder: ${e instanceof Error ? e.message : String(e)}`);
        }
        const health = await http(GW, 'GET', '/health');
        expect(health.status, fail(show(health))).toBe(200);
      }, 120_000);

      it('OLD: the vault opens with the unlock password and the device key signs this computer in', async () => {
        const u = await http(GW, 'POST', '/auth/unlock', { headers: { origin: GW }, body: { password: PASSWORD } });
        expect(u.status, fail(show(u))).toBe(200);
        const h = sessionFrom(u);
        const status = await until('OLD signed in by device key', async () => {
          const s = await http(GW, 'GET', '/auth/device/status', { headers: h });
          return s.json?.signedIn === true ? s : undefined;
        }, 60_000).catch((e) => { throw new Error(fail(String(e))); });
        expect(status.json.setUp, fail(show(status))).toBe(true);
      }, 120_000);

      it('OLD: the mandate is still listed for the AI, and a read runs', async () => {
        ai = await agent();
        const listed = await until('the mandate is live on OLD', async () => {
          const r = await callTool(ai, 'list-authorizations', {});
          return /records@/.test(r.text) ? r : undefined;
        }, 120_000, 2_000).catch((e) => { throw new Error(fail(String(e))); });
        expect(listed.isError).toBe(false);
        expect(await noteTitles(ai), fail('the note written on NEW is readable on OLD')).toContain(`Approved on NEW ${installs.new.version}`);
      }, 180_000);

      it('OLD: the write that waited across the downgrade is approved on the page, gets its ticket and runs once', async () => {
        const pending = await callTool(ai, 'check-pending-commitments', { proposal_id: waiting });
        expect(pending.text, fail(`the waiting proposal on OLD: ${pending.text}`)).toMatch(/pending/i);
        page = await openPage();
        await approvedAndRan(ai, page, waiting, 'Waiting across the downgrade', authorizationId);
      }, 300_000);

      it('OLD: a fresh write made on OLD is approved and runs with its own ticket', async () => {
        const id = await write(ai, `Fresh on OLD ${installs.old.version}`);
        await approvedAndRan(ai, page, id, `Fresh on OLD ${installs.old.version}`, authorizationId);
        snaps.backOnOld = snapshot(dataDir);
      }, 300_000);

      it('the data folder: what NEW added, and what OLD did with it (printed)', () => {
        const report: Record<string, unknown> = { leg, new: installs.new, old: installs.old };
        if (snaps.setUp && leg === 'old') report.setUpOnOld_to_afterNew = diff(snaps.setUp, snaps.onNew);
        if (snaps.setUp && leg === 'new') report.setUpOnNew_to_afterNew = diff(snaps.setUp, snaps.onNew);
        report.afterNew_to_backOnOld = diff(snaps.onNew, snaps.backOnOld);
        report.filesAfterNew = [...snaps.onNew.keys()].sort();
        const text = JSON.stringify(report, null, 2);
        writeFileSync(join(work, `data-diff-${leg}.json`), text);
        console.error(`[going-back] data folder, leg "${leg}":\n${text}`);
        console.error(`[going-back] OLD gateway lines that name a problem (leg "${leg}"):\n  ${trouble(gw).join('\n  ') || '(none)'}`);
        expect(existsSync(join(dataDir, 'vault.enc.json'))).toBe(true);
      });
    });
  }
});

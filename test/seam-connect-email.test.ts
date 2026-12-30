/**
 * Seam: the Connect sign-in email → the person's browser → back to the gateway.
 *
 * The rule (doc/engineering.md, "Seams: no stand-in where we ship"): a hand-over between two programs is tested with the
 * REAL output of the REAL producer. Here the producer is the Authority Server's email; the consumer is a browser.
 * Every earlier test read the 6-digit code from the console mailer's log line and typed it into a Chromium page; none
 * opened the emailed LINK, none ran in WebKit (Safari's engine), so the two things a person actually does with the email
 * (click the button, in Safari) were never run.
 *
 * Real: the Authority Server (`next start`, production build, its own Postgres database, device keys on, suveren.ai's
 * settings plus the dashboard address of a test server), the email sent by its SMTP transport (nodemailer) and received by
 * a local SMTP receiver (src/helpers/smtp-sink.ts), the link and the code taken from the delivered HTML, the installed
 * gateway (`server.js` of an npm package, as the login service starts it), Chromium and WebKit from Playwright.
 * The only stand-in: the mail app. The test opens the link from the mail where a mail app would.
 *
 *   HAP_E2E_SEAM_GATEWAY_DIR=<installed @suveren/gateway> HAP_E2E_HELPER_APP=<debug Suveren.app> SUVEREN_DB_URL=... \
 *     npx vitest run test/seam-connect-email.test.ts
 *
 * For each engine, two ways a person opens the link:
 *   same browser   the link opens in the browser where Connect started: one "Sign in" button, then Connect.
 *   other browser  the link opens somewhere else (the mail app's default browser, a phone): the page shows a code; it is
 *                  typed where Connect started.
 * Both must end with the gateway signed in (Connect state "ready").
 *
 * Not covered: a real mail app and a real Safari.app (Playwright's WebKit is the engine, not the app; cookie storage can
 * differ), Firefox, private windows.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium, webkit, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { npmLimits } from '../src/helpers/gateway-stack.js';
import { e2ePort } from '../src/helpers/ports.js';
import { startSmtpSink, type SmtpSink } from '../src/helpers/smtp-sink.js';

const GW_DIR = process.env.HAP_E2E_SEAM_GATEWAY_DIR;
const HELPER = process.env.HAP_E2E_HELPER_APP;
const TOUCH_ID_MAC = process.platform === 'darwin' && process.arch === 'arm64';
const ENGINES = (process.env.HAP_E2E_SEAM_ENGINES ?? 'chromium,webkit').split(',').map((s) => s.trim()).filter(Boolean);

const skipReason = !GW_DIR || !existsSync(join(GW_DIR, 'server.js'))
  ? 'set HAP_E2E_SEAM_GATEWAY_DIR to an installed @suveren/gateway package (the folder with server.js)'
  : !process.env.SUVEREN_DB_URL
    ? 'SUVEREN_DB_URL is not set (the Authority Server needs a Postgres)'
    : TOUCH_ID_MAC && !HELPER
      ? 'on an Apple silicon Mac the gateway asks for Touch ID: set HAP_E2E_HELPER_APP to the debug unlock helper'
      : '';
if (skipReason) console.error(`[seam-connect-email] SKIPPED: ${skipReason}`);

const BASE = process.env.HAP_E2E_SEAM_PORT_BASE ? Number(process.env.HAP_E2E_SEAM_PORT_BASE) : e2ePort(13600);
const AS_PORT = BASE;
const SMTP_PORT = BASE + 1;
const CP_PORT = BASE + 2;
const MCP_PORT = BASE + 3;
const AS_URL = `http://localhost:${AS_PORT}`;
// 127.0.0.1, not localhost: the gateway starts Connect only on a loopback IPv4 request.
const GW = `http://127.0.0.1:${CP_PORT}`;
const PASSWORD = 'seam-connect-email-password-1';

const pm = new ProcessManager();
const work = mkdtempSync(join(tmpdir(), 'hap-e2e-seam-connect-'));
let sink: SmtpSink;
let asLog = '';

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
const withPassword = <T extends object>(b: T): T => (HELPER ? b : { ...b, password: PASSWORD });

async function until<T>(what: string, fn: () => Promise<T | undefined | false>, ms = 30_000, every = 500): Promise<T> {
  const end = Date.now() + ms;
  let last: unknown;
  while (Date.now() < end) {
    try { const v = await fn(); if (v) return v as T; } catch (e) { last = e; }
    await new Promise((r) => setTimeout(r, every));
  }
  throw new Error(`timed out waiting for ${what}${last ? `: ${String(last)}` : ''}`);
}

async function startGateway(tag: string): Promise<{ name: string; out: string[] }> {
  const dataDir = join(work, `data-${tag}`);
  const home = join(work, `home-${tag}`);
  mkdirSync(home, { recursive: true });
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) if (!/^(SUVEREN_|HAP_UI_DIST|NODE_EXTRA_CA_CERTS)/.test(k)) env[k] = v;
  Object.assign(env, {
    HOME: home,
    npm_config_cache: process.env.npm_config_cache ?? join(homedir(), '.npm'),
    SUVEREN_DATA_DIR: dataDir,
    SUVEREN_CP_PORT: String(CP_PORT),
    SUVEREN_MCP_PORT: String(MCP_PORT),
    SUVEREN_AS_URL: AS_URL,
    ...npmLimits(),
    ...(HELPER ? { SUVEREN_HELPER_APP: HELPER, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' } : {}),
  });
  const name = `gw-seam-${tag}`;
  const proc = await pm.startManaged(name, process.execPath, [join(GW_DIR!, 'server.js')], {
    cwd: GW_DIR!, env, healthUrl: `${GW}/health`, port: CP_PORT, timeoutMs: 60_000,
  });
  const out: string[] = [];
  const keep = (c: Buffer) => { for (const l of c.toString().split('\n')) if (l.trim()) out.push(l); };
  proc.stdout?.on('data', keep);
  proc.stderr?.on('data', keep);
  await pm.waitForHealth(`http://127.0.0.1:${MCP_PORT}/health`, 60_000);
  return { name, out };
}

async function stopGateway(name: string): Promise<void> {
  await pm.stopProcess(name, { confirmDownUrl: `${GW}/health` });
  await pm.waitForDown(`http://127.0.0.1:${MCP_PORT}/health`, 20_000);
}

/** A new account, a gateway signed in with its key and an unlock password, and Connect started: the AS page's address. */
async function startConnect(): Promise<{ email: string; h: Record<string, string>; setupId: string; authorizeUrl: string }> {
  const email = `seam-${randomBytes(4).toString('hex')}@test.local`;
  const reg = await http(AS_URL, 'POST', '/api/auth/register', { body: { name: 'Seam Person', email } });
  expect([200, 201], show(reg)).toContain(reg.status);
  const apiKey = reg.json.apiKey as string;
  const login = await http(GW, 'POST', '/auth/login', { headers: { 'x-api-key': apiKey }, body: {} });
  expect(login.status, show(login)).toBe(200);
  const set = await http(GW, 'POST', '/auth/password/set', { headers: { origin: GW, 'x-api-key': apiKey }, body: { password: PASSWORD } });
  expect(set.status, show(set)).toBe(200);
  const cookie = /suveren_page_session=([^;]+)/.exec(set.headers.get('set-cookie') ?? '')?.[1];
  expect(cookie && set.json?.sessionToken, show(set)).toBeTruthy();
  const h = { origin: GW, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': set.json.sessionToken as string };
  const start = await http(GW, 'POST', '/auth/device/setup/start', { headers: h, body: withPassword({ label: 'Seam computer', checkKey: true }) });
  expect(start.status, show(start)).toBe(200);
  const setupId = start.json.setupId as string;
  // What the page's Connect button passes to window.open (StartScreens.tsx / SetupScreens.tsx): this answer's authorizeUrl.
  const connect = await http(GW, 'POST', '/auth/device/setup/connect', { headers: h, body: { setupId } });
  expect(connect.status, show(connect)).toBe(200);
  return { email, h, setupId, authorizeUrl: connect.json.authorizeUrl as string };
}

/** The button's link and the code, from the HTML part of the mail as delivered. */
function fromMail(html: string): { link: string; code: string } {
  const link = /<a\s[^>]*href="([^"]+)"[^>]*>\s*Sign in to connect\s*<\/a>/i.exec(html)?.[1]?.replace(/&amp;/g, '&');
  const code = /letter-spacing[^>]*>\s*(\d{6})\s*</.exec(html)?.[1];
  if (!link || !code) throw new Error(`the mail has no sign-in button or no code:\n${html.slice(0, 2000)}`);
  return { link, code };
}

async function waitReady(h: Record<string, string>, setupId: string): Promise<void> {
  await until('Connect is ready', async () => {
    const s = await http(GW, 'GET', `/auth/device/setup/connect/status?setupId=${encodeURIComponent(setupId)}`, { headers: h });
    if (s.json?.state === 'failed' || s.json?.state === 'expired') throw new Error(`Connect ${show(s)}`);
    return s.json?.state === 'ready';
  }, 30_000);
}

/** What the page shows right now, for a failed step. */
async function pageText(p: Page): Promise<string> {
  return (await p.locator('body').innerText().catch(() => '(page gone)')).replace(/\s+/g, ' ').slice(0, 600);
}

/**
 * Two ways an Authority Server on plain http://localhost is configured:
 *   test-server   suveren.ai's settings plus the dashboard address of a test server (SUVEREN_DASHBOARD_ORIGIN), as the
 *                 e2e suites, Rehearsal and the walkthrough kits run it. In production mode the Connect cookies are
 *                 Secure here (connect-signin.ts cookieAttrs): WebKit does not keep a Secure cookie from plain http, so
 *                 this server works in Chromium only. No person gets this combination (suveren.ai is HTTPS); Chromium only.
 *   self-hosted   the address a company's server is given (SUVEREN_PUBLIC_URL), here http://localhost, which validateConfig
 *                 allows for localhost. The configured address decides HTTPS (connect.ts isSecureRequest): both engines.
 */
const VARIANTS = [
  { name: 'test-server', engines: ['chromium'], env: { SUVEREN_DASHBOARD_ORIGIN: AS_URL, SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS: '1' } },
  { name: 'self-hosted address', engines: ['chromium', 'webkit'], env: { SUVEREN_PUBLIC_URL: AS_URL } },
] as const;

describe.skipIf(!!skipReason)('seam: the Connect email, opened in a real browser', () => {
  beforeAll(async () => { sink = await startSmtpSink(SMTP_PORT); }, 30_000);

  afterAll(async () => {
    await pm.killAll();
    await sink?.close();
    if (process.env.HAP_E2E_SEAM_KEEP !== '1') rmSync(work, { recursive: true, force: true });
    else console.error(`[seam-connect-email] kept ${work}`);
  }, 120_000);

  for (const variant of VARIANTS) describe(variant.name, () => {
  const asName = `as-seam-${variant.name.replace(/\W+/g, '-')}`;
  beforeAll(async () => {
    const as = await pm.startSP(AS_PORT, {
      name: asName,
      env: {
        SUVEREN_DEVICE_KEYS: 'on',
        EMAIL_TRANSPORT: 'smtp',
        SMTP_URL: `smtp://127.0.0.1:${SMTP_PORT}`,
        EMAIL_FROM: 'Suveren <no-reply@test.local>',
        ...variant.env,
      },
    });
    as.stdout?.on('data', (c: Buffer) => { asLog += c.toString(); });
    as.stderr?.on('data', (c: Buffer) => { asLog += c.toString(); });
  }, 300_000);
  afterAll(async () => { await pm.stopProcess(asName, { confirmDownUrl: `${AS_URL}/api/health` }).catch(() => undefined); }, 60_000);

  for (const engine of ENGINES.filter((e) => (variant.engines as readonly string[]).includes(e))) {
    describe(engine, () => {
      let browser: Browser;
      beforeAll(async () => { browser = await (engine === 'webkit' ? webkit : chromium).launch({ headless: true }); }, 60_000);
      afterAll(async () => { await browser?.close().catch(() => undefined); });

      for (const where of ['same browser', 'other browser'] as const) {
        it(`${where}: the emailed link signs the gateway in`, async () => {
          const tag = `${variant.name.replace(/\W+/g, '-')}-${engine}-${where.replace(' ', '-')}`;
          const gw = await startGateway(tag);
          const contexts: BrowserContext[] = [];
          try {
            const c = await startConnect();
            const ctx = await browser.newContext();
            contexts.push(ctx);
            const page = await ctx.newPage();
            if (process.env.HAP_E2E_SEAM_DEBUG === '1') {
              page.on('response', async (r) => {
                if (r.url().includes('/api/connect/')) console.error(`[seam-debug] ${r.request().method()} ${new URL(r.url()).pathname} ${r.status()} set-cookie=${(await r.headerValue('set-cookie').catch(() => null)) ?? '-'} body=${(await r.text().catch(() => '')).slice(0, 200)}`);
              });
            }
            await page.goto(c.authorizeUrl);
            await page.getByLabel('Email address').fill(c.email);
            await page.getByRole('button', { name: 'Send the link' }).click();
            await page.getByLabel('Code from the email').waitFor({ timeout: 30_000 }).catch(async () => {
              throw new Error(`after "Send the link" no code field: ${await pageText(page)}`);
            });

            const mail = await sink.waitFor(c.email, /connect a computer/i);
            const { link, code } = fromMail(mail.html);
            // The link goes to THIS Authority Server (the one Connect started on), not to suveren.ai.
            expect(new URL(link).origin, `the mail's link: ${link}`).toBe(new URL(AS_URL).origin);

            if (where === 'same browser') {
              const linkPage = await ctx.newPage();
              await linkPage.goto(link);
              const signIn = linkPage.getByRole('button', { name: 'Sign in', exact: true });
              await signIn.waitFor({ timeout: 15_000 }).catch(async () => {
                throw new Error(`the link in the browser where Connect started shows no "Sign in" button: ${await pageText(linkPage)}`);
              });
              await signIn.click();
              const ask = linkPage.getByText('Connect this computer to your account?');
              await ask.waitFor({ timeout: 15_000 }).catch(async () => {
                throw new Error(`after "Sign in" no Connect question: ${await pageText(linkPage)}`);
              });
              await linkPage.getByRole('button', { name: 'Connect', exact: true }).click();
              await linkPage.waitForURL((u) => u.hostname === '127.0.0.1', { timeout: 30_000 }).catch(async () => {
                throw new Error(`Connect did not go back to the gateway: ${linkPage.url()} ${await pageText(linkPage)}`);
              });
            } else {
              const other = await browser.newContext();
              contexts.push(other);
              const linkPage = await other.newPage();
              await linkPage.goto(link);
              await linkPage.getByText('Type this code on your computer').waitFor({ timeout: 15_000 }).catch(async () => {
                throw new Error(`the link in another browser shows no code: ${await pageText(linkPage)}`);
              });
              const shown = (await linkPage.locator('p.code').innerText()).trim();
              expect(shown, 'the code the link page shows is the one in the mail').toBe(code);
              await page.getByLabel('Code from the email').fill(shown);
              await page.getByRole('button', { name: 'Continue' }).click();
              await page.getByText('Connect this computer to your account?').waitFor({ timeout: 15_000 }).catch(async () => {
                throw new Error(`after the code no Connect question: ${await pageText(page)}`);
              });
              await page.getByRole('button', { name: 'Connect', exact: true }).click();
              await page.waitForURL((u) => u.hostname === '127.0.0.1', { timeout: 30_000 }).catch(async () => {
                throw new Error(`Connect did not go back to the gateway: ${page.url()} ${await pageText(page)}`);
              });
            }
            await waitReady(c.h, c.setupId);
          } finally {
            for (const x of contexts) await x.close().catch(() => undefined);
            await stopGateway(gw.name);
          }
        }, 180_000);
      }
    });
  }
  });
});

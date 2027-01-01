/**
 * The owner's release walkthrough as a test (playwright.walkthrough.config.ts): what the specs in e2e/walkthrough/ share.
 *
 * The global setup (e2e/walkthrough/global-setup.ts) installs the RELEASED previous gateway from npm into a prefix of its own,
 * starts a real Authority Server and two people's gateways with the installed CLI, and writes everything the specs need into
 * one state file. The specs read that file; every browser a person uses is a Chromium profile kept on disk, so what a gateway
 * remembers about a browser holds from one test to the next (as the owner's default browser does), and a failed test does
 * not lose the state of the walk.
 */
import { execFile, execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { chromium, expect, test, type BrowserContext, type Page } from '@playwright/test';
import { npmLimits } from './gateway-stack';

const run = promisify(execFile);

export type Who = 'anna' | 'ben';

export interface WalkPerson {
  name: string;
  email: string;
  userId: string;
  apiKey: string;
  password: string;
  dataDir: string;
  home: string;
  cp: number;
  mcp: number;
  /** The person's default browser: a Chromium profile on disk. */
  browserDir: string;
  /** The Touch ID windows' texts this person's helper built (the debug helper behind a logging wrapper). */
  windowLog: string;
  helperApp?: string;
}

export interface WalkState {
  work: string;
  prefix: string;
  previousVersion: string;
  previousTgz: string;
  candidateVersion: string;
  candidateTgz: string;
  asUrl: string;
  /** The Authority Server's throwaway database (the second-device seam writes into it). */
  dbUrl: string;
  mailDir: string;
  teamId: string;
  teamName: string;
  profiles: { sales: string[]; delegation: string };
  oldMandate: { authorizationId: string; title: string; intent: string };
  people: Record<Who, WalkPerson>;
  /** The release helper's own gateway (e2e/walkthrough/release-helper.spec.ts). */
  releaseHelper: { cp: number; mcp: number; dataDir: string; home: string };
}

export const STATE_ENV = 'HAP_E2E_WALK_STATE';

export function walkState(): WalkState {
  const f = process.env[STATE_ENV];
  if (!f || !existsSync(f)) throw new Error('the walkthrough needs its global setup (playwright.walkthrough.config.ts)');
  return JSON.parse(readFileSync(f, 'utf8')) as WalkState;
}

export const urlOf = (p: WalkPerson): string => `http://localhost:${p.cp}`;

/**
 * The environment the person's terminal has: nothing of this run's own SUVEREN_* settings, a HOME of its own (so neither the
 * per-user settings file nor a login service of this computer's own gateway is ever seen: `restart` acts on the login service
 * only when it runs this data folder), the prefix's bin first on PATH.
 */
export function personEnv(s: WalkState, p: { dataDir: string; home: string; cp: number; mcp: number }, extra: Record<string, string> = {}, helperApp?: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) if (!/^(SUVEREN_|HAP_UI_DIST|NODE_EXTRA_CA_CERTS|NODE_OPTIONS|NODE_ENV)/.test(k)) env[k] = v;
  Object.assign(env, {
    HOME: p.home,
    PATH: `${join(s.prefix, 'bin')}:${process.env.PATH ?? ''}`,
    npm_config_cache: process.env.npm_config_cache ?? join(homedir(), '.npm'),
    SUVEREN_DATA_DIR: p.dataDir,
    SUVEREN_CP_PORT: String(p.cp),
    SUVEREN_MCP_PORT: String(p.mcp),
    SUVEREN_AS_URL: s.asUrl,
    SUVEREN_DEVICE_KEYS: 'on',
    SUVEREN_INSTALL_SETTINGS_FILE: join(p.home, 'install-settings.json'),
    SUVEREN_POLICY_FILE: join(p.home, 'no-policy.json'),
    ...npmLimits(),
    ...(helperApp ? { SUVEREN_HELPER_APP: helperApp, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' } : {}),
    ...extra,
  });
  return env;
}

export const gatewayBin = (s: WalkState): string => join(s.prefix, 'bin', 'suveren-gateway');
export const installedPackage = (s: WalkState): string => join(s.prefix, 'lib', 'node_modules', '@suveren', 'gateway');
export const installedVersion = (s: WalkState): string =>
  (JSON.parse(readFileSync(join(installedPackage(s), 'package.json'), 'utf8')) as { version: string }).version;

/** `suveren-gateway <args>` as the person types it. Returns what it printed. */
export async function cli(s: WalkState, p: WalkPerson | WalkState['releaseHelper'], args: string[], extra: Record<string, string> = {}, timeout = 120_000): Promise<string> {
  const helper = 'helperApp' in p ? p.helperApp : undefined;
  try {
    const r = await run(gatewayBin(s), args, { env: personEnv(s, p, extra, helper), timeout, maxBuffer: 4 << 20 });
    return `${r.stdout}${r.stderr}`;
  } catch (e) {
    const x = e as { stdout?: string; stderr?: string; message: string };
    throw new Error(`suveren-gateway ${args.join(' ')} failed: ${x.message}\n${x.stdout ?? ''}${x.stderr ?? ''}`);
  }
}

export async function health(port: number): Promise<{ version?: string; vaultUnlocked?: boolean } | null> {
  try {
    const r = await fetch(`http://127.0.0.1:${port}/health`, { signal: AbortSignal.timeout(2_000) });
    return r.ok ? ((await r.json()) as { version?: string; vaultUnlocked?: boolean }) : null;
  } catch { return null; }
}

export async function until<T>(what: string, fn: () => Promise<T | undefined | null | false>, ms = 30_000, every = 500): Promise<T> {
  const end = Date.now() + ms;
  let last: unknown;
  while (Date.now() < end) {
    try { const v = await fn(); if (v) return v as T; } catch (e) { last = e; }
    await new Promise((r) => setTimeout(r, every));
  }
  throw new Error(`timed out waiting for ${what}${last ? `: ${String(last)}` : ''}`);
}

// ─── Email (the Authority Server's SMTP transport, received by the global setup's sink) ──────────────────────────────────

interface MailFile { to: string; subject: string; html: string; text: string; at: number }
export function mailCount(s: WalkState): number { return readdirSync(s.mailDir).length; }
export async function mailAfter(s: WalkState, count: number, to: string, subject: RegExp, ms = 30_000): Promise<MailFile> {
  return until(`an email to ${to} matching ${subject}`, async () => {
    const files = readdirSync(s.mailDir).sort().slice(count);
    for (const f of files.reverse()) {
      const m = JSON.parse(readFileSync(join(s.mailDir, f), 'utf8')) as MailFile;
      if (m.to.toLowerCase().includes(to.toLowerCase()) && subject.test(m.subject)) return m;
    }
    return undefined;
  }, ms);
}
/** The 6-digit code as the delivered HTML shows it (test/seam-connect-email.test.ts). */
export function codeFromMail(html: string): string {
  const code = /letter-spacing[^>]*>\s*(\d{6})\s*</.exec(html)?.[1];
  if (!code) throw new Error(`the mail has no 6-digit code:\n${html.slice(0, 1500)}`);
  return code;
}

// ─── Browsers ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

const LAUNCH = { headless: true, viewport: { width: 1280, height: 1000 }, args: ['--disable-blink-features=AutomationControlled'] };

/** The person's own browser, with what it kept from earlier steps. */
export async function browserOf(p: WalkPerson): Promise<{ ctx: BrowserContext; page: Page }> {
  mkdirSync(p.browserDir, { recursive: true });
  const ctx = await chromium.launchPersistentContext(p.browserDir, LAUNCH);
  return { ctx, page: ctx.pages()[0] ?? (await ctx.newPage()) };
}
/** A private window: a browser that keeps nothing. */
export async function privateWindow(): Promise<{ close: () => Promise<void>; page: Page }> {
  const b = await chromium.launch({ headless: true, args: LAUNCH.args });
  const ctx = await b.newContext({ viewport: LAUNCH.viewport });
  return { page: await ctx.newPage(), close: () => b.close() };
}
export const TOUCH_UNLOCK = 'Unlock with Touch ID';
export const pageText = async (p: Page): Promise<string> => (await p.locator('body').innerText().catch(() => '')).replace(/\s+/g, ' ');
/** In-app navigation as the menu does it (no reload, the vault stays open). */
export const go = (p: Page, path: string): Promise<void> =>
  p.evaluate((to) => { window.history.pushState({}, '', to); window.dispatchEvent(new PopStateEvent('popstate')); }, path);
export async function unlockWithPassword(page: Page, p: WalkPerson): Promise<void> {
  await page.locator('#unlock-password').fill(p.password, { timeout: 30_000 });
  await page.locator('#unlock-password').press('Enter');
  await expect(page.locator('.page-title').first()).toBeVisible({ timeout: 60_000 });
}
/** Open the person's page in their browser: Touch ID where it is offered, else the password. */
export async function openUnlocked(page: Page, p: WalkPerson): Promise<void> {
  await page.goto(urlOf(p));
  await expect(page.locator('#unlock-password')).toBeVisible({ timeout: 30_000 });
  const touch = page.getByRole('button', { name: TOUCH_UNLOCK });
  if (await touch.isVisible().catch(() => false)) {
    await touch.click();
    await expect(page.locator('.page-title').first()).toBeVisible({ timeout: 60_000 });
  } else {
    await unlockWithPassword(page, p);
  }
}

// ─── Touch ID windows (the debug helper behind the logging wrapper) ──────────────────────────────────────────────────────

export function windowTexts(p: WalkPerson): string[] {
  if (!existsSync(p.windowLog)) return [];
  return readFileSync(p.windowLog, 'utf8').split('\n').map((l) => /window text: (.*)$/.exec(l)?.[1]).filter((x): x is string => !!x);
}
export function helperOps(p: WalkPerson): string[] {
  if (!existsSync(p.windowLog)) return [];
  return readFileSync(p.windowLog, 'utf8').split('\n').map((l) => /\bop (\S+)$/.exec(l)?.[1]).filter((x): x is string => !!x);
}

/**
 * The debug helper (software keys, no finger) behind a wrapper that logs each request's op and, for a signature, the window
 * text the helper built from the object: the text the Touch ID window shows the person. Plus the list of file hashes the
 * gateway checks before it starts a helper named by SUVEREN_HELPER_APP. A test seam only; never in a package.
 */
export function wrapDebugHelper(debugApp: string, outDir: string, log: string): string {
  mkdirSync(outDir, { recursive: true });
  const app = join(outDir, 'Suveren.app');
  execFileSync('rm', ['-rf', app]);
  execFileSync('cp', ['-R', debugApp, app]);
  const macos = join(app, 'Contents', 'MacOS');
  execFileSync('mv', [join(macos, 'suveren-unlock-helper'), join(macos, 'suveren-unlock-helper.real')]);
  writeFileSync(join(macos, 'suveren-unlock-helper'), `#!/usr/bin/python3 -I
# Walkthrough test wrapper (NOT shipped): relays the gateway's JSON lines to the DEBUG helper and logs each request's op and the
# window text ("reason") the helper returns for a signature.
import json, subprocess, sys, threading, time
LOG = ${JSON.stringify(log)}
real = subprocess.Popen([${JSON.stringify(join(macos, 'suveren-unlock-helper.real'))}] + sys.argv[1:], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
def log(s):
    with open(LOG, "a") as f: f.write(time.strftime("%H:%M:%S ") + s + "\\n")
def find(o, k):
    if isinstance(o, dict):
        if k in o: return o[k]
        for v in o.values():
            r = find(v, k)
            if r is not None: return r
    return None
def pump():
    for l in real.stdout:
        try:
            r = find(json.loads(l), "reason")
            if r is not None: log("window text: " + r)
        except Exception: pass
        sys.stdout.write(l); sys.stdout.flush()
t = threading.Thread(target=pump); t.start()
for line in sys.stdin:
    try: log("op " + str(json.loads(line).get("op")))
    except Exception: pass
    real.stdin.write(line); real.stdin.flush()
real.stdin.close(); t.join()
`, { mode: 0o755 });
  const files: Record<string, string> = {};
  const walk = (d: string) => {
    for (const n of readdirSync(d).sort()) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else files[p.slice(app.length + 1)] = createHash('sha256').update(readFileSync(p)).digest('hex');
    }
  };
  walk(app);
  writeFileSync(join(outDir, 'helper-manifest.json'), JSON.stringify({ v: 1, files }, null, 2));
  return app;
}

// ─── The AI (an MCP client of the person's gateway) ──────────────────────────────────────────────────────────────────────

export async function withAi<T>(p: { mcp: number }, fn: (call: (name: string, args?: Record<string, unknown>) => Promise<{ text: string; isError: boolean }>) => Promise<T>): Promise<T> {
  const c = new Client({ name: 'walkthrough-ai', version: '1.0.0' }, { capabilities: {} });
  await c.connect(new SSEClientTransport(new URL(`http://localhost:${p.mcp}/sse`)));
  try {
    return await fn(async (name, args = {}) => {
      const r = await c.callTool({ name, arguments: args }, undefined, { timeout: 180_000 });
      const content = (r.content ?? []) as Array<{ type: string; text?: string }>;
      return { text: content.map((x) => x.text ?? '').join('\n'), isError: r.isError === true };
    });
  } finally { await c.close().catch(() => undefined); }
}

// ─── "What you sign is what applies" ─────────────────────────────────────────────────────────────────────────────────────

export interface Shown {
  /** label → value as the sign page's summary line shows them (bounds and scope), e.g. "Max value per quote or order" → "€500". */
  summary: Record<string, string>;
  /** The duration the page shows, in days (from "365 days (until …)" or the summary's last item). */
  days: number;
  /** The mode the person chose on the page: 'review' | 'automatic'. */
  mode: 'review' | 'automatic';
  /** Whether the page said the team's approvers review above a cap ("1 of these people must approve first"). */
  teamCap: boolean;
  body: string;
}

/** Read what the sign page shows right before the give button is pressed. */
export async function readSignPage(page: Page, mode: Shown['mode']): Promise<Shown> {
  await expect(page.getByText('Checking with the team settings', { exact: false }), 'the page has its team settings').toHaveCount(0, { timeout: 30_000 });
  const line = (await page.getByTestId('mandate-summary').innerText()).trim();
  const parts = line.split(' · ').map((x) => x.trim());
  const summary: Record<string, string> = {};
  let days = NaN;
  for (const part of parts) {
    const kv = /^(.+?):\s*(.+)$/.exec(part);
    if (kv) summary[kv[1]] = kv[2];
    else { const d = /^(\d+)\s+days?$/.exec(part); const h = /^(\d+)\s+hours?$/.exec(part); if (d) days = Number(d[1]); else if (h) days = Number(h[1]) / 24; }
  }
  expect(Object.keys(summary).length, `the sign page's summary line was read: "${line}"`).toBeGreaterThan(2);
  // The mode the page has selected (the chosen button has the 2px border), not only the one the test clicked.
  const selected: string[] = [];
  for (const [m, title] of [['review', 'Review Each Action'], ['automatic', 'Automatic']] as const) {
    const b = page.getByRole('button', { name: new RegExp(`^${title}`) }).first();
    if ((await b.count()) && (await b.evaluate((el) => getComputedStyle(el).borderTopWidth)) === '2px') selected.push(m);
  }
  expect(selected, `the sign page has "${mode}" selected`).toEqual([mode]);
  const body = await pageText(page);
  const until = /(\d+) days \(until /.exec(body);
  if (until) days = Number(until[1]);
  return { summary, days, mode, teamCap: /must approve first/.test(body), body };
}

const norm = (v: string): string => v.replace(/[€$£%\s,]/g, '').replace(/^CHF/, '').toLowerCase();

interface ProfileField { displayName?: string }
interface ProfileJson { boundsSchema: { fields: Record<string, ProfileField> }; scopeSchema?: { fields: Record<string, ProfileField> } }

/**
 * The mandate as the AI is told it (list-authorizations for one area) against what the sign page showed. Bounds and scope by
 * the profile's display names, the mode by the protocol's rule (an automatic give in a team with a cap is signed
 * review_above_cap, Group roles rule 7), the duration in minutes.
 */
export function assertSignedIsShown(shown: Shown, aiText: string, profile: ProfileJson, label: string): void {
  const head = aiText.split('\n').findIndex((l) => /min remaining/.test(l));
  expect(head, `${label}: the AI lists the mandate with its minutes remaining:\n${aiText.slice(0, 2000)}`).toBeGreaterThanOrEqual(0);
  const block = aiText.split('\n').slice(head, head + 40).join('\n');
  const minutes = Number(/(\d+) min remaining/.exec(block)![1]);
  expect(Math.abs(minutes - shown.days * 1440), `${label}: the page showed ${shown.days} days, the AI sees ${minutes} min`).toBeLessThanOrEqual(30);
  const bounds: Record<string, string> = {};
  for (const kv of (/Bounds: (.*)/.exec(block)?.[1] ?? '').split(', ')) { const m = /^(\w+): (.*)$/.exec(kv.trim()); if (m) bounds[m[1]] = m[2]; }
  expect(Object.keys(bounds).length, `${label}: the AI sees the bounds:\n${block}`).toBeGreaterThan(0);
  const fields = { ...profile.boundsSchema.fields, ...(profile.scopeSchema?.fields ?? {}) };
  const byLabel = new Map(Object.entries(fields).filter(([, f]) => f.displayName).map(([k, f]) => [f.displayName!, k]));
  for (const [lbl, value] of Object.entries(shown.summary)) {
    const key = byLabel.get(lbl);
    expect(key, `${label}: the page shows "${lbl}", a field of the profile`).toBeTruthy();
    if (profile.scopeSchema?.fields[key!]) {
      expect(block, `${label}: scope ${key} the page showed as "${value}"`).toMatch(new RegExp(`${key}[^\\n]*${value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`, 'i'));
      continue;
    }
    expect(norm(bounds[key!] ?? '(missing)'), `${label}: ${key} — page "${value}", AI "${bounds[key!]}"`).toBe(norm(value));
  }
  const hidden: string[] = [];
  // Every bound the AI is held to was on the page, with the same value (the summary may leave out a hidden 0; the limits block shows it).
  for (const [key, v] of Object.entries(bounds)) {
    const dn = fields[key]?.displayName;
    if (!dn || Object.prototype.hasOwnProperty.call(shown.summary, dn)) continue;
    if (!shown.body.includes(dn) && norm(v) === '0') {
      // A limit the page hides (gateway: production hides the simulation-only limits) may only be signed at 0: it can take
      // nothing away from what the page showed and adds no authority.
      hidden.push(`${key}: ${v}`);
      continue;
    }
    expect(shown.body, `${label}: ${key} = ${v} is held against the AI; the page shows it`).toMatch(new RegExp(`${dn.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} [€$£]?${String(v).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}%?(?![\\d.,])`));
  }
  if (hidden.length) test.info().annotations.push({ type: `${label}: signed at 0, not shown`, description: hidden.join(', ') });
  // The AI is told the mode the gateway routes on (review: each action waits; automatic: runs within the bounds) and, under a
  // signed team cap (an automatic give in a team with a cap is signed review_above_cap, Group roles rule 7), that above the
  // cap an approval is needed.
  const aiMode = /Mode: (\w+)/.exec(block)?.[1];
  expect(aiMode, `${label}: the page chose ${shown.mode}; the AI is told:\n${block}`).toBe(shown.mode);
  if (shown.mode === 'automatic') {
    expect(/Above team cap/.test(block), `${label}: the page ${shown.teamCap ? 'named' : 'named no'} approvers above a team cap; the AI is told:\n${block}`).toBe(shown.teamCap);
  }
}

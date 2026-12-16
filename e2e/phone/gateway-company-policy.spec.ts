/**
 * Two things a company's IT sets for the gateway that a person sees on the gateway page (gateway #301), through a real browser
 * against the real stack: a real policy file (the test switch SUVEREN_POLICY_FILE, the same format as the registry / /etc policy),
 * the real control plane and MCP server, the Authority Server of the phone suite.
 *
 *   1. policy `AppOrigin`: the address the gateway holds for the phone app is IT's, and it wins over the environment's
 *      SUVEREN_APP_ORIGIN (which the same gateway also has, set to another address). The API the page reads answers IT's address,
 *      the gateway says the setting is locked by IT, and "Add a phone" names that address on the pairing page.
 *      The page part needs a computer with a check key (the password check key on a computer without Touch ID, as
 *      password-check.spec.ts): on an Apple silicon Mac it is skipped there, and runs on the Linux CI.
 *   2. a certificate the gateway does not trust: Connect on a new gateway whose Authority Server answers with a certificate
 *      from an authority nobody trusts shows the "does not trust its certificate" message, naming the server, and nothing is
 *      started or kept. (A company CA trusted through policy `CaFile` is in test/company-ca-policy.test.ts.)
 *
 * The sentences are the maintainer's: they are matched loosely ("does not trust its certificate"); the address is exact.
 * Not covered: the same message on an unlock after a restart (the sign-in path shares the code that decides it, and the Connect
 * case shows it end to end).
 */
import { test, expect } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { createServer, type Server } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type pg from 'pg';
import { ProcessManager } from '../../src/helpers/process-manager';
import { GW_DIR, newSecret, startControlPlane, startMcpServer, type StackOptions } from '../../src/helpers/gateway-stack';
import { e2ePort } from '../../src/helpers/ports';
import { connectDb, enrolmentCode, newPerson, stackFromEnv, type PhoneStack } from '../../src/helpers/phone-app';
import { confirmOnAs, newAccount } from './connect-flow';

const unavailable = process.env.HAP_E2E_PHONE_UNAVAILABLE ?? process.env.HAP_E2E_PHONE_GW_UNAVAILABLE;
test.skip(!!unavailable, `chain gateway not available: ${unavailable}`);
test.skip(({ browserName }) => browserName !== 'chromium', 'the gateway page is the same in every browser; one engine is enough here');
// The gateway page refuses sign-in in a browser that says it is automated.
test.use({ launchOptions: { args: ['--disable-blink-features=AutomationControlled'] } });

const PASSWORD = 'correct horse battery staple 42';
const CLAIM = 'E2E-CLAIM-POLICY-0001';
const IT_APP_ORIGIN = 'https://app.example-company.test';
const OTHER_APP_ORIGIN = 'https://app.somewhere-else.test';
const PORTS_A = { cp: e2ePort(19670), mcp: e2ePort(19671) };
const PORTS_C = { cp: e2ePort(19672), mcp: e2ePort(19673) };
const UNTRUSTED_PORT = e2ePort(19674);
const PORTS_D = { cp: e2ePort(19675), mcp: e2ePort(19676) };
// The password check key (and with it "Add a phone") exists on a computer without Touch ID only (platform-checks.ts).
const PASSWORD_CHECK = existsSync(join(GW_DIR, 'apps', 'control-plane', 'src', 'lib', 'password-check.ts'))
  && (process.platform !== 'darwin' || process.arch !== 'arm64');

let stack: PhoneStack;
let db: pg.Client;
const pm = new ProcessManager();
const dirs: string[] = [];
let untrusted: Server | undefined;

test.beforeAll(async () => {
  if (unavailable) return;
  stack = stackFromEnv();
  db = await connectDb(stack);
});
test.afterAll(async () => {
  await pm.killAll();
  await db?.end().catch(() => undefined);
  await new Promise<void>((r) => (untrusted ? untrusted.close(() => r()) : r()));
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(d);
  return d;
}

test('1. policy AppOrigin: IT\'s address is the one the gateway holds for the phone app, and "Add a phone" names it', async ({ page }) => {
  test.setTimeout(240_000);
  const p = await newPerson(stack, 'Policy origin');
  const dir = tmp('hap-e2e-policy-origin-');
  const policyFile = join(tmp('hap-e2e-policy-origin-file-'), 'gateway-policy.json');
  writeFileSync(policyFile, JSON.stringify({ AppOrigin: IT_APP_ORIGIN }));
  const o: StackOptions = {
    dataDir: dir, ports: PORTS_A, secret: newSecret(), asUrl: stack.asUrl,
    // The environment names another address too: IT's wins.
    extraEnv: { SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_APP_ORIGIN: OTHER_APP_ORIGIN, SUVEREN_POLICY_FILE: policyFile },
  };
  await startControlPlane(pm, o, 'policy-origin-cp');
  await startMcpServer(pm, o, 'policy-origin-mcp');
  const gw = `http://localhost:${PORTS_A.cp}`;

  const health = await (await fetch(`${gw}/health`)).json() as { policyLocked?: string[] };
  expect((health.policyLocked ?? []).map((k) => k.toLowerCase()), 'the app address is locked by IT').toContain('apporigin');

  // The account key once, the unlock password, and the page-session headers the page's own calls carry.
  const login = await fetch(`${gw}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': p.apiKey }, body: '{}' });
  expect(login.status, await login.clone().text()).toBe(200);
  const set = await fetch(`${gw}/auth/password/set`, { method: 'POST', headers: { 'content-type': 'application/json', origin: gw, 'x-api-key': p.apiKey }, body: JSON.stringify({ password: PASSWORD }) });
  const body = (await set.json()) as { sessionToken?: string };
  expect(set.status, JSON.stringify(body)).toBe(200);
  const cookie = /suveren_page_session=([^;]+)/.exec(set.headers.get('set-cookie') ?? '')?.[1];
  const headers = { 'content-type': 'application/json', origin: gw, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': body.sessionToken! };

  const origin = await fetch(`${gw}/auth/device/pairing/app-origin`, { headers });
  expect(origin.status).toBe(200);
  expect(await origin.json(), 'IT\'s address, not the environment\'s').toEqual({ ok: true, appOrigin: IT_APP_ORIGIN });

  if (!PASSWORD_CHECK) {
    test.info().annotations.push({ type: 'skipped-part', description: 'the pairing page: this computer has no password check key (Apple silicon Mac); it runs on the Linux CI' });
    return;
  }
  // The gateway's set-up with the password check key, then the page: Devices, Add a phone, the code.
  const start = await fetch(`${gw}/auth/device/setup/start`, { method: 'POST', headers, body: JSON.stringify({ label: 'Linux office PC', checkKey: true, password: PASSWORD }) });
  const sb = (await start.json()) as { setupId: string };
  expect(start.status, JSON.stringify(sb)).toBe(200);
  const fin = await fetch(`${gw}/auth/device/setup/finish`, { method: 'POST', headers, body: JSON.stringify({ setupId: sb.setupId, enrolmentCode: await enrolmentCode(stack, db, p) }) });
  expect(fin.status, await fin.clone().text()).toBe(200);

  await page.goto(gw);
  await page.locator('#unlock-password').fill(PASSWORD);
  await page.locator('#unlock-password').press('Enter');
  await expect(page.locator('.page-title').first()).toBeVisible({ timeout: 30_000 });
  await page.getByRole('link', { name: 'Devices' }).first().click();
  await page.getByRole('button', { name: 'Add a phone' }).click();
  await page.getByRole('button', { name: 'Show the code' }).click();
  const host = new URL(IT_APP_ORIGIN).host;
  await expect(page.getByText(`On your phone, open ${host}, choose Add this phone to my account, and scan this code.`, { exact: true })).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText(new URL(OTHER_APP_ORIGIN).host)).toHaveCount(0);
  await expect(page.getByTestId('pairing-qr')).toBeVisible();
  await page.getByRole('button', { name: 'Cancel' }).click();
});

test('2. an Authority Server whose certificate the computer does not trust: Connect says so, naming the server, and keeps nothing', async ({ page, context }, info) => {
  test.setTimeout(180_000);
  // A server on https whose certificate comes from an authority nobody here trusts (made now, kept nowhere).
  const certDir = tmp('hap-e2e-untrusted-cert-');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
    '-keyout', join(certDir, 'key.pem'), '-out', join(certDir, 'cert.pem')], { stdio: 'pipe' });
  // The server behind it is the real Authority Server of the phone suite, so the person's browser, which accepts the certificate
  // (as the whole phone suite does), gets its real /connect page. The front forwards as it is; it only names the browser's origin as
  // the server's own address (this server is configured for http://localhost:<port>, and checks it on the page's own posts).
  const asHost = new URL(stack.asUrl);
  let handshakesRefused = 0;
  untrusted = createServer({ key: readFileSync(join(certDir, 'key.pem')), cert: readFileSync(join(certDir, 'cert.pem')) }, (req, res) => {
    const up = httpRequest(
      { host: '127.0.0.1', port: Number(asHost.port), path: req.url, method: req.method, headers: { ...req.headers, host: asHost.host, ...(req.headers.origin ? { origin: stack.asUrl } : {}), ...(req.headers.referer ? { referer: stack.asUrl + '/' } : {}) } },
      (ur) => { res.writeHead(ur.statusCode ?? 502, ur.headers); ur.pipe(res); },
    );
    up.on('error', (e) => { res.writeHead(502); res.end(String(e)); });
    req.pipe(up);
  });
  untrusted.on('tlsClientError', () => { handshakesRefused += 1; });
  await new Promise<void>((r) => untrusted!.listen(UNTRUSTED_PORT, '127.0.0.1', () => r()));
  const asUrl = `https://localhost:${UNTRUSTED_PORT}`;

  const dir = tmp('hap-e2e-policy-cert-');
  const o: StackOptions = {
    dataDir: dir, ports: PORTS_C, secret: newSecret(), asUrl,
    extraEnv: { SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_FIRST_START_CLAIM: CLAIM },
  };
  await startControlPlane(pm, o, 'policy-cert-cp');
  await startMcpServer(pm, o, 'policy-cert-mcp');
  const gw = `http://localhost:${PORTS_C.cp}`;

  await page.goto(`${gw}/login#claim=${CLAIM}`);
  await page.waitForURL((u) => u.pathname === '/start', { timeout: 20_000 });
  const account = await newAccount(stack, 'Untrusted certificate');
  const popupP = context.waitForEvent('page');
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  // The person confirms on the Authority Server's page (the browser accepts the certificate); the GATEWAY then exchanges the
  // code with that server and does not trust the certificate.
  await confirmOnAs(await popupP, account.email);
  const message = page.getByText(/does not trust its certificate/);
  await expect(message).toBeVisible({ timeout: 30_000 });
  await expect(message, 'it names the server the gateway tried').toContainText(`localhost:${UNTRUSTED_PORT}`);
  const shot = info.outputPath('untrusted-certificate.png');
  await page.screenshot({ path: shot, fullPage: true });
  await info.attach('untrusted-certificate', { path: shot, contentType: 'image/png' });

  // Nothing was started or kept: the gateway is still unclaimed (the start page still offers itself) and no vault exists.
  const st = await (await fetch(`${gw}/auth/start/status`)).json() as { available?: boolean };
  expect(st.available, 'still a new gateway').toBe(true);
  expect(existsSync(join(dir, 'vault.enc.json'))).toBe(false);
  // The gateway did try, and broke the handshake itself: at least one connection to the front died in TLS, and no request of
  // the gateway's own (not the person's browser) got through a connection it distrusts.
  expect(handshakesRefused, 'the gateway refused the front\'s certificate').toBeGreaterThan(0);

  // Control: the same front, the same flow, a gateway that trusts the certificate (as the bundle makes it with policy `CaFile`: the
  // CA in NODE_EXTRA_CA_CERTS at start): Connect goes on to the unlock password. Only the trust differs.
  const o2: StackOptions = {
    dataDir: tmp('hap-e2e-policy-cert-trusting-'), ports: PORTS_D, secret: newSecret(), asUrl,
    extraEnv: { SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_FIRST_START_CLAIM: CLAIM, NODE_EXTRA_CA_CERTS: join(certDir, 'cert.pem') },
  };
  await startControlPlane(pm, o2, 'policy-cert-trusting-cp');
  await startMcpServer(pm, o2, 'policy-cert-trusting-mcp');
  const page2 = await context.newPage();
  await page2.goto(`http://localhost:${PORTS_D.cp}/login#claim=${CLAIM}`);
  await page2.waitForURL((u) => u.pathname === '/start', { timeout: 20_000 });
  const popup2P = context.waitForEvent('page');
  await page2.getByRole('button', { name: 'Connect', exact: true }).click();
  await confirmOnAs(await popup2P, (await newAccount(stack, 'Trusting certificate')).email);
  await expect(page2.getByRole('heading', { name: 'Set an unlock password' })).toBeVisible({ timeout: 30_000 });
  await expect(page2.getByText(/does not trust its certificate/)).toHaveCount(0);
});

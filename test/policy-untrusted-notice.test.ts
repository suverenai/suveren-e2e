/**
 * IT's policy file that does not count as IT's: the notice for IT, through the real stack (gateway 0.57.0).
 *
 * The gateway reads ConnectorsDir and ConnectorFingerprints only from the system policy file
 * (/etc/suveren/gateway-policy.json) when only root can change it. When that file does not count as IT's (not root's,
 * group- or other-writable, a link, or its folder not root's) and a key it held was lost where company connectors are at
 * stake (ConnectorsDir, or ConnectorFingerprints while a connectors folder is in effect), the gateway says so:
 *  - the control plane's /mcp/integrations/manifests answer (what the connectors page reads) carries `policyFileNotice`
 *    { reason, ignoredKeys, path };
 *  - the connectors page, in a real browser, shows "Not loaded · your company's connectors" with a "For IT:" line naming
 *    the path and the gateway's reason;
 *  - list-authorizations gives the AI one sentence, only when ConnectorsDir was not used, never the path or the reason.
 * With a file that counts, an untrusted file without the two keys, or one with only ConnectorFingerprints (on Linux the
 * connectors folder can come from no other place, so none is in effect), none of this appears.
 *
 * Real Authority Server, the gateway's control plane and MCP server started the way bundle/server.js starts them, the
 * system's own policy file, a root-owned folder, and a real connector program (test/fixtures/company-connectors/acme-customers).
 * Nothing is mocked.
 *
 * Runs on Linux with passwordless sudo (a CI runner) and nowhere else, like test/program-fingerprint.test.ts: it writes the
 * real system policy and a root-owned folder, and removes /etc/suveren after every case. It refuses to run if a system
 * policy is already there.
 *
 * Not covered here: Windows and macOS (the same notice, other reasons), a policy file that changes while the gateway runs
 * (the policy is read at start).
 */
import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import { chromium, type Browser, type Page } from '@playwright/test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { ProcessManager, waitForReaderKey } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { registerGatewaySecret } from '../src/helpers/gateway-client.js';
import { ControlPlaneClient, GW_DIR, PROFILES_DIR, newSecret, startControlPlane, startMcpServer, type StackOptions } from '../src/helpers/gateway-stack.js';
import { fingerprintsOf, policyValue } from '../src/helpers/program-fingerprint.js';
import { e2ePort } from '../src/helpers/ports.js';
import { fetchResilient } from '../src/helpers/http.js';
import { settleAfterSignIn } from '../src/helpers/gateway-ui';

// 18780–18789 belong to this file.
const AS_PORT = e2ePort(18780);
const PORTS = { cp: e2ePort(18781), mcp: e2ePort(18782) };
const AS_URL = `http://localhost:${AS_PORT}`;
const MCP_URL = `http://localhost:${PORTS.mcp}`;
const CP_URL = `http://localhost:${PORTS.cp}`;
const FIXTURES = join(import.meta.dirname, 'fixtures');
const ETC = '/etc/suveren';
const SYSTEM_POLICY = `${ETC}/gateway-policy.json`;
const IT_DIR = `${ETC}/connectors`;
const IT_PROFILES = `${ETC}/profiles`;

const sudo = (...args: string[]) => spawnSync('sudo', ['-n', ...args], { encoding: 'utf8' });
const must = (...args: string[]) => { const r = sudo(...args); if (r.status !== 0) throw new Error(`sudo ${args.join(' ')} failed: ${r.stderr}`); };
const CAN_SUDO = process.platform === 'linux' && typeof process.getuid === 'function' && process.getuid() !== 0
  && sudo('true').status === 0 && spawnSync('test', ['-e', ETC]).status !== 0;
if (!CAN_SUDO) console.error('[policy-untrusted-notice] SKIPPED: needs Linux, a non-root user with passwordless sudo, and no /etc/suveren already there (a CI runner).');

/** The sentence the AI gets (gateway: unavailableCompanyConnectorsNotice; since 0.57.1, #351: AI_ALL_SWITCHED_OFF). */
const AI_SENTENCE = "The company's own connectors are switched off by the company's IT. Tell the person that IT has to fix it.";
/** The page's words, decided by the owner (gateway apps/ui/src/lib/policy-notice-texts.ts, text round 0.57, N-11 option A). */
const PAGE = {
  heading: 'Not loaded',
  sub: "your company's connectors",
  body: "This gateway did not load your company's connectors. The file with IT's settings on this computer is not protected the way this version needs. Your AI cannot use them until IT fixes it.",
  forIt: (path: string, reason: string) => `For IT: ${path} does not count as IT's: ${reason}.`,
};

const pm = new ProcessManager();
const sp = new SPClient(AS_URL);
const secret = newSecret();

let user: { id: string; did: string; apiKey: string };
let dataDir: string;
let browser: Browser | undefined;
let mcpClient: Client | undefined;
let gatewayUp = false;

// ─── IT's folder and policy file ────────────────────────────────────────────────────────────────────────────────

function writeAsRoot(path: string, contents: string): void {
  const r = spawnSync('sudo', ['-n', 'tee', path], { input: contents, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`could not write ${path}: ${r.stderr}`);
  must('chmod', '644', path);
}

/** What IT does: /etc/suveren, the connectors folder and the profile catalog, owned by root, nobody else can change them. */
function installIt(): void {
  for (const args of [
    ['mkdir', '-p', IT_DIR],
    ['cp', '-R', join(FIXTURES, 'company-connectors', 'acme-customers'), `${IT_DIR}/acme-customers`],
    ['cp', '-R', PROFILES_DIR, IT_PROFILES], ['rm', '-rf', `${IT_PROFILES}/.git`],
    ['chown', '-R', 'root:root', ETC], ['chmod', '755', ETC], ['chmod', '-R', 'go-w', ETC], ['chmod', '-R', 'a+rX', ETC],
  ]) must(...args);
}
function writeSystemPolicy(contents: Record<string, unknown>): void {
  writeAsRoot(SYSTEM_POLICY, JSON.stringify(contents));
}
const fingerprints = () => policyValue(fingerprintsOf(IT_DIR));
const bothKeys = () => ({ ConnectorsDir: IT_DIR, ConnectorFingerprints: fingerprints() });
const me = () => String(process.getuid!());

// ─── The gateway ────────────────────────────────────────────────────────────────────────────────────────────────

async function startGateway(): Promise<void> {
  const stack: StackOptions = {
    dataDir, ports: PORTS, secret, asUrl: AS_URL, strictConnectors: true,
    extraEnv: { SUVEREN_PROFILES_DIR: IT_PROFILES, HAP_UI_DIST: join(GW_DIR, 'apps/ui/dist'), SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_AS_API_KEY: user.apiKey },
  };
  registerGatewaySecret(PORTS.mcp, secret);
  gatewayUp = true;
  await startControlPlane(pm, stack, 'gateway-cp');
  await startMcpServer(pm, stack, 'gateway');
  const login = await new ControlPlaneClient(CP_URL).login(user.apiKey);
  if (login.status !== 200) throw new Error(`Gateway sign-in failed (${login.status}): ${JSON.stringify(login.body)}`);
  await waitForReaderKey(AS_URL, user.apiKey);
}
async function stopGateway(): Promise<void> {
  if (mcpClient) { try { await mcpClient.close(); } catch { /* ignore */ } mcpClient = undefined; }
  if (!gatewayUp) return;
  gatewayUp = false;
  await pm.stopProcess('gateway-cp', { confirmDownUrl: `${CP_URL}/health` });
  await pm.stopProcess('gateway', { confirmDownUrl: `${MCP_URL}/health` });
}

/** A case: IT's folder, then the policy file (made after the folder, so fingerprints can be computed), then whatever makes the file not count, then a fresh gateway start. */
async function caseWith(policy: () => Record<string, unknown>, untrust?: () => void): Promise<void> {
  installIt();
  writeSystemPolicy(policy());
  untrust?.();
  await startGateway();
}

interface PolicyFileNotice { reason: string; ignoredKeys: string[]; path: string | null }
interface PageAnswer {
  manifests: Array<{ id: string; addedByCompany?: boolean }>;
  companyConnectors?: null | { dir: string; folderReason: string | null; refused: Array<{ id: string; reason: string }> };
  policyFileNotice?: PolicyFileNotice;
}
/** What the connectors page reads: the control plane's answer, signed in. */
async function pageAnswer(): Promise<PageAnswer> {
  const res = await new ControlPlaneClient(CP_URL).authed(user.apiKey, 'GET', '/mcp/integrations/manifests');
  if (res.status !== 200) throw new Error(`/mcp/integrations/manifests answered ${res.status}: ${await res.text()}`);
  return (await res.json()) as PageAnswer;
}
/** The MCP server's own answer, which the control plane forwards. */
async function internalAnswer(): Promise<PageAnswer> {
  const res = await fetchResilient(`${MCP_URL}/internal/manifests`, { headers: { 'x-internal-secret': secret } });
  return (await res.json()) as PageAnswer;
}
const company = (a: PageAnswer) => a.manifests.filter((m) => m.addedByCompany).map((m) => m.id).sort();

/** What the AI reads first: list-authorizations with no area (this person has no mandate yet). */
async function aiFirstAnswer(): Promise<string> {
  const client = new Client({ name: 'policy-notice-agent', version: '1.0.0' }, { capabilities: {} });
  await client.connect(new SSEClientTransport(new URL(`${MCP_URL}/sse`)));
  mcpClient = client;
  const result = await client.callTool({ name: 'list-authorizations', arguments: {} });
  return (result.content as Array<{ text?: string }>).map((c) => c.text ?? '').join('\n');
}

/** The connectors page in a real browser, signed in, after its first load. */
async function connectorsPage(): Promise<Page> {
  browser ??= await chromium.launch({ headless: true, args: ['--disable-blink-features=AutomationControlled'] });
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  await page.goto(`${CP_URL}/login?account-key`, { waitUntil: 'networkidle' });
  await page.locator('input[type="password"]').fill(user.apiKey);
  await page.locator('button:has-text("Sign In")').click();
  await page.waitForURL((url) => !url.toString().includes('/login'), { timeout: 30_000 });
  await settleAfterSignIn(page);
  await page.waitForLoadState('networkidle');
  await page.click('.sidebar-item:has-text("Connectors")');
  await page.waitForURL('**/integrations');
  // "No notice" must be said about a page that has its answer. Opening Connectors makes no request of its own (the page's
  // IntegrationStatusContext asked once after the sign-in and then polls, every 5 minutes once all connectors are
  // settled), so waiting for a manifests response here timed out (e2e main 7c4863e9, shard 2/6). Wait for the page
  // instead: its title is drawn in the same render as the skeleton, and the skeleton goes only once the list is in.
  await page.locator('h1.page-title', { hasText: 'Connectors' }).waitFor({ state: 'visible', timeout: 30_000 });
  await page.locator('[data-testid="connectors-skeleton"]').waitFor({ state: 'detached', timeout: 30_000 });
  await page.locator('.load-gate[data-gate="loading"]').waitFor({ state: 'detached', timeout: 30_000 }).catch(() => {});
  await page.waitForLoadState('networkidle');
  return page;
}
async function shot(page: Page, name: string): Promise<void> {
  const dir = process.env.E2E_SHOTS_DIR;
  if (dir) await page.screenshot({ path: join(dir, `policy-untrusted-notice-${name}.png`), fullPage: true });
}
/** No notice anywhere: not in the page's answer, not on the page, not for the AI. */
async function expectNoNotice(): Promise<void> {
  const answer = await pageAnswer();
  expect(answer.policyFileNotice).toBeUndefined();
  expect(company(answer)).toEqual([]);
  const page = await connectorsPage();
  try {
    expect(await page.getByTestId('policy-file-notice').count()).toBe(0);
    const body = await page.locator('body').innerText();
    expect(body).not.toContain(PAGE.body);
    expect(body, 'the page could not load its connectors, so "no notice" would say nothing').not.toContain("Couldn't load connectors");
  } finally {
    await page.close();
  }
  expect(await aiFirstAnswer()).not.toContain(AI_SENTENCE);
}
async function expectPageNotice(path: string, reason: string, name: string): Promise<void> {
  const page = await connectorsPage();
  try {
    const notice = page.getByTestId('policy-file-notice');
    await notice.waitFor({ state: 'visible', timeout: 30_000 });
    // One heading for the notice and any refused connectors: the block around it.
    const block = await page.getByTestId('company-refusals').innerText();
    expect(block).toContain(PAGE.heading);
    expect(block).toContain(PAGE.sub);
    const shown = await notice.innerText();
    expect(shown).toContain(PAGE.body);
    expect(shown).toContain(PAGE.forIt(path, reason));
    await shot(page, name);
  } finally {
    await page.close();
  }
}

// ─── Setup ──────────────────────────────────────────────────────────────────────────────────────────────────────

beforeAll(async () => {
  if (!CAN_SUDO) return;
  pm.buildGateway();
  await pm.startSP(AS_PORT);
  const registered = await sp.register('Policy Notice Test', `policy-notice-${Date.now()}@test.local`);
  user = { ...registered.user, apiKey: registered.apiKey };
  dataDir = realpathSync(mkdtempSync(join(tmpdir(), 'hap-e2e-policy-notice-')));
}, 300_000);

afterEach(async () => {
  if (!CAN_SUDO) return;
  await stopGateway();
  sudo('rm', '-rf', ETC);
}, 60_000);

afterAll(async () => {
  if (browser) await browser.close().catch(() => {});
  await stopGateway().catch(() => {});
  await pm.killAll();
  if (CAN_SUDO) sudo('rm', '-rf', ETC);
  if (dataDir) rmSync(dataDir, { recursive: true, force: true });
}, 60_000);

// ─── Cases ──────────────────────────────────────────────────────────────────────────────────────────────────────

describe.skipIf(!CAN_SUDO)('IT\'s policy file counts (root\'s, 644, in a root 755 folder)', () => {
  it('the company connectors load; no notice in the answer, none on the page, no sentence for the AI', async () => {
    await caseWith(bothKeys);
    const answer = await pageAnswer();
    expect(company(answer)).toEqual(['acme-customers']);
    expect(answer.policyFileNotice).toBeUndefined();

    const page = await connectorsPage();
    try {
      // The page has its answer: the company's connector is listed.
      await page.getByText('Acme customers').first().waitFor({ state: 'visible', timeout: 30_000 });
      expect(await page.getByTestId('policy-file-notice').count()).toBe(0);
      expect(await page.locator('body').innerText()).not.toContain(PAGE.body);
      await shot(page, 'trusted');
    } finally {
      await page.close();
    }

    expect(await aiFirstAnswer()).not.toContain(AI_SENTENCE);
  }, 240_000);
});

describe.skipIf(!CAN_SUDO)('IT\'s policy file that does not count as IT\'s, with ConnectorsDir and ConnectorFingerprints', () => {
  it('the answer carries the notice with the path and the reason; the page shows it; the AI gets the sentence; no company connector loads', async () => {
    await caseWith(bothKeys, () => must('chown', me(), SYSTEM_POLICY));
    const answer = await pageAnswer();
    expect(answer.policyFileNotice).toBeDefined();
    const notice = answer.policyFileNotice!;
    expect(notice.path).toBe(SYSTEM_POLICY);
    expect(notice.reason).toMatch(/not owned by root/);
    expect([...notice.ignoredKeys].sort()).toEqual(['ConnectorFingerprints', 'ConnectorsDir']);

    // Not loaded: neither in the page's answer nor in the MCP server's own.
    expect(company(answer)).toEqual([]);
    const inner = await internalAnswer();
    expect(company(inner)).toEqual([]);
    expect(inner.companyConnectors ?? null).toBeNull();
    // The page's notice is the MCP server's own statement, passed through: the control plane reads nothing for it.
    expect(inner.policyFileNotice).toEqual(notice);

    await expectPageNotice(SYSTEM_POLICY, notice.reason, 'not-root');

    const ai = await aiFirstAnswer();
    expect(ai).toContain(AI_SENTENCE);
    // The AI gets the fact only: never the path or the reason, which are for IT.
    expect(ai).not.toContain(SYSTEM_POLICY);
    expect(ai).not.toContain(notice.reason);
  }, 240_000);

  const otherReasons: Array<{ what: string; untrust: () => void; reason: RegExp }> = [
    { what: 'group and others can write to the file', untrust: () => must('chmod', '666', SYSTEM_POLICY), reason: /group or others can write/ },
    {
      what: 'the file is a link (to a root-owned file)',
      untrust: () => { must('mv', SYSTEM_POLICY, `${ETC}/policy-target.json`); must('ln', '-s', `${ETC}/policy-target.json`, SYSTEM_POLICY); },
      reason: /is a link/,
    },
    { what: 'its folder is owned by the gateway\'s user', untrust: () => must('chown', me(), ETC), reason: /folder \/etc\/suveren is not owned by root/ },
  ];
  for (const o of otherReasons) {
    it(`${o.what}: the answer carries the notice with that reason, and no company connector loads`, async () => {
      await caseWith(bothKeys, o.untrust);
      const answer = await pageAnswer();
      expect(answer.policyFileNotice?.path).toBe(SYSTEM_POLICY);
      expect(answer.policyFileNotice?.reason).toMatch(o.reason);
      expect(company(answer)).toEqual([]);
      expect(await aiFirstAnswer()).toContain(AI_SENTENCE);
    }, 240_000);
  }
});

describe.skipIf(!CAN_SUDO)('IT\'s policy file owned by the gateway\'s user, without ConnectorsDir and ConnectorFingerprints', () => {
  it('nothing was left unused: no notice in the answer, none on the page, no sentence for the AI', async () => {
    // A key that changes nothing for this test (no proxy is set), so the file is read and is not IT's, but held neither key.
    await caseWith(() => ({ NoProxy: 'localhost,127.0.0.1' }), () => must('chown', me(), SYSTEM_POLICY));
    await expectNoNotice();
  }, 240_000);
});

describe.skipIf(!CAN_SUDO)('IT\'s policy file owned by the gateway\'s user, with only ConnectorFingerprints', () => {
  // The gateway's rule: lost fingerprints matter only where a connectors folder is in effect. On Linux ConnectorsDir comes
  // only from this same file, so with only fingerprints in it no company connector is at stake, and nothing is said.
  it('no connectors folder is in effect: no notice in the answer, none on the page, no sentence for the AI', async () => {
    await caseWith(() => ({ ConnectorFingerprints: fingerprints() }), () => must('chown', me(), SYSTEM_POLICY));
    await expectNoNotice();
  }, 240_000);
});

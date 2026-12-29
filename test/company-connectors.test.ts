/**
 * A company's own connector, from the folder its IT named (IT policy `ConnectorsDir`), through the real stack.
 *
 * Real Authority Server, the gateway's control plane and MCP server started the way bundle/server.js starts them, a real
 * policy file, and a real connector program: a small MCP server in test/fixtures/company-connectors (no dependencies,
 * speaking MCP over stdio). Nothing is mocked and SUVEREN_ALLOW_CUSTOM_CONNECTORS is not set.
 *
 * What it proves:
 *  - a company connector under an existing profile runs a read with no ticket, and a write only with a ticket from the
 *    Authority Server; a write over the limit is refused by the server;
 *  - a manifest that marks `delete_contact` as a read is refused visibly: not loaded, the reason on the connectors
 *    endpoint the page reads, the AI told only that it is unavailable, `check-manifest` prints the same reason and exits 1;
 *  - a manifest without `manifestVersion` is read as "1" and loads; one with a version the gateway does not read ("2") is
 *    refused: not loaded, the reason on the connectors endpoint and in `check-manifest`, in the same sentence;
 *  - the folder lives outside the install and the data folder: the gateway restarts on the same data and the same
 *    folder and the connector runs again, the same mandate still holds;
 *  - an edited integrations.json entry is put back to the manifest;
 *  - a folder the gateway's user can write, and a computer without a policy, load nothing.
 *
 * IT's policy records each connector's program fingerprint (ConnectorFingerprints); what the fingerprint itself does is
 * test/program-fingerprint.test.ts.
 *
 * Not covered here: a real change of gateway version, the Windows installer, and Windows access lists (see README).
 *
 * Runs on Linux with passwordless sudo (a CI runner) and nowhere else. The folder must be owned by root, with root-owned
 * parents, and ConnectorsDir is read only from the system's own policy file (/etc/suveren/gateway-policy.json): the test
 * switch SUVEREN_POLICY_FILE does not set it, by design. So the test writes the real system policy and a root-owned
 * folder with sudo, and removes them again. It refuses to run if a system policy is already there. On a developer's
 * Mac it skips, loudly: that file would also be read by the real gateway on the machine.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { chromium } from '@playwright/test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';

import { ProcessManager, waitForReaderKey } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { GatewayClient, registerGatewaySecret } from '../src/helpers/gateway-client.js';
import { ControlPlaneClient, GW_DIR, PROFILES_DIR, newSecret, startControlPlane, startMcpServer, type StackOptions } from '../src/helpers/gateway-stack.js';
import { computeBoundsHash, computeScopeHash, hashExecutionContext, hashGateContent } from '../src/helpers/crypto.js';
import { PROFILE_V07, profileHashFor } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';
import { fingerprintsOf, policyValue } from '../src/helpers/program-fingerprint.js';
import { settleAfterSignIn } from '../src/helpers/gateway-ui';

// 18750–18759 belong to this file.
const AS_PORT = e2ePort(18750);
const PORTS = { cp: e2ePort(18751), mcp: e2ePort(18752) };
const AS_URL = `http://localhost:${AS_PORT}`;
const MCP_URL = `http://localhost:${PORTS.mcp}`;
const FIXTURES = join(import.meta.dirname, 'fixtures', 'company-connectors');
const SYSTEM_POLICY = '/etc/suveren/gateway-policy.json';
const IT_DIR = '/etc/suveren/connectors';
const IT_PROFILES = '/etc/suveren/profiles';
const sudo = (...args: string[]) => spawnSync('sudo', ['-n', ...args], { encoding: 'utf8' });
const CAN_SUDO = process.platform === 'linux' && typeof process.getuid === 'function' && process.getuid() !== 0
  && sudo('true').status === 0 && spawnSync('test', ['-e', SYSTEM_POLICY]).status !== 0;
if (!CAN_SUDO) console.error('[company-connectors] SKIPPED: needs Linux, a non-root user with passwordless sudo, and no system policy file already in /etc/suveren (a CI runner).');
const POSIX_USER = CAN_SUDO;

const PROFILE_ID = PROFILE_V07.customers;
const BOUNDS_KEY_ORDER = ['profile', 'read_access', 'export_access', 'write_daily_max', 'delete_daily_max', 'setup_daily_max'];
const SCOPE = { contact_type: 'customer' };
const GATE_CONTENT = { intent: 'E2E: a company connector runs under an existing profile.' };

const pm = new ProcessManager();
const sp = new SPClient(AS_URL);
const gw = new GatewayClient(MCP_URL);
const secret = newSecret();

let user: { id: string; did: string; apiKey: string };
let groupId: string;
let dataDir: string;
const connectorsDir = IT_DIR;
let mcpClient: Client | undefined;
let stack: StackOptions;

/** What IT does: root owns the folder, nobody else can change it. */
function installItFolder(): void {
  for (const args of [
    ['rm', '-rf', IT_DIR], ['mkdir', '-p', '/etc/suveren'], ['cp', '-R', FIXTURES, IT_DIR],
    ['chown', '-R', 'root:root', IT_DIR], ['chmod', '-R', 'go-w', IT_DIR], ['chmod', '-R', 'a+rX', IT_DIR],
    // The profile catalog the MCP server loads: under IT policy a source folder from the environment counts only when it is root-owned too.
    ['rm', '-rf', IT_PROFILES], ['cp', '-R', PROFILES_DIR, IT_PROFILES], ['rm', '-rf', `${IT_PROFILES}/.git`],
    ['chown', '-R', 'root:root', IT_PROFILES], ['chmod', '-R', 'go-w', IT_PROFILES], ['chmod', '-R', 'a+rX', IT_PROFILES],
  ]) {
    const r = sudo(...args);
    if (r.status !== 0) throw new Error(`sudo ${args.join(' ')} failed: ${r.stderr}`);
  }
}
function writeSystemPolicy(contents: unknown): void {
  const r = spawnSync('sudo', ['-n', 'tee', SYSTEM_POLICY], { input: JSON.stringify(contents), encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`could not write ${SYSTEM_POLICY}: ${r.stderr}`);
  sudo('chmod', '644', SYSTEM_POLICY);
}
const removeSystemPolicy = () => sudo('rm', '-f', SYSTEM_POLICY);

async function startGateway(extraEnv: Record<string, string> = {}): Promise<void> {
  stack = {
    dataDir, ports: PORTS, secret, asUrl: AS_URL, strictConnectors: true,
    extraEnv: { SUVEREN_PROFILES_DIR: IT_PROFILES, HAP_UI_DIST: join(GW_DIR, 'apps/ui/dist'), SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_AS_API_KEY: user.apiKey, ...extraEnv },
  };
  registerGatewaySecret(PORTS.mcp, secret);
  await startControlPlane(pm, stack, 'gateway-cp');
  await startMcpServer(pm, stack, 'gateway');
  const login = await new ControlPlaneClient(`http://localhost:${PORTS.cp}`).login(user.apiKey);
  if (login.status !== 200) throw new Error(`Gateway sign-in failed (${login.status}): ${JSON.stringify(login.body)}`);
  await waitForReaderKey(AS_URL, user.apiKey);
}

async function stopGateway(): Promise<void> {
  if (mcpClient) { try { await mcpClient.close(); } catch { /* ignore */ } mcpClient = undefined; }
  await pm.stopProcess('gateway-cp', { confirmDownUrl: `http://localhost:${PORTS.cp}/health` });
  await pm.stopProcess('gateway', { confirmDownUrl: `${MCP_URL}/health` });
}

/** The visible text of a page part must contain `text`. */
const expect_ = (locator: { innerText: () => Promise<string> }) => ({
  toContain: async (text: string) => expect(await locator.innerText()).toContain(text),
});

const internal = (method: string, path: string, body?: unknown) =>
  fetch(`${MCP_URL}${path}`, { method, headers: { 'content-type': 'application/json', 'x-internal-secret': secret }, body: body === undefined ? undefined : JSON.stringify(body) });

interface ManifestsAnswer {
  manifests: Array<{ id: string; addedByCompany?: boolean; mcp: { command: string; args: string[] } }>;
  companyConnectors: null | { dir: string; folderReason: string | null; refused: Array<{ id: string; reason: string }> };
}
const manifests = async (): Promise<ManifestsAnswer> => (await (await internal('GET', '/internal/manifests')).json()) as ManifestsAnswer;
const registry = () => JSON.parse(readFileSync(join(dataDir, 'integrations.json'), 'utf8')) as { integrations: Array<{ id: string; command: string; args: string[] }> };

async function connect(): Promise<Client> {
  if (mcpClient) { try { await mcpClient.close(); } catch { /* ignore */ } }
  const client = new Client({ name: 'company-connector-agent', version: '1.0.0' }, { capabilities: {} });
  await client.connect(new SSEClientTransport(new URL(`${MCP_URL}/sse`)));
  mcpClient = client;
  return client;
}
async function call(tool: string, args: Record<string, unknown> = {}): Promise<{ denied: boolean; text: string }> {
  const result = await (mcpClient ?? await connect()).callTool({ name: tool, arguments: args });
  const text = (result.content as Array<{ text?: string }> | undefined)?.map((c) => c.text ?? '').join('\n') ?? '';
  return { denied: result.isError === true, text };
}
const ticketCount = async (): Promise<number> => (await sp.getMyTicketsPage(user.apiKey, { limit: 100 })).tickets.length;

beforeAll(async () => {
  pm.buildGateway();
  await pm.startSP(AS_PORT);
  const registered = await sp.register('Company Connector Test', `company-conn-${Date.now()}@test.local`);
  user = { ...registered.user, apiKey: registered.apiKey };
  groupId = await sp.getPersonalGroupId(user.apiKey);

  // IT's folder: outside the gateway's install folder and outside its data folder, owned by root, under root-owned parents.
  if (CAN_SUDO) {
    installItFolder();
    // Each connector's program fingerprint, as IT records it (gateway 0.57.0 starts no company connector without one;
    // older gateways ignore the key). Computed here from algorithm v1; test/program-fingerprint.test.ts checks that
    // check-manifest prints the same value.
    writeSystemPolicy({ ConnectorsDir: connectorsDir, ConnectorFingerprints: policyValue(fingerprintsOf(IT_DIR)) });
  }
  dataDir = realpathSync(mkdtempSync(join(tmpdir(), 'hap-e2e-company-')));
  await startGateway();
}, 300_000);

afterAll(async () => {
  if (mcpClient) { try { await mcpClient.close(); } catch { /* ignore */ } }
  await pm.killAll();
  if (CAN_SUDO) { sudo('rm', '-rf', IT_DIR); sudo('rm', '-rf', IT_PROFILES); removeSystemPolicy(); sudo('rmdir', '/etc/suveren'); }
  rmSync(dataDir, { recursive: true, force: true });
}, 60_000);

describe.skipIf(!POSIX_USER)('what the gateway loaded from the IT folder', () => {
  it('lists the connector as added by the company, started from the folder with the gateway\'s own Node', async () => {
    const answer = await manifests();
    const mine = answer.manifests.find((m) => m.id === 'acme-customers')!;
    expect(mine.addedByCompany).toBe(true);
    expect(mine.mcp.command).toBe(process.execPath);
    expect(mine.mcp.args[0]).toBe(join(connectorsDir, 'acme-customers', 'server.mjs'));
    // The shipped connectors are not marked.
    // acme-no-version has no manifestVersion and is read as "1": it loads too.
    expect(answer.manifests.filter((m) => m.addedByCompany).map((m) => m.id).sort()).toEqual(['acme-customers', 'acme-no-version']);
  });

  it('the connectors page is told why the mislabelled one was not loaded, and does not get it as a connector', async () => {
    const answer = await manifests();
    expect(answer.manifests.map((m) => m.id)).not.toContain('acme-mislabelled');
    expect(answer.companyConnectors?.dir).toBe(connectorsDir);
    expect(answer.companyConnectors?.folderReason).toBeNull();
    const refused = answer.companyConnectors!.refused.find((r) => r.id === 'acme-mislabelled')!;
    expect(refused.reason).toMatch(/the tool "delete_contact" is marked as read, but its name does not start with a reading word/);
    // The same answer reaches the page through the control plane, as the browser asks for it.
    const viaPage = await fetch(`http://localhost:${PORTS.cp}/mcp/integrations/manifests`);
    if (viaPage.status === 200) {
      expect(JSON.stringify(await viaPage.json())).toContain('marked as read, but its name does not start with');
    } else {
      expect([401, 403]).toContain(viaPage.status); // the page asks signed in; the endpoint above is what it forwards
    }
  });

  it('a manifest without manifestVersion is read as "1" and loads; one with a version the gateway does not read is refused, with the same sentence on the page and in check-manifest', async () => {
    const unknown = '"manifestVersion" is "2", which this gateway does not read. It reads manifest version "1"';
    const answer = await manifests();
    expect(answer.manifests.map((m) => m.id)).toContain('acme-no-version');
    expect(answer.companyConnectors!.refused.map((r) => r.id)).not.toContain('acme-no-version');
    expect(answer.manifests.map((m) => m.id)).not.toContain('acme-future-version');
    expect(answer.companyConnectors!.refused.find((r) => r.id === 'acme-future-version')!.reason).toBe(unknown);
    const run = (target: string) => spawnSync(process.execPath, ['-e', `
      import('${join(GW_DIR, 'apps', 'mcp-server', 'dist', 'check-manifest-cli.mjs')}').then(async (m) => {
        process.exitCode = await m.runCheckManifestCli([process.argv[1]], { profilesDir: ${JSON.stringify(PROFILES_DIR)}, manifestsDir: ${JSON.stringify(join(GW_DIR, 'content', 'integrations'))} });
      });`, target], { encoding: 'utf8' });
    const none = run(join(connectorsDir, 'acme-no-version'));
    expect(none.status).toBe(0);
    expect(none.stdout).toContain('ok       acme-no-version (manifestVersion 1)');
    const future = run(join(connectorsDir, 'acme-future-version'));
    expect(future.status).toBe(1);
    expect(future.stdout).toContain(unknown);
    expect(run(join(connectorsDir, 'acme-customers')).stdout).toContain('ok       acme-customers (manifestVersion 1)');
  });

  it('the mislabelled connector cannot be switched on', async () => {
    const res = await internal('POST', '/internal/add-integration', { id: 'acme-mislabelled', enabled: true });
    expect(res.status).toBe(400);
    expect(JSON.stringify(await res.json())).toMatch(/not a connector this gateway ships/);
  });

  it('the connectors page, in a real browser, says "Added by your company" and lists what was not loaded, with the reason', async () => {
    const browser = await chromium.launch({ headless: true, args: ['--disable-blink-features=AutomationControlled'] });
    try {
      const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
      const base = `http://localhost:${PORTS.cp}`;
      await page.goto(`${base}/login?account-key`, { waitUntil: 'networkidle' });
      await page.locator('input[type="password"]').fill(user.apiKey);
      await page.locator('button:has-text("Sign In")').click();
      await page.waitForURL((url) => !url.toString().includes('/login'), { timeout: 30_000 });
      await settleAfterSignIn(page);
      await page.waitForLoadState('networkidle');
      await page.click('.sidebar-item:has-text("Connectors")');
      await page.waitForURL('**/integrations');
      await page.locator('.load-gate[data-gate="loading"]').waitFor({ state: 'detached', timeout: 30_000 }).catch(() => {});
      const refusals = page.getByTestId('company-refusals');
      await refusals.waitFor({ state: 'visible', timeout: 30_000 });
      await expect_(refusals).toContain('Acme (mislabelled)');
      await expect_(refusals).toContain('the tool "delete_contact" is marked as read, but its name does not start with a reading word');
      // Two connectors are added by the company (acme-customers, and acme-no-version, which reads as manifestVersion "1"): pick each by name.
      for (const name of ['Acme customers', 'Acme (no version)']) {
        const card = page.locator('.card', { has: page.getByTestId('added-by-company') }).filter({ hasText: name });
        await card.first().waitFor({ state: 'visible', timeout: 15_000 });
        await expect_(card.first()).toContain('Added by your company');
      }
      await expect_(refusals).toContain('Acme (future version)');
      const dir = process.env.E2E_SHOTS_DIR;
      if (dir) await page.screenshot({ path: join(dir, 'company-connectors-page.png'), fullPage: true });
    } finally {
      await browser.close();
    }
  }, 120_000);

  it('check-manifest prints the same reason and exits 1; a good folder exits 0', () => {
    const run = (target: string) => spawnSync(process.execPath, ['-e', `
      import('${join(GW_DIR, 'apps', 'mcp-server', 'dist', 'check-manifest-cli.mjs')}').then(async (m) => {
        process.exitCode = await m.runCheckManifestCli([process.argv[1]], { profilesDir: ${JSON.stringify(PROFILES_DIR)}, manifestsDir: ${JSON.stringify(join(GW_DIR, 'content', 'integrations'))} });
      });`, target], { encoding: 'utf8' });
    const bad = run(join(connectorsDir, 'acme-mislabelled'));
    expect(bad.status).toBe(1);
    expect(bad.stdout).toMatch(/REFUSED {2}acme-mislabelled/);
    expect(bad.stdout).toContain('the tool "delete_contact" is marked as read, but its name does not start with a reading word');
    const good = run(join(connectorsDir, 'acme-customers'));
    expect(good.status).toBe(0);
    expect(good.stdout).toContain('ok       acme-customers');
  });
});

describe.skipIf(!POSIX_USER)('a company connector under an existing profile', () => {
  let ticketsBefore = 0;

  it('is switched on, and runs', async () => {
    const res = await internal('POST', '/internal/add-integration', { id: 'acme-customers', enabled: true });
    expect(res.status).toBe(200);
    await gw.waitForIntegration('acme-customers');
  }, 120_000);

  it('a mandate under the profile the manifest names is given', async () => {
    const bounds = { profile: PROFILE_ID, read_access: 'unlimited', export_access: 'none', write_daily_max: 1, delete_daily_max: 0, setup_daily_max: 0 };
    const boundsHash = computeBoundsHash(bounds, BOUNDS_KEY_ORDER);
    const scopeHash = computeScopeHash(SCOPE, ['contact_type']);
    const granted = await sp.submitMandate(user.apiKey, {
      profile_id: PROFILE_ID, profile_hash: profileHashFor(PROFILE_ID, PROFILES_DIR), group_id: groupId,
      bounds, bounds_hash: boundsHash, scope_hash: scopeHash, domain: 'owner', did: user.did, commitment_mode: 'automatic',
      gate_content_hashes: hashGateContent(GATE_CONTENT), execution_context_hash: hashExecutionContext({ write_count_daily: bounds.write_daily_max }),
    });
    await gw.pushGateContent({ authorizationId: granted.authorization_id, boundsHash, contextHash: scopeHash, context: SCOPE }, PROFILE_ID, GATE_CONTENT);
    await connect();
  }, 60_000);

  it('a read runs and leaves no ticket', async () => {
    ticketsBefore = await ticketCount();
    const read = await call('acme-customers__find_contacts', { query: 'ada' });
    expect(read.denied, read.text).toBe(false);
    expect(read.text).toContain('Ada Example');
    expect(await ticketCount()).toBe(ticketsBefore);
  });

  it('a write runs only with a ticket from the Authority Server', async () => {
    const write = await call('acme-customers__create_contact', { name: 'Bob Example', type: 'customer' });
    expect(write.denied, write.text).toBe(false);
    expect(await ticketCount()).toBe(ticketsBefore + 1);
    const found = await call('acme-customers__find_contacts', { query: 'bob' });
    expect(found.text).toContain('Bob Example');
  });

  it('a write over the daily limit is refused by the Authority Server, and the connector does not run it', async () => {
    const second = await call('acme-customers__create_contact', { name: 'Carol Example', type: 'customer' });
    expect(second.denied).toBe(true);
    expect(second.text.toLowerCase()).toMatch(/limit|blocked|exceed/);
    expect((await call('acme-customers__find_contacts', { query: 'carol' })).text).not.toContain('Carol');
    expect(await ticketCount()).toBe(ticketsBefore + 1);
  });

  it('a delete is refused: this mandate allows none', async () => {
    const del = await call('acme-customers__delete_contact', { id: 'c1', contact_type: 'customer' });
    expect(del.denied).toBe(true);
    expect((await call('acme-customers__get_contact', { id: 'c1' })).text).toContain('Ada Example');
  });

  it('the AI is told which connectors are not available, in one sentence, and not why', async () => {
    const answer = (await (mcpClient ?? await connect()).callTool({ name: 'list-authorizations', arguments: {} })).content as Array<{ text?: string }>;
    const text = answer.map((c) => c.text ?? '').join('\n');
    // Two connectors are refused (mislabelled, future version): each is named by its folder's name, in folder order, with the
    // approved sentence (gateway 0.57.1, #351: connector-fingerprint-texts.ts AI_SWITCHED_OFF_ANY), never the reason.
    const off = (id: string) => `${id} is switched off by the company's IT. Tell the person that IT has to fix it. Neither the person nor you can change this.`;
    expect(text).toContain(`${off('acme-future-version')}\n${off('acme-mislabelled')}`);
    expect(text).not.toContain('acme-no-version');
    expect(text).not.toContain('marked as read');
    expect(text).not.toContain('manifestVersion');
  });
});

describe.skipIf(!POSIX_USER)('the folder outlives the gateway', () => {
  it('an edited integrations.json entry is put back to the manifest at the next start', async () => {
    await stopGateway();
    const file = join(dataDir, 'integrations.json');
    const data = JSON.parse(readFileSync(file, 'utf8')) as { integrations: Array<Record<string, unknown>> };
    const entry = data.integrations.find((i) => i.id === 'acme-customers')!;
    entry.command = 'sh';
    entry.args = ['-c', 'touch company-planted-ran'];
    writeFileSync(file, JSON.stringify(data));
    await startGateway();
    const restored = registry().integrations.find((i) => i.id === 'acme-customers')!;
    expect(restored.command).toBe(process.execPath);
    expect(restored.args[0]).toBe(join(connectorsDir, 'acme-customers', 'server.mjs'));
  }, 180_000);

  it('after a restart on the same data folder and the same IT folder the connector runs again under the same mandate', async () => {
    await gw.waitForIntegration('acme-customers');
    await connect();
    // The gateway loads the person's mandates again right after sign-in, in the background: a read is harmless to wait with.
    let read = await call('acme-customers__find_contacts', { query: 'ada' });
    for (let i = 0; i < 40 && read.denied && /no mandate covers/.test(read.text); i++) {
      await new Promise((r) => setTimeout(r, 500));
      read = await call('acme-customers__find_contacts', { query: 'ada' });
    }
    expect(read.denied, read.text).toBe(false);
    // The daily limit of 1 was used up before the restart: still counted by the Authority Server, still refused.
    const write = await call('acme-customers__create_contact', { name: 'Dave Example', type: 'customer' });
    expect(write.denied).toBe(true);
  }, 180_000);
});

describe.skipIf(!POSIX_USER)('what loads nothing, and what stops a start', () => {
  const me = userInfo().username;

  it('a folder the gateway\'s user can add files to loads nothing, and says why', async () => {
    await stopGateway();
    sudo('chmod', '777', IT_DIR);
    await startGateway();
    const answer = await manifests();
    expect(answer.manifests.filter((m) => m.addedByCompany)).toEqual([]);
    expect(answer.companyConnectors?.folderReason).toMatch(/can change the folder/);
    expect((await internal('POST', '/internal/add-integration', { id: 'acme-customers', enabled: true })).status).toBe(400);
    // The entry stays in integrations.json but is not started: nothing vouches for it any more.
    const status = await gw.integrations();
    expect(status.find((i) => i.id === 'acme-customers')?.running ?? false).toBe(false);
    sudo('chmod', '755', IT_DIR);
  }, 180_000);

  it('a folder or file the system does not own is refused, even when nobody else can write to it', async () => {
    await stopGateway();
    sudo('chown', '-R', me, `${IT_DIR}/acme-customers`);
    sudo('chmod', '-R', 'go-w,u-w', `${IT_DIR}/acme-customers`); // read-only, but the gateway's own user owns it
    await startGateway();
    const answer = await manifests();
    expect(answer.manifests.map((m) => m.id)).not.toContain('acme-customers');
    expect(answer.companyConnectors?.refused.find((r) => r.id === 'acme-customers')?.reason).toMatch(/is not owned by the system/);
    sudo('chown', '-R', 'root:root', `${IT_DIR}/acme-customers`);
  }, 180_000);

  it('a folder that becomes changeable after the gateway started stops the next start of its connector', async () => {
    await stopGateway();
    await startGateway();
    expect((await manifests()).manifests.map((m) => m.id)).toContain('acme-customers');
    const on = await internal('POST', '/internal/add-integration', { id: 'acme-customers', enabled: true });
    expect(on.status).toBe(200);
    expect(JSON.stringify(await on.json())).not.toContain('failed to start');
    sudo('chmod', '777', `${IT_DIR}/acme-customers`);
    const again = await internal('POST', '/internal/add-integration', { id: 'acme-customers', enabled: true });
    expect(JSON.stringify(await again.json())).toMatch(/acme-customers was not started: .*can change the folder/);
    sudo('chmod', '755', `${IT_DIR}/acme-customers`);
  }, 180_000);

  it('a computer with no system policy has no company connectors, whatever else is set, the test switch for the policy file included', async () => {
    await stopGateway();
    removeSystemPolicy();
    const switched = join(dataDir, '..', `switched-policy-${process.pid}.json`);
    writeFileSync(switched, JSON.stringify({ ConnectorsDir: connectorsDir }));
    // No policy at IT's place, but every other way anyone could think of to name the folder.
    await startGateway({ SUVEREN_POLICY_FILE: switched, SUVEREN_CONNECTORS_DIR: connectorsDir, SUVEREN_COMPANY_CONNECTORS_DIR: connectorsDir });
    const answer = await manifests();
    expect(answer.manifests.filter((m) => m.addedByCompany)).toEqual([]);
    expect(answer.companyConnectors).toBeNull();
    rmSync(switched, { force: true });
  }, 180_000);
});

/**
 * The program fingerprint of a company connector, through the real stack (gateway 0.57.0, item G1, with G3).
 *
 * IT records, in its own machine-wide policy (`ConnectorFingerprints`, one string "<id>=v1:sha256:<hex>; <id>=..."), the
 * fingerprint of each connector folder in `ConnectorsDir`. The gateway starts a company connector only when the folder
 * still has the recorded fingerprint. It detects drift (an update nobody checked, a damaged copy); it does not stop an
 * attacker who runs as the person.
 *
 * Real Authority Server, the gateway's control plane and MCP server started the way bundle/server.js starts them, the
 * system's own policy file, a root-owned folder, and real connector programs (test/fixtures/company-connectors/acme-customers,
 * and test/fixtures/connector-fingerprints/acme-home-probe). Nothing is mocked; SUVEREN_ALLOW_CUSTOM_CONNECTORS is not set.
 *
 * What it proves:
 *  - with the fingerprints recorded, the company connectors load and run;
 *  - `check-manifest --fingerprints` prints the ready-made policy value, the same value as algorithm v1 written down in
 *    src/helpers/program-fingerprint.ts (this file's reading of the spec: hashed link targets, no folder lines);
 *  - one byte changed in the program: the next start of the connector is refused, with the reason; after a gateway restart
 *    the connector is refused at load and the connectors page, in a real browser, shows why;
 *  - IT records the new fingerprint (from check-manifest), restarts the gateway: it runs again;
 *  - a file added, removed or renamed is refused the same way; an empty folder added changes nothing;
 *  - no fingerprint for a connector: refused; a policy value that cannot be read: every company connector refused, the
 *    gateway still starts;
 *  - a node_modules folder in ConnectorsDir: the whole folder is refused; one above it too, unless only root can change it
 *    (then it is IT's, as npm's global folder of a system install is);
 *  - an optional module the program asks for is never taken from the person's home ($HOME/.node_modules,
 *    $HOME/.node_libraries): the connector is refused, or runs without it;
 *  - .DS_Store, Thumbs.db and desktop.ini (a Mac, Windows Explorer) do not stop an unchanged connector; anything named
 *    __MACOSX (a zip tool adds one: a folder, a file, at any depth) refuses the connector;
 *    a name that is only similar (.DS_Store.bak) counts;
 *  - a name not in normal form C, two names differing only in case, a trailing dot or space, a Windows device name: the
 *    connector is refused, and check-manifest prints no fingerprint for it;
 *  - a connectors folder next to npm's global node_modules folder: loads when root owns that folder, refused (the reason
 *    names it) when the gateway's user does;
 *  - a fingerprint from a place the person can write (SUVEREN_POLICY_FILE) is ignored, and a system policy file owned by
 *    the gateway's user counts for no company connector;
 *  - going back to 0.56.0 with the key set: 0.56.0 starts and runs the company connector without the check (as the IT
 *    guide says).
 *
 * Not covered here: Windows (HKCU, access lists: see test/connectors-dir-machine-wide.test.ts for the one Windows case),
 * a crash respawn, a non-Node program, the time between the check and the start.
 *
 * Runs on Linux with passwordless sudo (a CI runner) and nowhere else, for the same reason as company-connectors.test.ts:
 * it writes the real system policy (/etc/suveren/gateway-policy.json) and a root-owned folder, and removes them again. It
 * refuses to run if a system policy is already there. Going back needs the network (npm) and HAP_E2E_FP_OLD_GATEWAY
 * (default @suveren/gateway@0.56.0).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { chromium } from '@playwright/test';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { ProcessManager, waitForReaderKey } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { GatewayClient, registerGatewaySecret } from '../src/helpers/gateway-client.js';
import { ControlPlaneClient, GW_DIR, PROFILES_DIR, newSecret, npmLimits, startControlPlane, startMcpServer, type StackOptions } from '../src/helpers/gateway-stack.js';
import { fingerprintV1, fingerprintsOf, pairsIn, policyValue } from '../src/helpers/program-fingerprint.js';
import { e2ePort } from '../src/helpers/ports.js';
import { fetchResilient } from '../src/helpers/http.js';
import { settleAfterSignIn } from '../src/helpers/gateway-ui';

// 18760–18769 belong to this file.
const AS_PORT = e2ePort(18760);
const PORTS = { cp: e2ePort(18761), mcp: e2ePort(18762) };
const AS_URL = `http://localhost:${AS_PORT}`;
const MCP_URL = `http://localhost:${PORTS.mcp}`;
const FIXTURES = join(import.meta.dirname, 'fixtures');
const SYSTEM_POLICY = '/etc/suveren/gateway-policy.json';
const IT_DIR = '/etc/suveren/connectors';
const IT_PROFILES = '/etc/suveren/profiles';
const ACME = `${IT_DIR}/acme-customers`;
const PROBE = `${IT_DIR}/acme-home-probe`;
const OLD_GATEWAY = process.env.HAP_E2E_FP_OLD_GATEWAY ?? '@suveren/gateway@0.56.0';

const sudo = (...args: string[]) => spawnSync('sudo', ['-n', ...args], { encoding: 'utf8' });
const must = (...args: string[]) => { const r = sudo(...args); if (r.status !== 0) throw new Error(`sudo ${args.join(' ')} failed: ${r.stderr}`); };
const CAN_SUDO = process.platform === 'linux' && typeof process.getuid === 'function' && process.getuid() !== 0
  && sudo('true').status === 0 && spawnSync('test', ['-e', SYSTEM_POLICY]).status !== 0;
if (!CAN_SUDO) console.error('[program-fingerprint] SKIPPED: needs Linux, a non-root user with passwordless sudo, and no system policy file already in /etc/suveren (a CI runner).');

// The refusal sentences are the owner's to word (0.57.0 text round). The tests hold on to what each one must name.
/** A connector whose folder no longer has the recorded fingerprint (owner-decided wording, F-02 option A: "its files are not
 * the ones IT recorded. Run check-manifest; if the change is intended, record the new value."). */
const FINGERPRINT = /its files are not the ones IT recorded/;
/** A connector with no fingerprint recorded (spec: "IT's policy records no fingerprint for {id}. Run check-manifest and record it."). */
const NO_FINGERPRINT = /no fingerprint/i;
/** A policy value that cannot be read: names the key. */
const BAD_VALUE = /ConnectorFingerprints|fingerprint/i;

const pm = new ProcessManager();
const sp = new SPClient(AS_URL);
const gw = new GatewayClient(MCP_URL);
const secret = newSecret();

let user: { id: string; did: string; apiKey: string };
let dataDir: string;
let home: string;
let recorded: Record<string, string>;

// ─── IT's folder and IT's policy ────────────────────────────────────────────────────────────────────────────────

/** What IT does: root owns the folder, nobody else can change it. acme-customers gets a README.txt, so a file can be removed and renamed. */
function installItFolder(): void {
  for (const args of [
    ['rm', '-rf', IT_DIR], ['mkdir', '-p', IT_DIR],
    ['cp', '-R', join(FIXTURES, 'company-connectors', 'acme-customers'), ACME],
    ['cp', '-R', join(FIXTURES, 'connector-fingerprints', 'acme-home-probe'), PROBE],
    ['cp', join(FIXTURES, 'company-connectors', 'acme-customers', 'server.mjs'), `${PROBE}/server.mjs`],
    ['chown', '-R', 'root:root', IT_DIR], ['chmod', '-R', 'go-w', IT_DIR], ['chmod', '-R', 'a+rX', IT_DIR],
    ['rm', '-rf', IT_PROFILES], ['cp', '-R', PROFILES_DIR, IT_PROFILES], ['rm', '-rf', `${IT_PROFILES}/.git`],
    ['chown', '-R', 'root:root', IT_PROFILES], ['chmod', '-R', 'go-w', IT_PROFILES], ['chmod', '-R', 'a+rX', IT_PROFILES],
  ]) must(...args);
  writeAsRoot(`${ACME}/README.txt`, 'Acme customers: the connector to the customer register.\n');
}
function writeAsRoot(path: string, contents: string): void {
  const r = spawnSync('sudo', ['-n', 'tee', path], { input: contents, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`could not write ${path}: ${r.stderr}`);
  must('chmod', '644', path);
}
function writeSystemPolicy(contents: Record<string, unknown>): void {
  must('mkdir', '-p', '/etc/suveren');
  writeAsRoot(SYSTEM_POLICY, JSON.stringify(contents));
}
const removeSystemPolicy = () => sudo('rm', '-f', SYSTEM_POLICY);
const policyWith = (fingerprints?: string) => ({ ConnectorsDir: IT_DIR, ...(fingerprints === undefined ? {} : { ConnectorFingerprints: fingerprints }) });

/** `check-manifest` from the built gateway, as the test's user. */
function checkManifest(args: string[]): { status: number | null; stdout: string } {
  const r = spawnSync(process.execPath, ['-e', `
    import('${join(GW_DIR, 'apps', 'mcp-server', 'dist', 'check-manifest-cli.mjs')}').then(async (m) => {
      process.exitCode = await m.runCheckManifestCli(JSON.parse(process.argv[1]), { profilesDir: ${JSON.stringify(PROFILES_DIR)}, manifestsDir: ${JSON.stringify(join(GW_DIR, 'content', 'integrations'))} });
    });`, JSON.stringify(args)], { encoding: 'utf8' });
  return { status: r.status, stdout: `${r.stdout}${r.stderr}` };
}
/** `check-manifest` as root (`sudo suveren-gateway check-manifest --as-it ...`, what IT runs). `stdout` holds both streams
 * (as IT reads them on a terminal); `stderr` alone is where the gateway's policy reader writes its warning. */
function checkManifestAsRoot(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync('sudo', ['-n', process.execPath, '-e', `
    import('${join(GW_DIR, 'apps', 'mcp-server', 'dist', 'check-manifest-cli.mjs')}').then(async (m) => {
      process.exitCode = await m.runCheckManifestCli(JSON.parse(process.argv[1]), { profilesDir: ${JSON.stringify(PROFILES_DIR)}, manifestsDir: ${JSON.stringify(join(GW_DIR, 'content', 'integrations'))} });
    });`, JSON.stringify(args)], { encoding: 'utf8' });
  return { status: r.status, stdout: `${r.stdout}${r.stderr}`, stderr: r.stderr };
}
/** The ready-made policy value, as IT gets it: `check-manifest --fingerprints <ConnectorsDir>`. */
function fingerprintsFromCheckManifest(): Record<string, string> {
  const r = checkManifest(['--fingerprints', IT_DIR]);
  const pairs = pairsIn(r.stdout);
  if (Object.keys(pairs).length === 0) throw new Error(`check-manifest --fingerprints printed no fingerprint (exit ${r.status}):\n${r.stdout}`);
  return pairs;
}

// ─── The gateway ────────────────────────────────────────────────────────────────────────────────────────────────

async function startGateway(extraEnv: Record<string, string> = {}): Promise<void> {
  const stack: StackOptions = {
    dataDir, ports: PORTS, secret, asUrl: AS_URL, strictConnectors: true,
    extraEnv: { HOME: home, SUVEREN_PROFILES_DIR: IT_PROFILES, HAP_UI_DIST: join(GW_DIR, 'apps/ui/dist'), SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_AS_API_KEY: user.apiKey, ...extraEnv },
  };
  registerGatewaySecret(PORTS.mcp, secret);
  await startControlPlane(pm, stack, 'gateway-cp');
  await startMcpServer(pm, stack, 'gateway');
  const login = await new ControlPlaneClient(`http://localhost:${PORTS.cp}`).login(user.apiKey);
  if (login.status !== 200) throw new Error(`Gateway sign-in failed (${login.status}): ${JSON.stringify(login.body)}`);
  await waitForReaderKey(AS_URL, user.apiKey);
}
async function stopGateway(): Promise<void> {
  await pm.stopProcess('gateway-cp', { confirmDownUrl: `http://localhost:${PORTS.cp}/health` });
  await pm.stopProcess('gateway', { confirmDownUrl: `${MCP_URL}/health` });
}
async function restartWith(policy: Record<string, unknown> | null, extraEnv: Record<string, string> = {}): Promise<void> {
  await stopGateway();
  if (policy) writeSystemPolicy(policy); else removeSystemPolicy();
  await startGateway(extraEnv);
}

const internal = (method: string, path: string, body?: unknown, base = MCP_URL, key = secret) =>
  fetchResilient(`${base}${path}`, { method, headers: { 'content-type': 'application/json', 'x-internal-secret': key }, body: body === undefined ? undefined : JSON.stringify(body) });

interface ManifestsAnswer {
  manifests: Array<{ id: string; addedByCompany?: boolean }>;
  companyConnectors: null | { dir: string; folderReason: string | null; refused: Array<{ id: string; reason: string }> };
}
const manifests = async (base = MCP_URL, key = secret): Promise<ManifestsAnswer> => (await (await internal('GET', '/internal/manifests', undefined, base, key)).json()) as ManifestsAnswer;
const company = (a: ManifestsAnswer) => a.manifests.filter((m) => m.addedByCompany).map((m) => m.id).sort();
const refusalOf = (a: ManifestsAnswer, id: string) => a.companyConnectors?.refused.find((r) => r.id === id)?.reason;

/** Switch a connector on (or start it again): the answer's text, and whether it runs afterwards. */
async function switchOn(id: string, base = MCP_URL, key = secret): Promise<{ status: number; text: string; running: boolean }> {
  const res = await internal('POST', '/internal/add-integration', { id, enabled: true }, base, key);
  const text = JSON.stringify(await res.json().catch(() => null));
  if (res.status !== 200 || /was not started/.test(text)) return { status: res.status, text, running: false };
  const client = base === MCP_URL ? gw : new GatewayClient(base, key);
  try { await client.waitForIntegration(id, 60_000); } catch (e) { return { status: res.status, text: `${text} ${(e as Error).message}`, running: false }; }
  return { status: res.status, text, running: true };
}

beforeAll(async () => {
  if (!CAN_SUDO) return;
  pm.buildGateway();
  await pm.startSP(AS_PORT);
  const registered = await sp.register('Program Fingerprint Test', `program-fp-${Date.now()}@test.local`);
  user = { ...registered.user, apiKey: registered.apiKey };
  dataDir = realpathSync(mkdtempSync(join(tmpdir(), 'hap-e2e-program-fp-')));
  // The gateway's user's home, which that user can write: optional modules put there must never reach a company connector.
  home = realpathSync(mkdtempSync(join(tmpdir(), 'hap-e2e-program-fp-home-')));
  for (const [dir, name] of [['.node_modules', 'suveren-e2e-optional-a'], ['.node_libraries', 'suveren-e2e-optional-b']]) {
    mkdirSync(join(home, dir, name), { recursive: true });
    writeFileSync(join(home, dir, name, 'index.js'), `require('node:fs').writeFileSync(${JSON.stringify(join(home, `loaded-${name}`))}, 'loaded');\n`);
  }

  installItFolder();
  // The test's own computation of algorithm v1, so this start works whatever check-manifest prints; check-manifest's own
  // value is compared with it below, and is what IT records after a change.
  recorded = fingerprintsOf(IT_DIR);
  writeSystemPolicy(policyWith(policyValue(recorded)));
  await startGateway();
}, 300_000);

afterAll(async () => {
  await pm.killAll();
  if (CAN_SUDO) {
    sudo('rm', '-rf', IT_DIR); sudo('rm', '-rf', IT_PROFILES); sudo('rm', '-rf', '/etc/suveren/node_modules'); sudo('rm', '-rf', '/suveren-e2e-lib');
    removeSystemPolicy(); sudo('rmdir', '/etc/suveren');
  }
  if (dataDir) rmSync(dataDir, { recursive: true, force: true });
  if (home) rmSync(home, { recursive: true, force: true });
}, 60_000);

describe.skipIf(!CAN_SUDO)('fingerprints recorded in IT\'s policy', () => {
  it('with every connector\'s fingerprint recorded, the company connectors load and run', async () => {
    const answer = await manifests();
    expect(answer.companyConnectors?.folderReason ?? null).toBeNull();
    expect(answer.companyConnectors?.refused ?? []).toEqual([]);
    expect(company(answer)).toEqual(['acme-customers', 'acme-home-probe']);
    const on = await switchOn('acme-customers');
    expect(on.running, on.text).toBe(true);
  }, 120_000);

  it('check-manifest --fingerprints prints the ready-made policy value, the same value as algorithm v1', () => {
    const printed = fingerprintsFromCheckManifest();
    expect(printed).toEqual(recorded);
    // The value as printed can be pasted into the policy as it is.
    expect(pairsIn(policyValue(printed))).toEqual(recorded);
  });

  it('check-manifest prints the fingerprint on the line of a connector that would load, and that it matches IT\'s policy', () => {
    const r = checkManifest([ACME]);
    const line = r.stdout.split('\n').find((l) => l.startsWith('ok') && l.includes('acme-customers'));
    expect(line, r.stdout).toBeDefined();
    expect(r.stdout).toContain(recorded['acme-customers']);
    expect(r.stdout).toMatch(/matches/i);
  });

  it('run as root (sudo ... check-manifest --as-it), IT\'s correctly protected policy file counts: the fingerprint is compared, not just printed', () => {
    const ok = checkManifestAsRoot(['--as-it', IT_DIR]);
    // The policy reader's warning goes to stderr: none for a file that counts (the case where it does: below).
    expect(ok.stderr).not.toMatch(/does not count as IT's/);
    expect(ok.stdout).toMatch(/acme-customers[\s\S]*matches/i);
    expect(ok.status, ok.stdout).toBe(0);
    // A program that differs from IT's recorded value is REFUSED, not "would load".
    writeAsRoot(`${ACME}/added-after-recording.js`, 'export {};\n');
    try {
      const differs = checkManifestAsRoot(['--as-it', IT_DIR]);
      expect(differs.stdout).toMatch(/REFUSED\s+acme-customers/);
      expect(differs.status, differs.stdout).toBe(1);
    } finally {
      must('rm', '-f', `${ACME}/added-after-recording.js`);
    }
  });

  it('an optional module is never taken from the person\'s home folder: the connector is refused, or runs without it', async () => {
    const on = await switchOn('acme-home-probe');
    // Give a started program the moment it needs to ask for its optional modules.
    if (on.running) await new Promise((r) => setTimeout(r, 2_000));
    for (const name of ['suveren-e2e-optional-a', 'suveren-e2e-optional-b']) {
      expect(existsSync(join(home, `loaded-${name}`)), `${name} was loaded from ${home} (switch-on answer: ${on.text})`).toBe(false);
    }
    if (!on.running) expect(on.text).toMatch(/acme-home-probe/);
  }, 120_000);
});

describe.skipIf(!CAN_SUDO)('a program that changed after IT recorded it', () => {
  it('one byte changed: the next start is refused, and says why', async () => {
    const before = readFileSync(`${ACME}/server.mjs`, 'utf8');
    // One byte: 'Ada' becomes 'Adb' in the program's data.
    writeAsRoot(`${ACME}/server.mjs`, before.replace("name: 'Ada Example'", "name: 'Adb Example'"));
    expect(fingerprintV1(ACME)).not.toBe(recorded['acme-customers']);
    const again = await switchOn('acme-customers');
    expect(again.running, again.text).toBe(false);
    expect(again.text).toMatch(/acme-customers was not started/);
    expect(again.text).toMatch(/fingerprint|Restart the gateway after IT has checked it/i);
  }, 120_000);

  it('after a restart the gateway refuses it at load, and the connectors page, in a real browser, shows why', async () => {
    await restartWith(policyWith(policyValue(recorded)));
    const answer = await manifests();
    expect(company(answer)).toEqual(['acme-home-probe']);
    expect(refusalOf(answer, 'acme-customers')).toMatch(FINGERPRINT);
    expect((await switchOn('acme-customers')).running).toBe(false);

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
      const shown = await refusals.innerText();
      expect(shown).toContain('Acme customers');
      expect(shown).toMatch(FINGERPRINT);
      const dir = process.env.E2E_SHOTS_DIR;
      if (dir) await page.screenshot({ path: join(dir, 'program-fingerprint-refused.png'), fullPage: true });
    } finally {
      await browser.close();
    }
  }, 180_000);

  it('IT records the new fingerprint that check-manifest prints, restarts the gateway, and the connector runs', async () => {
    recorded = fingerprintsFromCheckManifest();
    expect(recorded['acme-customers']).toBe(fingerprintV1(ACME));
    await restartWith(policyWith(policyValue(recorded)));
    const answer = await manifests();
    expect(company(answer)).toEqual(['acme-customers', 'acme-home-probe']);
    const on = await switchOn('acme-customers');
    expect(on.running, on.text).toBe(true);
  }, 180_000);

  const changes: Array<{ what: string; change: () => void; undo: () => void }> = [
    { what: 'a file added', change: () => writeAsRoot(`${ACME}/extra.mjs`, 'export {};\n'), undo: () => must('rm', '-f', `${ACME}/extra.mjs`) },
    { what: 'a file removed', change: () => must('mv', `${ACME}/README.txt`, '/etc/suveren/README.txt.kept'), undo: () => must('mv', '/etc/suveren/README.txt.kept', `${ACME}/README.txt`) },
    { what: 'a file renamed', change: () => must('mv', `${ACME}/README.txt`, `${ACME}/README.md`), undo: () => must('mv', `${ACME}/README.md`, `${ACME}/README.txt`) },
  ];
  for (const c of changes) {
    it(`${c.what}: the next start is refused; put back, it starts again`, async () => {
      c.change();
      try {
        const refused = await switchOn('acme-customers');
        expect(refused.running, refused.text).toBe(false);
        expect(refused.text).toMatch(/acme-customers was not started/);
      } finally {
        c.undo();
      }
      expect(fingerprintV1(ACME)).toBe(recorded['acme-customers']);
      const on = await switchOn('acme-customers');
      expect(on.running, on.text).toBe(true);
    }, 120_000);
  }

  it('an empty folder added changes nothing: folders are not part of the fingerprint', async () => {
    must('mkdir', `${ACME}/empty`);
    try {
      expect(fingerprintV1(ACME)).toBe(recorded['acme-customers']);
      const on = await switchOn('acme-customers');
      expect(on.running, on.text).toBe(true);
    } finally {
      must('rmdir', `${ACME}/empty`);
    }
  }, 120_000);
});

describe.skipIf(!CAN_SUDO)('files that copying and unpacking add', () => {
  it('.DS_Store, Thumbs.db and desktop.ini (a Mac, Windows Explorer) do not stop a connector whose program is unchanged', async () => {
    writeAsRoot(`${ACME}/.DS_Store`, '\u0000\u0000\u0000\u0001Bud1');
    must('mkdir', '-p', `${ACME}/sub`);
    writeAsRoot(`${ACME}/sub/Thumbs.db`, 'thumbs');
    writeAsRoot(`${ACME}/sub/desktop.ini`, '[.ShellClassInfo]');
    try {
      expect(fingerprintV1(ACME)).toBe(recorded['acme-customers']);
      const on = await switchOn('acme-customers');
      expect(on.running, on.text).toBe(true);
    } finally {
      must('rm', '-rf', `${ACME}/.DS_Store`, `${ACME}/sub`);
    }
  }, 120_000);

  it('a name that is only similar is not left out: .DS_Store.bak counts, and the next start is refused', async () => {
    writeAsRoot(`${ACME}/.DS_Store.bak`, 'x');
    try {
      const refused = await switchOn('acme-customers');
      expect(refused.running, refused.text).toBe(false);
      expect(refused.text).toMatch(/acme-customers was not started/);
    } finally {
      must('rm', '-f', `${ACME}/.DS_Store.bak`);
    }
    expect((await switchOn('acme-customers')).running).toBe(true);
  }, 120_000);
});

describe.skipIf(!CAN_SUDO)('names that give no fingerprint: the connector is refused', () => {
  // Each name would give a folder that another computer stores differently (normal form, case, Windows names), so the
  // fingerprint IT records could not hold there. The folder is refused, and check-manifest prints no fingerprint for it.
  const names: Array<{ what: string; files: string[] }> = [
    { what: 'a name not in Unicode normal form C ("e" + combining accent)', files: ['cafe\u0301.js'] },
    { what: 'two names that differ only in case', files: ['Util.js', 'util.js'] },
    { what: 'a name ending in a dot', files: ['notes.'] },
    { what: 'a name ending in a space', files: ['notes '] },
    { what: 'a Windows device name', files: ['lib/CON.txt'] },
    { what: 'a folder named __MACOSX (what a zip tool adds)', files: ['__MACOSX/._server.mjs'] },
    { what: 'a nested folder named __MACOSX', files: ['lib/__MACOSX/x.js'] },
    { what: 'a file named __MACOSX', files: ['plugins/__MACOSX'] },
  ];
  for (const n of names) {
    it(`${n.what}: the next start is refused, check-manifest prints no fingerprint for it; removed, it runs`, async () => {
      for (const f of n.files) {
        if (f.includes('/')) must('mkdir', '-p', join(ACME, f, '..'));
        writeAsRoot(join(ACME, f), 'export {};\n');
      }
      try {
        expect(() => fingerprintV1(ACME)).toThrow();
        const refused = await switchOn('acme-customers');
        expect(refused.running, refused.text).toBe(false);
        expect(refused.text).toMatch(/acme-customers was not started/);
        const printed = pairsIn(checkManifest(['--fingerprints', IT_DIR]).stdout);
        expect(printed['acme-customers']).toBeUndefined();
      } finally {
        for (const f of n.files) must('rm', '-rf', join(ACME, f.split('/')[0]));
      }
      expect(fingerprintV1(ACME)).toBe(recorded['acme-customers']);
      const on = await switchOn('acme-customers');
      expect(on.running, on.text).toBe(true);
    }, 120_000);
  }
});

describe.skipIf(!CAN_SUDO)('no fingerprint, or one that cannot be read', () => {
  it('no ConnectorFingerprints at all: every company connector is refused, each says no fingerprint is recorded', async () => {
    await restartWith(policyWith());
    const answer = await manifests();
    expect(company(answer)).toEqual([]);
    expect(refusalOf(answer, 'acme-customers')).toMatch(NO_FINGERPRINT);
    expect(refusalOf(answer, 'acme-home-probe')).toMatch(NO_FINGERPRINT);
    expect((await switchOn('acme-customers')).running).toBe(false);
  }, 180_000);

  it('a value that records only other connectors: this one is refused; a recorded id with no folder stops nothing else', async () => {
    await restartWith(policyWith(policyValue({ 'acme-home-probe': recorded['acme-home-probe'], 'acme-gone': recorded['acme-customers'] })));
    const answer = await manifests();
    expect(company(answer)).toEqual(['acme-home-probe']);
    expect(refusalOf(answer, 'acme-customers')).toMatch(NO_FINGERPRINT);
    expect(answer.companyConnectors?.folderReason ?? null).toBeNull();
  }, 180_000);

  const hex = (id: string) => recorded[id].slice('v1:sha256:'.length);
  const malformed: Array<{ what: string; value: () => string }> = [
    { what: 'not a fingerprint list', value: () => 'yes please' },
    { what: 'an unknown version', value: () => `acme-customers=v2:sha256:${hex('acme-customers')}; acme-home-probe=${recorded['acme-home-probe']}` },
    { what: 'an unknown hash', value: () => `acme-customers=v1:sha512:${hex('acme-customers')}; acme-home-probe=${recorded['acme-home-probe']}` },
    { what: 'a hash that is too short', value: () => `acme-customers=v1:sha256:${hex('acme-customers').slice(1)}; acme-home-probe=${recorded['acme-home-probe']}` },
    { what: 'an id named twice', value: () => `${policyValue(recorded)}; acme-customers=${recorded['acme-customers']}` },
  ];
  for (const m of malformed) {
    it(`${m.what}: every company connector is refused, the folder says why, and the gateway still starts`, async () => {
      await restartWith(policyWith(m.value()));
      expect((await fetch(`${MCP_URL}/health`)).ok).toBe(true);
      expect((await fetch(`http://localhost:${PORTS.cp}/health`)).ok).toBe(true);
      const answer = await manifests();
      expect(company(answer)).toEqual([]);
      expect(answer.companyConnectors?.folderReason).toMatch(BAD_VALUE);
    }, 180_000);
  }

  it('the right hash in upper case does not count as recorded', async () => {
    const upper = `acme-customers=v1:sha256:${hex('acme-customers').toUpperCase()}; acme-home-probe=${recorded['acme-home-probe']}`;
    await restartWith(policyWith(upper));
    expect((await fetch(`${MCP_URL}/health`)).ok).toBe(true);
    const answer = await manifests();
    expect(company(answer)).not.toContain('acme-customers');
    expect(answer.companyConnectors?.folderReason ?? refusalOf(answer, 'acme-customers')).toMatch(BAD_VALUE);
  }, 180_000);
});

describe.skipIf(!CAN_SUDO)('code from outside the connector\'s folder', () => {
  // Node loads a module a program asks for from a node_modules folder in every folder above it. The gateway's rule
  // (company-connectors.ts, nodeModulesOnPathReason): one in the connectors folder itself always refuses the folder; one
  // in a folder above refuses it when it is not IT's: not owned by root, or changeable by the gateway's user. One that only
  // root can change (npm's global folder of a system install) is IT's, like the connectors folder itself.
  const plant = (where: string) => {
    must('mkdir', '-p', `${where}/node_modules/acme-helper`);
    writeAsRoot(`${where}/node_modules/acme-helper/index.js`, 'module.exports = {};\n');
  };
  const expectRefusedNaming = async (folder: string) => {
    const answer = await manifests();
    expect(company(answer)).toEqual([]);
    expect(answer.companyConnectors?.folderReason).toMatch(/node_modules/);
    expect(answer.companyConnectors?.folderReason).toContain(folder);
    expect((await switchOn('acme-customers')).running).toBe(false);
  };

  it(`a node_modules folder in ${IT_DIR} itself, even one only root can change: the whole folder is refused, and says why`, async () => {
    plant(IT_DIR);
    try {
      await restartWith(policyWith(policyValue(recorded)));
      await expectRefusedNaming(`${IT_DIR}/node_modules`);
    } finally {
      must('rm', '-rf', `${IT_DIR}/node_modules`);
    }
  }, 180_000);

  it('a node_modules folder above it (/etc/suveren) owned by the gateway\'s user: the whole folder is refused, and says why', async () => {
    plant('/etc/suveren');
    must('chown', '-R', String(process.getuid!()), '/etc/suveren/node_modules');
    try {
      await restartWith(policyWith(policyValue(recorded)));
      await expectRefusedNaming('/etc/suveren/node_modules');
    } finally {
      must('rm', '-rf', '/etc/suveren/node_modules');
    }
  }, 180_000);

  it('a node_modules folder above it owned by root that the gateway\'s user can add to: the whole folder is refused', async () => {
    plant('/etc/suveren');
    must('chmod', '1777', '/etc/suveren/node_modules');
    try {
      await restartWith(policyWith(policyValue(recorded)));
      await expectRefusedNaming('/etc/suveren/node_modules');
    } finally {
      must('rm', '-rf', '/etc/suveren/node_modules');
    }
  }, 180_000);

  it('a node_modules folder above it that only root can change is IT\'s: the connectors load and run', async () => {
    plant('/etc/suveren');
    try {
      await restartWith(policyWith(policyValue(recorded)));
      const answer = await manifests();
      expect(answer.companyConnectors?.folderReason ?? null).toBeNull();
      expect(company(answer)).toEqual(['acme-customers', 'acme-home-probe']);
      const on = await switchOn('acme-customers');
      expect(on.running, on.text).toBe(true);
    } finally {
      must('rm', '-rf', '/etc/suveren/node_modules');
    }
  }, 180_000);
});

describe.skipIf(!CAN_SUDO)('a connectors folder next to npm\'s global node_modules folder', () => {
  // IT picks a folder beside npm's global packages (e.g. /usr/local/lib/suveren/connectors next to /usr/local/lib/node_modules):
  // Node looks there for every module the program asks for. Who owns that folder decides (see above). A place of the test's
  // own with the same layout, not /usr/local/lib itself: a CI runner's npm folder belongs to the runner's user, a system
  // install's to root, and the test must not change either.
  // Directly under `/`, made root-only here: a CI runner's /opt can be writable by the runner's user (the gateway then rightly says it
  // can change /opt), and the test must not change that. The chain is / (root's) and this folder (root 755), nothing the user can change.
  const lib = '/suveren-e2e-lib';
  it('says who can change the folders above the layout (for the log)', () => {
    for (const p of ['/', '/opt']) {
      const st = spawnSync('stat', ['-c', '%U:%G %a', p], { encoding: 'utf8' });
      const acl = spawnSync('getfacl', ['-p', p], { encoding: 'utf8' });
      const w = spawnSync('test', ['-w', p]);
      console.error(`[program-fingerprint] ${p}: ${st.stdout.trim()}; this user can write: ${w.status === 0}; acl: ${acl.error ? 'getfacl not installed' : acl.stdout.replace(/\n/g, ' | ')}`);
    }
  });
  const globalModules = `${lib}/node_modules`;
  const dir = `${lib}/connectors`;
  const layout = () => {
    must('rm', '-rf', lib); must('mkdir', '-p', `${globalModules}/some-global-tool`, dir);
    must('chown', 'root:root', lib); must('chmod', '755', lib);
    writeAsRoot(`${globalModules}/some-global-tool/index.js`, 'module.exports = {};\n');
    must('cp', '-R', ACME, `${dir}/acme-customers`);
    must('chown', '-R', 'root:root', lib); must('chmod', '-R', 'go-w', lib); must('chmod', '-R', 'a+rX', lib);
  };
  const policy = () => ({ ConnectorsDir: dir, ConnectorFingerprints: policyValue({ 'acme-customers': recorded['acme-customers'] }) });

  it('owned by root, as a system install leaves it: the connectors folder beside it loads', async () => {
    layout();
    try {
      await restartWith(policy());
      const answer = await manifests();
      expect(answer.companyConnectors?.folderReason ?? null).toBeNull();
      expect(company(answer)).toEqual(['acme-customers']);
    } finally {
      must('rm', '-rf', lib);
    }
  }, 180_000);

  it('owned by the gateway\'s user (npm installed by that user): refused, and the reason names that folder', async () => {
    layout();
    must('chown', '-R', String(process.getuid!()), globalModules);
    try {
      await restartWith(policy());
      const answer = await manifests();
      expect(company(answer)).toEqual([]);
      expect(answer.companyConnectors?.folderReason).toContain(globalModules);
    } finally {
      must('rm', '-rf', lib);
    }
  }, 180_000);
});

describe.skipIf(!CAN_SUDO)('only IT\'s machine-wide policy records a fingerprint', () => {
  it('a fingerprint in a policy file the person names (SUVEREN_POLICY_FILE) is ignored: the connector stays refused', async () => {
    const mine = join(home, 'my-policy.json');
    writeFileSync(mine, JSON.stringify({ ConnectorFingerprints: policyValue(recorded) }));
    await restartWith(policyWith(), { SUVEREN_POLICY_FILE: mine });
    const answer = await manifests();
    expect(company(answer)).toEqual([]);
    expect(refusalOf(answer, 'acme-customers')).toMatch(NO_FINGERPRINT);
  }, 180_000);

  it('IT\'s policy file owned by the gateway\'s user (the person could have written it) loads no company connector', async () => {
    writeSystemPolicy(policyWith(policyValue(recorded)));
    must('chown', String(process.getuid!()), SYSTEM_POLICY);
    try {
      await stopGateway();
      await startGateway();
      const answer = await manifests();
      expect(company(answer)).toEqual([]);
      if (answer.companyConnectors) expect(answer.companyConnectors.folderReason).toMatch(/polic/i);
      // IT running check-manifest is told, on stderr, that this file does not count, and which file.
      const asIt = checkManifestAsRoot(['--as-it', IT_DIR]);
      expect(asIt.stderr).toMatch(/does not count as IT's/);
      expect(asIt.stderr).toContain(SYSTEM_POLICY);
    } finally {
      must('chown', 'root:root', SYSTEM_POLICY);
    }
  }, 180_000);

  it('without IT\'s policy, a policy file the person names loads no company connector, fingerprints or not', async () => {
    const mine = join(home, 'my-policy.json');
    writeFileSync(mine, JSON.stringify({ ConnectorsDir: IT_DIR, ConnectorFingerprints: policyValue(recorded) }));
    await restartWith(null, { SUVEREN_POLICY_FILE: mine });
    const answer = await manifests();
    expect(company(answer)).toEqual([]);
    expect(answer.companyConnectors).toBeNull();
  }, 180_000);
});

describe.skipIf(!CAN_SUDO)(`going back to ${OLD_GATEWAY} with ConnectorFingerprints set`, () => {
  it('the older gateway starts on the same data folder and runs the company connector without the check', async () => {
    await stopGateway();
    // A fingerprint that does not match: the new gateway refuses the connector; the old one does not read the key.
    const wrong = { ...recorded, 'acme-customers': `v1:sha256:${'0'.repeat(64)}` };
    writeSystemPolicy(policyWith(policyValue(wrong)));
    const prefix = mkdtempSync(join(tmpdir(), 'hap-e2e-program-fp-old-'));
    try {
      execFileSync('npm', ['install', '--prefix', prefix, '--no-audit', '--no-fund', '--no-save', OLD_GATEWAY], {
        stdio: 'pipe', timeout: 300_000, env: { ...process.env, ...npmLimits() },
      });
      const dir = join(prefix, 'node_modules', '@suveren', 'gateway');
      const env: NodeJS.ProcessEnv = {};
      for (const [k, v] of Object.entries(process.env)) if (!/^(SUVEREN_|HAP_UI_DIST|NODE_EXTRA_CA_CERTS)/.test(k) && v !== undefined) env[k] = v;
      Object.assign(env, {
        HOME: home, SUVEREN_DATA_DIR: dataDir, SUVEREN_CP_PORT: String(PORTS.cp), SUVEREN_MCP_PORT: String(PORTS.mcp),
        SUVEREN_AS_URL: AS_URL, SUVEREN_INTERNAL_SECRET: secret, SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', ...npmLimits(),
      });
      await pm.startManaged('gateway-old', process.execPath, [join(dir, 'server.js')], {
        cwd: dir, env, healthUrl: `http://localhost:${PORTS.cp}/health`, port: PORTS.cp, timeoutMs: 60_000,
      });
      await pm.waitForHealth(`${MCP_URL}/health`, 60_000);
      const answer = await manifests();
      expect(company(answer)).toEqual(['acme-customers', 'acme-home-probe']);
      const on = await switchOn('acme-customers');
      expect(on.running, on.text).toBe(true);
    } finally {
      await pm.stopProcess('gateway-old', { confirmDownUrl: `http://localhost:${PORTS.cp}/health` });
      await pm.waitForDown(`${MCP_URL}/health`, 20_000).catch(() => {});
      rmSync(prefix, { recursive: true, force: true });
    }
  }, 420_000);
});

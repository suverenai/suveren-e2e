/**
 * `suveren-gateway verify-install` and a policy file that does not count as IT's (gateway 0.57.0), through the real npm
 * CLI against a real Authority Server and gateway.
 *
 * The policy item (R4) reads the system policy file (/etc/suveren/gateway-policy.json) the way the gateway does:
 *  - the file counts (root's, 644, in a root 755 folder): the item is a note, "Set by IT: ...", never FAILED;
 *  - no file: the item is the note "There is no IT policy on this computer.";
 *  - the file does not count (owned by the person who runs the gateway): the item is FAILED, names the file and the
 *    reason, says ConnectorsDir and ConnectorFingerprints are ignored and that the person could change the other settings,
 *    and the command exits 1. Also when the file names no connector folder.
 *
 * Runs on Linux with passwordless sudo (a CI runner) and nowhere else: it writes the real system policy and removes
 * /etc/suveren after every case. It refuses to run if a system policy is already there.
 *
 * Not covered here: Windows and macOS (other reasons), the rest of the command (test/verify-install.test.ts).
 */
import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { ProcessManager, waitForReaderKey } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { ControlPlaneClient, GW_DIR, PROFILES_DIR, newSecret, startControlPlane, startMcpServer, type StackOptions } from '../src/helpers/gateway-stack.js';
import { e2ePort } from '../src/helpers/ports.js';

// 18790–18793 belong to this file.
const AS_PORT = e2ePort(18790);
const PORTS = { cp: e2ePort(18791), mcp: e2ePort(18792) };
const AS_URL = `http://localhost:${AS_PORT}`;
const CLI = join(GW_DIR, 'bundle', 'dist', 'bin', 'suveren-gateway.js');
const ETC = '/etc/suveren';
const SYSTEM_POLICY = `${ETC}/gateway-policy.json`;

const sudo = (...args: string[]) => spawnSync('sudo', ['-n', ...args], { encoding: 'utf8' });
const must = (...args: string[]) => { const r = sudo(...args); if (r.status !== 0) throw new Error(`sudo ${args.join(' ')} failed: ${r.stderr}`); };
const CAN_SUDO = process.platform === 'linux' && typeof process.getuid === 'function' && process.getuid() !== 0
  && sudo('true').status === 0 && spawnSync('test', ['-e', ETC]).status !== 0;
if (!CAN_SUDO) console.error('[verify-install-policy-untrusted] SKIPPED: needs Linux, a non-root user with passwordless sudo, and no /etc/suveren already there (a CI runner).');

const pm = new ProcessManager();
const sp = new SPClient(AS_URL);
const secret = newSecret();
let user: { id: string; did: string; apiKey: string };
let dataDir: string;
let home: string;
let gatewayUp = false;

function writePolicy(contents: Record<string, unknown>): void {
  must('mkdir', '-p', ETC);
  const r = spawnSync('sudo', ['-n', 'tee', SYSTEM_POLICY], { input: JSON.stringify(contents), encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`could not write ${SYSTEM_POLICY}: ${r.stderr}`);
  must('chown', '-R', 'root:root', ETC);
  must('chmod', '755', ETC);
  must('chmod', '644', SYSTEM_POLICY);
}

async function startGateway(): Promise<void> {
  const stack: StackOptions = {
    dataDir, ports: PORTS, secret, asUrl: AS_URL,
    extraEnv: { SUVEREN_PROFILES_DIR: PROFILES_DIR, SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_AS_API_KEY: user.apiKey },
  };
  gatewayUp = true;
  await startControlPlane(pm, stack, 'gateway-cp');
  await startMcpServer(pm, stack, 'gateway');
  const login = await new ControlPlaneClient(`http://localhost:${PORTS.cp}`).login(user.apiKey);
  if (login.status !== 200) throw new Error(`Gateway sign-in failed (${login.status}): ${JSON.stringify(login.body)}`);
  await waitForReaderKey(AS_URL, user.apiKey);
}
async function stopGateway(): Promise<void> {
  if (!gatewayUp) return;
  gatewayUp = false;
  await pm.stopProcess('gateway-cp', { confirmDownUrl: `http://localhost:${PORTS.cp}/health` });
  await pm.stopProcess('gateway', { confirmDownUrl: `http://localhost:${PORTS.mcp}/health` });
}

/** The person's shell: the gateway's data folder and ports, a HOME of its own, nothing else from this machine's settings. */
function verifyInstall(): { status: number | null; out: string; r4: { status: string; text: string } } {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const k of Object.keys(env)) if (k.startsWith('SUVEREN_') || k.startsWith('HAP_')) delete env[k];
  Object.assign(env, { HOME: home, SUVEREN_DATA_DIR: dataDir, SUVEREN_CP_PORT: String(PORTS.cp), SUVEREN_MCP_PORT: String(PORTS.mcp), SUVEREN_AS_URL: AS_URL });
  const r = spawnSync(process.execPath, [CLI, 'verify-install', '--read-only'], { env, encoding: 'utf8', timeout: 120_000 });
  const out = `${r.stdout ?? ''}${r.stderr ?? ''}`;
  const dir = join(dataDir, 'verify-install');
  const files = existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith('.json')).sort() : [];
  expect(files.length, `a result file was written. Output:\n${out}`).toBeGreaterThan(0);
  const result = JSON.parse(readFileSync(join(dir, files[files.length - 1]), 'utf8')) as { items: Array<{ id: string; status: string; text: string }> };
  const r4 = result.items.filter((i) => /^R4(?![0-9])/i.test(i.id));
  expect(r4.length, `exactly one item R4; items: ${result.items.map((i) => i.id).join(', ')}`).toBe(1);
  return { status: r.status, out, r4: r4[0] };
}

const NOT_OURS = (path: string) => `The policy file ${path} does not count as IT's: `;
const TAIL = '. ConnectorsDir and ConnectorFingerprints in it are ignored. The person could change the other settings in it.';

beforeAll(async () => {
  if (!CAN_SUDO) return;
  pm.buildGateway();
  // The command ships in the npm bundle: assemble it from the build output.
  if (!(process.env.HAP_E2E_SKIP_BUILD === '1' && existsSync(CLI))) {
    execFileSync(process.execPath, ['bundle/build.mjs'], { cwd: GW_DIR, stdio: 'pipe', timeout: 300_000, env: { ...process.env, HAP_PROFILES_SRC: PROFILES_DIR } });
  }
  await pm.startSP(AS_PORT);
  const registered = await sp.register('Verify Policy Test', `verify-policy-${Date.now()}@test.local`);
  user = { ...registered.user, apiKey: registered.apiKey };
  dataDir = realpathSync(mkdtempSync(join(tmpdir(), 'hap-e2e-verify-policy-')));
  home = realpathSync(mkdtempSync(join(tmpdir(), 'hap-e2e-verify-policy-home-')));
}, 600_000);

afterEach(async () => {
  if (!CAN_SUDO) return;
  await stopGateway();
  sudo('rm', '-rf', ETC);
}, 60_000);

afterAll(async () => {
  await stopGateway().catch(() => {});
  await pm.killAll();
  if (CAN_SUDO) sudo('rm', '-rf', ETC);
  for (const d of [dataDir, home]) if (d) rmSync(d, { recursive: true, force: true });
}, 60_000);

describe.skipIf(!CAN_SUDO)('verify-install and the system policy file', () => {
  it('a file that counts (root\'s): the policy item is a note naming what IT set, never FAILED', async () => {
    writePolicy({ NoProxy: 'localhost,127.0.0.1' });
    await startGateway();
    const run = verifyInstall();
    expect(run.r4.status).toBe('note');
    expect(run.r4.text).toContain('Set by IT:');
    expect(run.r4.text).not.toContain('does not count as IT');
  }, 300_000);

  it('no file: the policy item is the note "no IT policy"', async () => {
    await startGateway();
    const run = verifyInstall();
    expect(run.r4.status).toBe('note');
    expect(run.r4.text).toBe('There is no IT policy on this computer.');
  }, 300_000);

  it('a file owned by the person who runs the gateway, naming no connector keys: FAILED with the path and the reason, exit 1', async () => {
    writePolicy({ NoProxy: 'localhost,127.0.0.1' });
    must('chown', String(process.getuid!()), SYSTEM_POLICY);
    await startGateway();
    const run = verifyInstall();
    expect(run.r4.status).toBe('failed');
    expect(run.r4.text.startsWith(NOT_OURS(SYSTEM_POLICY))).toBe(true);
    expect(run.r4.text).toMatch(/not owned by root/);
    expect(run.r4.text.endsWith(TAIL)).toBe(true);
    expect(run.r4.text).not.toContain('Set by IT');
    expect(run.status).toBe(1);
  }, 300_000);
});

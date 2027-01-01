/**
 * The RELEASE Touch ID helper, as the candidate package ships it, up to the point where a finger is needed.
 *
 * The walkthrough's touches (01-walkthrough.spec.ts) use the helper's DEBUG build. This one runs the helper inside the
 * installed candidate (helper/Suveren.app, ad-hoc signed by build-app.sh, hashes in dist/control-plane/helper-manifest.json),
 * started by a gateway that the installed CLI started (`suveren-gateway start --detach`: bundle/server.js runs the control plane
 * as `node --disable-sigusr1 <package>/dist/control-plane/index.mjs`, the one node flag the helper's caller check accepts).
 *
 * SUVEREN_HELPER_NO_PROMPT=1 is the helper's own switch (main.swift; release builds too): it only restricts, every touch then
 * fails with `interaction_required` instead of showing the Mac's window. So no window appears on the computer that runs this.
 *
 *   1. the helper answers its hello: it accepted the gateway as its caller (a refused caller makes it exit 77 before any
 *      answer) and the gateway accepted its files (hash list);
 *   2. it is the release build (backend "secure-enclave", never the debug build's "software-test");
 *   3. the device set-up asks it for a Secure Enclave check key and then a signature with it: the helper makes the key and
 *      starts the evaluation, which stops at `interaction_required`, the point where the person's finger would be asked.
 *
 * Not automatable: the finger itself (and the window's look). On a computer without a Secure Enclave or without Touch ID
 * (GitHub's macOS runners are virtual machines: a Secure Enclave, no Touch ID) step 3 cannot start; the test then says so in
 * its annotations and asserts the exact refusal.
 */
import { test, expect } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { cli, health, installedPackage, installedVersion, until, walkState } from '../../src/helpers/walkthrough';

const unavailable = process.env.HAP_E2E_WALK_UNAVAILABLE;
test.skip(!!unavailable, `walkthrough: ${unavailable}`);

async function api(base: string, method: string, path: string, headers: Record<string, string>, body?: unknown) {
  const r = await fetch(`${base}${path}`, { method, headers: { 'content-type': 'application/json', origin: base, ...headers }, body: body === undefined ? undefined : JSON.stringify(body) });
  const t = await r.text();
  let json: any; try { json = t ? JSON.parse(t) : null; } catch { json = { raw: t.slice(0, 400) }; }
  return { status: r.status, json, headers: r.headers };
}

test('the RELEASE helper under the shipped node flags accepts the gateway and starts the evaluation; the finger is not automatable', async () => {
  const s = walkState();
  if (installedVersion(s) !== s.candidateVersion) {
    execFileSync('npm', ['install', '-g', '--prefix', s.prefix, '--no-audit', '--no-fund', s.candidateTgz], { stdio: 'pipe', timeout: 600_000 });
  }
  const pkg = installedPackage(s);
  const app = join(pkg, 'helper', 'Suveren.app');
  expect(existsSync(join(app, 'Contents', 'MacOS', 'suveren-unlock-helper')), 'the candidate package carries the helper').toBe(true);
  execFileSync('codesign', ['--verify', '--strict', app]);
  const g = s.releaseHelper;
  const base = `http://localhost:${g.cp}`;
  try {
    await cli(s, g, ['start', '--detach'], { SUVEREN_HELPER_NO_PROMPT: '1' });
    await until('the gateway answers', async () => (await health(g.cp))?.version === s.candidateVersion || undefined, 90_000);

    // The control plane runs exactly as shipped: node, the one harmless flag, the script inside the package.
    // Node starts its main script by its real path (symlinks resolved, e.g. macOS /var → /private/var), and the helper compares
    // real paths too (CallerPolicy.real); so the expected command line carries the real path.
    const script = realpathSync(join(pkg, 'dist', 'control-plane', 'index.mjs'));
    // THIS gateway's control plane: the process listening on its port (Anna's and Ben's run from the same package).
    const pid = execFileSync('lsof', ['-nP', `-iTCP:${g.cp}`, '-sTCP:LISTEN', '-t'], { encoding: 'utf8' }).trim().split('\n')[0];
    const cmd = execFileSync('ps', ['-o', 'command=', '-p', pid], { encoding: 'utf8' }).trim();
    expect(cmd.endsWith(`--disable-sigusr1 ${script}`), `the control plane on ${g.cp} runs as node --disable-sigusr1 <script>: ${cmd}`).toBe(true);
    const node = execFileSync('node', ['-p', 'process.execPath'], { encoding: 'utf8', env: { ...process.env, PATH: `${join(s.prefix, 'bin')}:${process.env.PATH}` } }).trim();

    // A person on this gateway: the account key, an unlock password (a page session for the platform routes).
    const reg = await fetch(`${s.asUrl}/api/auth/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name: 'Carla', email: `carla-${Date.now()}@walk.test` }) });
    const who = (await reg.json()) as { apiKey: string };
    expect([200, 201]).toContain(reg.status);
    expect((await api(base, 'POST', '/auth/login', { 'x-api-key': who.apiKey }, {})).status).toBe(200);
    const set = await api(base, 'POST', '/auth/password/set', { 'x-api-key': who.apiKey }, { password: 'release-helper-check-1' });
    expect(set.status, JSON.stringify(set.json)).toBe(200);
    const cookie = /suveren_page_session=([^;]+)/.exec(set.headers.get('set-cookie') ?? '')?.[1];
    const h = { cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': set.json.sessionToken as string };

    // 1–2: hello, from the release build.
    const caps = await api(base, 'GET', '/auth/platform/capabilities', h);
    test.info().annotations.push({ type: 'capabilities', description: JSON.stringify(caps.json) });
    expect(caps.status).toBe(200);
    expect(caps.json.backend, 'the helper answered its hello (caller accepted, files match): the release build').toBe('secure-enclave');
    expect(String(caps.json.reason ?? ''), 'not refused, not modified, not missing').not.toMatch(/helper_failed|helper_modified|helper_not_installed/);
    const callers = JSON.parse(readFileSync(join(pkg, 'helper', 'allowed-callers.json'), 'utf8')) as { callers: Array<{ exe: string; scriptPrefix: string }> };
    expect(callers.callers, 'the gateway named itself as the one caller').toEqual([{ exe: realpathSync(node), scriptPrefix: realpathSync(join(pkg, 'dist', 'control-plane')) }]);

    // The check key needs the Secure Enclave AND Touch ID (CHECK_POLICY biometry-current-set). GitHub's macOS runners report a
    // Secure Enclave but no Touch ID, like a Mac mini without a Touch ID keyboard; the gateway then refuses with no_biometry
    // before asking the helper for a key (platform-checks.ts), and a person there is offered the unlock password instead.
    expect(typeof caps.json.biometry, `the helper says whether Touch ID is here: ${JSON.stringify(caps.json)}`).toBe('boolean');
    if (!caps.json.secureHardware || !caps.json.biometry) {
      const why = !caps.json.secureHardware ? 'no Secure Enclave' : 'a Secure Enclave but no Touch ID (biometry: false)';
      test.info().annotations.push({ type: 'not reachable here', description: `This computer has ${why}: the evaluation cannot start. Covered on an Apple silicon Mac with Touch ID (the local run).` });
      const start = await api(base, 'POST', '/auth/device/setup/start', h, { label: 'Release helper check', checkKey: true });
      test.info().annotations.push({ type: 'setup/start', description: `${start.status} ${JSON.stringify(start.json)}` });
      if (caps.json.secureHardware) {
        expect(start.status, JSON.stringify(start.json)).toBe(409);
        expect(start.json.code ?? start.json.error, 'no Touch ID here: refused as no_biometry').toBe('no_biometry');
      } else {
        expect(start.status, `refused, not crashed: ${JSON.stringify(start.json)}`).toBeGreaterThanOrEqual(400);
        expect(start.status, `refused, not crashed: ${JSON.stringify(start.json)}`).toBeLessThan(500);
      }
      return;
    }

    // 3: the check key in the Secure Enclave, then a signature with it: the evaluation starts and stops where the finger is asked.
    const start = await api(base, 'POST', '/auth/device/setup/start', h, { label: 'Release helper check', checkKey: true });
    test.info().annotations.push({ type: 'setup/start', description: `${start.status} ${JSON.stringify(start.json)}` });
    expect(start.status, JSON.stringify(start.json)).toBe(409);
    expect(start.json.code ?? start.json.error, 'the helper made the key and asked for the finger; no prompt may be shown here').toBe('interaction_required');
    test.info().annotations.push({ type: 'not automatable', description: 'the finger on the Touch ID sensor, and how the Mac\'s window looks' });
  } finally {
    await cli(s, g, ['stop'], {}, 60_000).catch(() => undefined);
  }
});

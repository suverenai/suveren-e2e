/**
 * IT policy `InstallMethod: managed`: the gateway asks no registry for updates (gateway #300).
 *
 * Real Authority Server and the real control plane (the half that runs the update check), started as an installed gateway
 * is: from a folder named `.../node_modules/@suveren/gateway/...`, which is how the gateway recognises an npm install.
 * The folder is a copy of the build output, so the same code runs in both cases below; only the policy differs.
 *
 * How the outbound request is observed without any switch in the product: the gateway's update check goes through the
 * company-proxy setting (HTTPS_PROXY, the same one a company sets). The proxy here is a small server that records
 * every request it gets and answers none of them: a CONNECT for `registry.npmjs.org:443` is the update check. The
 * registry is therefore never reached (nothing leaves this machine), and the address is the real one, so a gateway that
 * asked a different place would not be seen as asking none.
 *
 *  - positive control: an npm install asks `registry.npmjs.org` (the proxy saw the CONNECT), so the proxy does see an
 *    update check when there is one;
 *  - managed: the same gateway, the same proxy, the same page load that forces a check, with the policy file naming
 *    `InstallMethod: managed`: /health says `managed`, no update is reported, and the proxy saw nothing at all.
 *
 * The folder layout is a copy plus a link to the workspace's installed packages, in a throwaway directory (never in a
 * checkout). Not covered: a real `npm install -g` of the published package, and the Windows installer.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { cpSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { GW_DIR, ControlPlaneClient, newSecret, stackEnv, type StackOptions } from '../src/helpers/gateway-stack.js';
import { e2ePort } from '../src/helpers/ports.js';

const AS_PORT = e2ePort(19650);
const PROXY_PORT = e2ePort(19651);
const CP_PORT = e2ePort(19652);
const MCP_PORT = e2ePort(19653); // never started; named so the control plane's own settings are complete
const AS_URL = `http://localhost:${AS_PORT}`;

const pm = new ProcessManager();
const root = mkdtempSync(join(tmpdir(), 'hap-e2e-managed-update-'));
/** Where the control plane is started from: `<root>/node_modules/@suveren/gateway/apps/control-plane/dist/index.mjs`. */
const installed = join(root, 'node_modules', '@suveren', 'gateway', 'apps', 'control-plane');
const CP_BUILD = join(GW_DIR, 'apps', 'control-plane');
// In a container the gateway is recognised as a Docker install before the folder is looked at (lib/install-method.ts), so the
// npm positive control below could not hold there.
const IN_CONTAINER = existsSync('/.dockerenv');
if (IN_CONTAINER) console.error('[managed-no-update-check] SKIPPED: this computer is a container (/.dockerenv), where a gateway counts as a Docker install.');
const available = !IN_CONTAINER && existsSync(join(CP_BUILD, 'dist', 'index.mjs')) && existsSync(join(CP_BUILD, 'node_modules'));

/** Everything the proxy was asked, in order: `CONNECT host:port` or `METHOD url`. */
const asked: string[] = [];
let proxy: Server;
const sockets = new Set<Socket>();

async function startProxy(): Promise<void> {
  proxy = createServer((req, res) => { asked.push(`${req.method} ${req.url}`); res.writeHead(502); res.end('no network here'); });
  proxy.on('connect', (req, socket) => { asked.push(`CONNECT ${req.url}`); socket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'); });
  proxy.on('connection', (s) => { sockets.add(s); s.once('close', () => sockets.delete(s)); });
  await new Promise<void>((r) => proxy.listen(PROXY_PORT, '127.0.0.1', () => r()));
}

/** Start the control plane from the installed layout, with the proxy set; returns what /health says after a forced check. */
async function runControlPlane(name: string, policy: Record<string, unknown> | null): Promise<{ installMethod: string; updateAvailable: boolean }> {
  const dataDir = mkdtempSync(join(root, `data-${name}-`));
  const policyFile = join(dataDir, 'gateway-policy.json');
  if (policy) writeFileSync(policyFile, JSON.stringify(policy));
  const o: StackOptions = {
    dataDir, ports: { cp: CP_PORT, mcp: MCP_PORT }, secret: newSecret(), asUrl: AS_URL,
    extraEnv: {
      SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1',
      HAP_UI_DIST: join(GW_DIR, 'apps', 'ui', 'dist'),
      HTTPS_PROXY: `http://127.0.0.1:${PROXY_PORT}`, HTTP_PROXY: `http://127.0.0.1:${PROXY_PORT}`,
      https_proxy: '', http_proxy: '', NO_PROXY: '', no_proxy: '',
      ...(policy ? { SUVEREN_POLICY_FILE: policyFile } : {}),
    },
  };
  const env = stackEnv(o);
  if (!policy) delete env.SUVEREN_POLICY_FILE;
  await pm.startManaged(name, process.execPath, [join(installed, 'dist', 'index.mjs')], {
    cwd: root, env, healthUrl: `http://localhost:${CP_PORT}/health`, port: CP_PORT, fd3Secret: o.secret,
  });
  try {
    // What the page does on every load: ask /health with ?refresh=1, which forces the update check and waits for it.
    const url = `http://localhost:${CP_PORT}/health?refresh=1`;
    const first = await (await fetch(url)).json() as { installMethod: string; updateAvailable?: boolean };
    await fetch(url);
    return { installMethod: first.installMethod, updateAvailable: first.updateAvailable === true };
  } finally {
    await pm.stopProcess(name, { confirmDownUrl: `http://localhost:${CP_PORT}/health` });
  }
}

describe.skipIf(!available)('a managed gateway makes no update check (real control plane, real proxy setting)', () => {
  beforeAll(async () => {
    mkdirSync(installed, { recursive: true });
    cpSync(join(CP_BUILD, 'dist'), join(installed, 'dist'), { recursive: true });
    cpSync(join(CP_BUILD, 'package.json'), join(installed, 'package.json'));
    // The installed packages of the workspace, so the copy finds its libraries as the build does.
    symlinkSync(join(CP_BUILD, 'node_modules'), join(installed, 'node_modules'), 'dir');
    await startProxy();
    await pm.startSP(AS_PORT);
  }, 300_000);

  afterAll(async () => {
    await pm.killAll();
    for (const s of sockets) s.destroy();
    await new Promise<void>((r) => (proxy ? proxy.close(() => r()) : r()));
    rmSync(root, { recursive: true, force: true });
  }, 30_000);

  it('positive control: an npm install asks the npm registry for the latest version', async () => {
    asked.length = 0;
    const seen = await runControlPlane('cp-npm', null);
    expect(seen.installMethod).toBe('npm');
    expect(asked, `the proxy was asked: ${JSON.stringify(asked)}`).toContain('CONNECT registry.npmjs.org:443');
  }, 120_000);

  it('with policy InstallMethod managed the same gateway asks no registry, and no other address either', async () => {
    asked.length = 0;
    const seen = await runControlPlane('cp-managed', { InstallMethod: 'managed' });
    expect(seen.installMethod).toBe('managed');
    expect(seen.updateAvailable).toBe(false);
    // The forced check above is the one the page makes (the timed one waits 30 s after start). Nothing may have been
    // asked, by it or by anything else the gateway did while it ran.
    expect(asked, `the proxy was asked: ${JSON.stringify(asked)}`).toEqual([]);
  }, 120_000);
});

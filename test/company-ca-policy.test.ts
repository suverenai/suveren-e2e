/**
 * IT policy `CaFile`: the company's CA is trusted for the gateway's own connection to the Authority Server AND is added to
 * (never replaces) what npm trusts when the gateway installs a connector (gateway #301).
 *
 * Real Authority Server, real npm installing a real connector (records-mcp, from the lockfile the gateway ships) through a registry
 * stand-in: a TLS front that forwards to registry.npmjs.org (so this suite needs the internet, as the other suites that install
 * connectors do). Three certificate authorities made here with openssl:
 *   company  signs the Authority Server's address (a TLS front on the real server, as a company's own TLS would), and one registry
 *            stand-in (the shape of a TLS-inspecting proxy that re-signs the public registry)
 *   public   stands in for the machine's normal roots: it signs the other registry stand-in
 *   other    trusted by nobody: it signs a third registry, the control that certificate checks are on
 *
 * Two ways to start the gateway, because they differ in exactly one thing:
 *  - through the npm bundle (`suveren-gateway start`, bundle/server.js re-executing itself with the policy's CA; a real policy file
 *    through the test switch SUVEREN_POLICY_FILE). Under an IT policy the bundle removes NODE_OPTIONS and SSL_CERT_FILE from what it
 *    starts, by design, so the machine's normal roots cannot be stood in for here. The bundle shows: sign-in over the company's
 *    certificate pins the Authority Server's key (without the policy it cannot connect), and npm trusts a registry signed by the
 *    company CA; a registry signed by nobody is refused.
 *  - the control plane and MCP server started directly with the same policy file (the way the other suites start them), where the
 *    environment is the test's own: SSL_CERT_FILE with `--use-openssl-ca` (given to npm through its own `npm_config_node_options`)
 *    stands in for the normal roots. It shows what the bundle cannot: with the company CA locked by IT, npm still trusts a registry
 *    signed by a different CA that the normal roots vouch for (the company CA was ADDED, not put in their place).
 *
 * `AppOrigin` and the certificate message on Connect are in e2e/phone/gateway-company-policy.spec.ts (they are shown in the page).
 * Not covered: Windows (npm.cmd needs a shell and a full system environment, which this stand-in of the roots does not model).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync, execSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createHttpsServer, request as httpsRequest, type Server } from 'node:https';
import { request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import {
  GW_DIR, ROOT, ControlPlaneClient, asKeyEnv, ed25519Keypair, newSecret, readPairingFile, seedOperator, startMcpServer, type StackOptions,
} from '../src/helpers/gateway-stack.js';
import { e2ePort } from '../src/helpers/ports.js';

const AS_PORT = e2ePort(19655);
const CP_PORT = e2ePort(19656);
const MCP_PORT = e2ePort(19657);
const AS_TLS_PORT = e2ePort(19658);
const REG_PUBLIC_PORT = e2ePort(19659);
const REG_OTHER_PORT = e2ePort(19660);
const REG_COMPANY_PORT = e2ePort(19661);
const DIRECT_CP_PORT = e2ePort(19662);
const DIRECT_MCP_PORT = e2ePort(19663);
const AS_TLS_URL = `https://localhost:${AS_TLS_PORT}`;
const CLI = join(GW_DIR, 'bundle', 'dist', 'bin', 'suveren-gateway.js');
const PACKAGE = '@humanagencyp/records-mcp';
const UPSTREAM = 'registry.npmjs.org';
const available = existsSync(join(GW_DIR, 'bundle', 'build.mjs')) && existsSync(join(GW_DIR, 'apps', 'control-plane', 'src', 'lib', 'policy.ts'))
  && readFileSync(join(GW_DIR, 'apps', 'mcp-server', 'src', 'lib', 'connector-env.ts'), 'utf8').includes('NODE_EXTRA_CA_CERTS = it.policy.caFile');

const pm = new ProcessManager();
const secret = newSecret();
const cp = new ControlPlaneClient(`http://localhost:${CP_PORT}`);
const mcp = new GatewayClient(`http://localhost:${MCP_PORT}`, secret);
const work = mkdtempSync(join(tmpdir(), 'hap-e2e-company-ca-'));
const asKey = ed25519Keypair();
let apiKey = '';
let asTls: Server;
let publicRegistry: Server;
let otherRegistry: Server;
let companyRegistry: Server;
let seq = 0;

const openssl = (args: string[]) => execFileSync('openssl', args, { cwd: work, stdio: 'pipe' });

function makeCa(name: string): { key: string; cert: string } {
  openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${name}-ca.key`, '-out', `${name}-ca.pem`, '-days', '2',
    '-subj', `/CN=hap-e2e ${name} CA`, '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
  return { key: join(work, `${name}-ca.key`), cert: join(work, `${name}-ca.pem`) };
}
function makeLeaf(name: string, ca: { key: string; cert: string }): { key: Buffer; cert: Buffer } {
  openssl(['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${name}.key`, '-out', `${name}.csr`, '-subj', '/CN=localhost']);
  writeFileSync(join(work, `${name}.ext`), 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n');
  openssl(['x509', '-req', '-in', `${name}.csr`, '-CA', ca.cert, '-CAkey', ca.key, '-CAcreateserial', '-out', `${name}.pem`, '-days', '2', '-extfile', `${name}.ext`]);
  return { key: readFileSync(join(work, `${name}.key`)), cert: readFileSync(join(work, `${name}.pem`)) };
}

/** A registry stand-in: a TLS front with the given certificate, forwarding to the real registry. */
function registry(port: number, tls: { key: Buffer; cert: Buffer }): Promise<Server> {
  const server = createHttpsServer(tls, (req, res) => {
    const up = httpsRequest({ host: UPSTREAM, path: req.url, method: req.method, headers: { ...req.headers, host: UPSTREAM } }, (ur) => {
      res.writeHead(ur.statusCode ?? 502, ur.headers);
      ur.pipe(res);
    });
    up.on('error', (e) => { res.writeHead(502); res.end(String(e)); });
    req.pipe(up);
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server)));
}

/** The shell's environment minus whatever would decide the outcome for us, plus what this gateway is meant to get. */
function gatewayEnv(dataDir: string, extra: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const k of ['SUVEREN_AS_URL', 'SUVEREN_AS_API_KEY', 'NODE_EXTRA_CA_CERTS', 'NODE_OPTIONS', 'SSL_CERT_FILE', 'SUVEREN_CP_INTERNAL_URL', 'SUVEREN_MCP_INTERNAL_URL',
    'SUVEREN_PROFILES_DIR', 'SUVEREN_MANIFESTS_DIR', 'SUVEREN_INTEGRATIONS_DIR', 'HAP_UI_DIST', 'SUVEREN_POLICY_FILE', 'SUVEREN_OFFLINE', 'SUVEREN_ALLOW_CUSTOM_CONNECTORS']) delete env[k];
  return {
    ...env, SUVEREN_DATA_DIR: dataDir, SUVEREN_CP_PORT: String(CP_PORT), SUVEREN_MCP_PORT: String(MCP_PORT),
    SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_INTERNAL_SECRET: secret,
    // A cache of its own: npm answers a package it already holds (by its integrity hash) without asking any registry.
    npm_config_cache: join(dataDir, 'npm-cache'),
    npm_config_fetch_retries: '0', npm_config_fetch_timeout: '30000', npm_config_update_notifier: 'false', ...extra,
  };
}

async function start(env: NodeJS.ProcessEnv): Promise<string> {
  const name = `cli-${++seq}`;
  await pm.startManaged(name, process.execPath, [CLI, 'start'], { cwd: GW_DIR, env, healthUrl: `http://localhost:${CP_PORT}/health`, timeoutMs: 60_000 });
  await pm.waitForHealth(`http://localhost:${MCP_PORT}/health`, 30_000);
  return name;
}
async function stop(name: string): Promise<void> {
  await pm.stopProcess(name, { confirmDownUrl: `http://localhost:${CP_PORT}/health` });
  await pm.waitForDown(`http://localhost:${MCP_PORT}/health`, 20_000);
}

/**
 * Add the records connector through the gateway (a shipped one: it installs from the shipped lockfile, then starts). The answer
 * comes when the install is over: its tools when it started, a `warning` naming the reason when it did not.
 */
async function installRecords(): Promise<{ tools: string[]; warning?: string }> {
  return mcp.addIntegration({ id: 'records', name: 'Records', command: 'node', args: [], envKeys: {}, profile: null, enabled: true } as Parameters<GatewayClient['addIntegration']>[0]);
}

/** The package.json of the records connector in the gateway's active connector tree, or null. */
function installedConnector(dataDir: string): string | null {
  const dir = join(dataDir, 'integrations');
  const pointer = join(dir, 'current-tree.json');
  const root = existsSync(pointer) ? join(dir, 'trees', (JSON.parse(readFileSync(pointer, 'utf8')) as { name: string }).name) : dir;
  const file = join(root, 'node_modules', ...PACKAGE.split('/'), 'package.json');
  return existsSync(file) ? file : null;
}

describe.skipIf(!available || process.platform === 'win32')('IT policy CaFile (real bundle, real npm, real policy file)', () => {
  beforeAll(async () => {
    pm.buildGateway();
    execSync('node bundle/build.mjs', { cwd: GW_DIR, stdio: 'pipe', timeout: 300_000, env: { ...process.env, HAP_PROFILES_SRC: join(ROOT, 'hap-profiles') } });
    const company = makeCa('company'), publicCa = makeCa('public'), other = makeCa('other');
    await pm.startSP(AS_PORT, { env: asKeyEnv(asKey) });
    apiKey = seedOperator(`http://localhost:${AS_PORT}`).apiKey;
    // The company's TLS in front of the real Authority Server: a plain forwarding front, nothing rewritten.
    asTls = createHttpsServer(makeLeaf('as', company), (req, res) => {
      const up = httpRequest(
        { host: '127.0.0.1', port: AS_PORT, path: req.url, method: req.method, headers: { ...req.headers, host: `localhost:${AS_PORT}` } },
        (ur) => { res.writeHead(ur.statusCode ?? 502, ur.headers); ur.pipe(res); },
      );
      up.on('error', (e) => { res.writeHead(502); res.end(String(e)); });
      req.pipe(up);
    });
    await new Promise<void>((r) => asTls.listen(AS_TLS_PORT, '127.0.0.1', () => r()));
    publicRegistry = await registry(REG_PUBLIC_PORT, makeLeaf('public-registry', publicCa));
    otherRegistry = await registry(REG_OTHER_PORT, makeLeaf('other-registry', other));
    companyRegistry = await registry(REG_COMPANY_PORT, makeLeaf('company-registry', company));
  }, 420_000);

  afterAll(async () => {
    await pm.killAll();
    for (const s of [asTls, publicRegistry, otherRegistry, companyRegistry]) s?.close();
    rmSync(work, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
  }, 60_000);

  it('control: without the policy, an Authority Server behind the company certificate cannot be reached and nothing is pinned', async () => {
    const dataDir = mkdtempSync(join(work, 'data-'));
    const run = await start(gatewayEnv(dataDir, { SUVEREN_AS_URL: AS_TLS_URL }));
    try {
      const login = await cp.login(apiKey);
      expect(login.status, JSON.stringify(login.body)).not.toBe(200);
      expect(readPairingFile(dataDir)).toBeNull();
    } finally { await stop(run); }
  }, 120_000);

  /** The bundle with the company's CA in a real policy file, the registry named by `registryPort`, and its own npm cache. */
  const startBundle = async (name: string, registryPort: number) => {
    const dataDir = mkdtempSync(join(work, `data-${name}-`));
    const policyFile = join(work, `policy-${name}.json`);
    writeFileSync(policyFile, JSON.stringify({ CaFile: join(work, 'company-ca.pem') }));
    const run = await start(gatewayEnv(dataDir, { SUVEREN_AS_URL: AS_TLS_URL, SUVEREN_POLICY_FILE: policyFile, npm_config_registry: `https://localhost:${registryPort}/` }));
    return { dataDir, run };
  };

  it('with policy CaFile the gateway signs in over the company certificate, and installs a connector through a registry the company CA signed', async () => {
    const { dataDir, run } = await startBundle('company', REG_COMPANY_PORT);
    try {
      const health = await cp.health() as unknown as { policyLocked?: string[] };
      expect((health.policyLocked ?? []).map((k) => k.toLowerCase()), 'the CA file is locked by IT').toContain('cafile');

      const login = await cp.login(apiKey);
      expect(login.status, JSON.stringify(login.body)).toBe(200);
      expect(readPairingFile(dataDir)).toMatchObject({ asUrl: AS_TLS_URL, publicKeyHex: asKey.publicKeyHex });

      const done = await installRecords();
      expect(done.warning, JSON.stringify(done)).toBeUndefined();
      expect(done.tools.length, 'the connector started and offers its tools').toBeGreaterThan(0);
      expect(installedConnector(dataDir), 'the connector is in the active tree').not.toBeNull();
    } finally { await stop(run); }
  }, 240_000);

  it('control: a registry signed by neither the company CA nor the normal roots is refused by npm, and nothing is installed', async () => {
    const { dataDir, run } = await startBundle('other', REG_OTHER_PORT);
    try {
      const done = await installRecords();
      expect(done.tools, JSON.stringify(done)).toEqual([]);
      expect(done.warning, JSON.stringify(done)).toMatch(/Failed to install/);
      expect(done.warning).toMatch(/certificate|SELF_SIGNED|UNABLE_TO|ISSUER|verify/i);
      expect(installedConnector(dataDir), 'nothing was installed').toBeNull();
    } finally { await stop(run); }
  }, 240_000);

  it('with the company CA locked by IT, npm still trusts a registry a different CA signed (the normal roots stay; the company CA is added)', async () => {
    const dataDir = mkdtempSync(join(work, 'data-direct-'));
    const policyFile = join(work, 'policy-direct.json');
    writeFileSync(policyFile, JSON.stringify({ CaFile: join(work, 'company-ca.pem') }));
    const direct: StackOptions = {
      dataDir, ports: { cp: DIRECT_CP_PORT, mcp: DIRECT_MCP_PORT }, secret: newSecret(), asUrl: `http://localhost:${AS_PORT}`, strictConnectors: true,
      extraEnv: {
        SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_OFFLINE: '', SUVEREN_POLICY_FILE: policyFile,
        // The machine's normal roots, stood in for by a file; npm is told to read them through its own configuration.
        SSL_CERT_FILE: join(work, 'public-ca.pem'), npm_config_node_options: '--use-openssl-ca',
        npm_config_registry: `https://localhost:${REG_PUBLIC_PORT}/`, npm_config_cache: join(dataDir, 'npm-cache'),
        npm_config_fetch_retries: '0', npm_config_fetch_timeout: '30000', npm_config_update_notifier: 'false',
      },
    };
    await startMcpServer(pm, direct, 'direct-mcp');
    try {
      const done = await new GatewayClient(`http://localhost:${DIRECT_MCP_PORT}`, direct.secret)
        .addIntegration({ id: 'records', name: 'Records', command: 'node', args: [], envKeys: {}, profile: null, enabled: true } as Parameters<GatewayClient['addIntegration']>[0]);
      expect(done.warning, JSON.stringify(done)).toBeUndefined();
      expect(done.tools.length, 'the connector started and offers its tools').toBeGreaterThan(0);
      expect(installedConnector(dataDir), 'the connector is in the active tree').not.toBeNull();
    } finally { await pm.stopProcess('direct-mcp', { confirmDownUrl: `http://localhost:${DIRECT_MCP_PORT}/health` }); }
  }, 240_000);
});

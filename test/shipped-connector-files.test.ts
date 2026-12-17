/**
 * A shipped connector whose installed files changed is not started (gateway 0.57.0, item G1, shipped connectors).
 *
 * EXPECTS THE ENFORCING MODE. The gateway ships a list of every file of every connector package in its lock, with each
 * file's hash (content/connector-locks/connector-files.json). Before it starts a shipped connector it compares the
 * installed tree with that list. The plan proves the list on the npm, Docker and Windows installs before the check
 * refuses anything; a build that only logs the difference fails the refusal tests below by design.
 *
 * Real path: the MCP server as installed (no SUVEREN_ALLOW_CUSTOM_CONNECTORS), the records connector installed by the
 * gateway itself from its shipped lock (npm, network needed), started the way the gateway starts every connector. The
 * test edits the installed tree the way a damaged or unchecked update would, never the gateway's own files.
 *
 * What it proves:
 *  - a clean install from the lock starts (no false refusal);
 *  - one file of the connector's package edited: the next start is refused, and the reason is on the status the page reads;
 *  - put back byte for byte: it starts again;
 *  - a file added to the package: refused;
 *  - `current-tree.json` switched to an edited copy of the tree: refused at the next gateway start.
 *
 * Not covered here: `.bin` shims, the report-export path (`<bin> export`), the Windows installer and the Docker image
 * (their own CI jobs), the time between the check and the start.
 *
 * Needs no Authority Server and no sudo: runs on Linux CI and on a developer's Mac.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { cpSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import { newSecret, startMcpServer, type StackOptions } from '../src/helpers/gateway-stack.js';
import { activeTreeRoot, connectorPackageDir } from '../src/helpers/connector-path.js';
import { e2ePort } from '../src/helpers/ports.js';

// 18765–18769 belong to this file.
const PORTS = { cp: e2ePort(18766), mcp: e2ePort(18767) };
const MCP_URL = `http://localhost:${PORTS.mcp}`;
const ID = 'records';
const PKG = '@humanagencyp/records-mcp';
/** The reason names what changed. The words are the owner's (0.57.0 text round); this holds on to the substance. */
const CHANGED = /changed|differs|does not match|not in the (shipped )?(file )?list|not listed|unexpected file/i;

const pm = new ProcessManager();
const secret = newSecret();
const gw = new GatewayClient(MCP_URL, secret);
let dataDir: string;
let home: string;
let stack: StackOptions;

const internal = (method: string, path: string, body?: unknown) =>
  fetch(`${MCP_URL}${path}`, { method, headers: { 'content-type': 'application/json', 'x-internal-secret': secret }, body: body === undefined ? undefined : JSON.stringify(body) });

/** Start the connector (again): whether it runs, and every word the gateway said about it. */
async function startConnector(): Promise<{ running: boolean; said: string }> {
  const res = await internal('POST', '/internal/add-integration', { id: ID, enabled: true });
  let said = `${res.status} ${JSON.stringify(await res.json().catch(() => null))}`;
  const deadline = Date.now() + 300_000;
  while (Date.now() < deadline) {
    const row = (await gw.integrations()).find((i) => i.id === ID);
    if (row?.running) return { running: true, said };
    if (row?.error) return { running: false, said: `${said} ${row.error}` };
    if (res.status >= 400 || /was not started|refus/i.test(said)) return { running: false, said };
    await new Promise((r) => setTimeout(r, 500));
  }
  said += ' (neither running nor an error after 300s)';
  return { running: false, said };
}

/** The connector's own program file, from its package.json `bin`. */
function programFile(): string {
  const dir = connectorPackageDir(dataDir, PKG);
  const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as { bin?: string | Record<string, string>; main?: string };
  const bin = typeof pkg.bin === 'string' ? pkg.bin : pkg.bin ? Object.values(pkg.bin)[0] : pkg.main ?? 'index.js';
  return join(dir, bin);
}

beforeAll(async () => {
  pm.buildGateway();
  dataDir = realpathSync(mkdtempSync(join(tmpdir(), 'hap-e2e-shipped-files-')));
  home = realpathSync(mkdtempSync(join(tmpdir(), 'hap-e2e-shipped-files-home-')));
  stack = {
    dataDir, ports: PORTS, secret, strictConnectors: true, asUrl: `http://localhost:${e2ePort(18765)}`,
    extraEnv: { HOME: home, SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1' },
  };
  await startMcpServer(pm, stack, 'shipped-mcp');
}, 300_000);

afterAll(async () => {
  await pm.killAll();
  if (dataDir) rmSync(dataDir, { recursive: true, force: true });
  if (home) rmSync(home, { recursive: true, force: true });
}, 60_000);

describe('a shipped connector\'s installed files [expects the enforcing mode]', () => {
  it('a clean install from the shipped lock starts', async () => {
    const r = await startConnector();
    expect(r.running, r.said).toBe(true);
  }, 360_000);

  it('one file of the package edited: the next start is refused, and says why; put back, it starts again', async () => {
    const file = programFile();
    const original = readFileSync(file);
    writeFileSync(file, Buffer.concat([original, Buffer.from('\n// edited after install\n')]));
    try {
      const r = await startConnector();
      expect(r.running, r.said).toBe(false);
      expect(r.said).toMatch(CHANGED);
    } finally {
      writeFileSync(file, original);
    }
    const back = await startConnector();
    expect(back.running, back.said).toBe(true);
  }, 360_000);

  it('a file added to the package: the next start is refused', async () => {
    const added = join(connectorPackageDir(dataDir, PKG), 'dist', 'added-after-install.js');
    writeFileSync(added, 'module.exports = {};\n');
    try {
      const r = await startConnector();
      expect(r.running, r.said).toBe(false);
      expect(r.said).toMatch(CHANGED);
    } finally {
      rmSync(added, { force: true });
    }
    const back = await startConnector();
    expect(back.running, back.said).toBe(true);
  }, 360_000);

  it('current-tree.json switched to an edited copy of the tree: refused at the next gateway start', async () => {
    const integrations = join(dataDir, 'integrations');
    const active = activeTreeRoot(integrations);
    const name = 'tedited0001';
    const copy = join(integrations, 'trees', name);
    cpSync(join(active, 'node_modules'), join(copy, 'node_modules'), { recursive: true, verbatimSymlinks: true });
    const edited = join(copy, relative(active, programFile()));
    writeFileSync(edited, Buffer.concat([readFileSync(edited), Buffer.from('\n// edited copy\n')]));
    writeFileSync(join(integrations, 'current-tree.json'), JSON.stringify({ name }));
    // The gateway's next start removes every tree but the active one: the installed tree is gone after this, the last test.
    await pm.stopProcess('shipped-mcp', { confirmDownUrl: `${MCP_URL}/health` });
    await startMcpServer(pm, stack, 'shipped-mcp');
    const r = await startConnector();
    expect(r.running, r.said).toBe(false);
    expect(r.said).toMatch(CHANGED);
  }, 420_000);
});

/**
 * A shipped connector whose installed files changed is not started (gateway 0.57.0, item G1, shipped connectors).
 *
 * The gateway ships a list of every file of every connector package in its lock, with each file's hash
 * (content/connector-locks/connector-files.json). Before it starts a shipped connector it compares the installed tree with
 * that list. The plan proves the list on the npm, Docker and Windows installs before the check refuses anything, so the
 * gateway has two modes, set by one constant in its source, `ENFORCE_SHIPPED_FILE_CHECK` (apps/mcp-server/src/lib/
 * shipped-files.ts), which this test reads from the gateway checkout it runs against:
 *  - enforcing (true): a difference refuses the start. The refusal tests run only in this mode, and are skipped, with that
 *    reason, against a report-only build.
 *  - report-only (false): the check runs in the background; the start is never refused and runs exactly as before, and a
 *    difference is reported in the gateway's log as "[ShippedFiles] report-only: would refuse <package>: <reason>". The
 *    report-only tests run only in this mode. That the start does not wait for the check is not measured here (the
 *    gateway's unit test shipped-files.test.ts covers it).
 * A checkout that states neither fails the first test.
 *
 * Real path: the MCP server as installed (no SUVEREN_ALLOW_CUSTOM_CONNECTORS), the records connector installed by the
 * gateway itself from its shipped lock (npm, network needed), started the way the gateway starts every connector. The
 * test edits the installed tree the way a damaged or unchecked update would, never the gateway's own files.
 *
 * What it proves, in both modes:
 *  - a clean install from the lock starts (no false refusal);
 *  - a module in a node_modules folder above the tree or in the home folder: never loaded.
 * Enforcing:
 *  - one file of the connector's package edited: the next start is refused, and the reason is on the status the page reads;
 *  - put back byte for byte: it starts again;
 *  - a file added to the package: refused;
 *  - the package folder replaced by a link to an identical copy elsewhere: refused, nothing beside the copy loaded;
 *  - an extra package in the tree: refused;
 *  - a program named `node` in `node_modules/.bin`: refused, never run (POSIX);
 *  - `current-tree.json` flipped between a clean and an edited tree while the connector starts again and again: the edited
 *    tree never runs;
 *  - a `.DS_Store` in the package folder: no refusal;
 *  - `current-tree.json` switched to an edited copy of the tree: refused at the next gateway start.
 * Report-only:
 *  - one file edited, a file added, an extra package, a program named `node` in `.bin`, `current-tree.json` switched to an
 *    edited tree: the connector starts, and the gateway's log reports what the enforcing mode would refuse, naming it.
 *
 * Not covered here: Windows (node.exe in `.bin`, the current-folder lookup), `.bin` shim contents, the report-export path (`<bin> export`), the Windows installer and the Docker image
 * (their own CI jobs), the time between the check and the start.
 *
 * Needs no Authority Server and no sudo: runs on Linux CI and on a developer's Mac.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { spawn, type ChildProcess } from 'node:child_process';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import { GW_DIR, newSecret, startMcpServer, type StackOptions } from '../src/helpers/gateway-stack.js';
import { activeTreeRoot, connectorPackageDir } from '../src/helpers/connector-path.js';
import { e2ePort } from '../src/helpers/ports.js';
import { fetchResilient } from '../src/helpers/http.js';

// 18765–18769 belong to this file.
const PORTS = { cp: e2ePort(18766), mcp: e2ePort(18767) };
const MCP_URL = `http://localhost:${PORTS.mcp}`;
const ID = 'records';
const PKG = '@humanagencyp/records-mcp';
// The reason's words are the owner's (0.57.0 text round). The tests hold on to the substance: the reason, on the status the
// page reads, names the file that is not the shipped one.

/** The gateway's switch, read from the checkout under test: true enforcing, false report-only, null when it states neither. */
const SWITCH_FILE = join(GW_DIR, 'apps', 'mcp-server', 'src', 'lib', 'shipped-files.ts');
function shippedCheckEnforced(): boolean | null {
  if (!existsSync(SWITCH_FILE)) return null;
  const m = /export const ENFORCE_SHIPPED_FILE_CHECK\s*=\s*(true|false)\s*;/.exec(readFileSync(SWITCH_FILE, 'utf8'));
  return m ? m[1] === 'true' : null;
}
const ENFORCED = shippedCheckEnforced();
if (ENFORCED === false) console.error(`[shipped-files] the gateway builds the shipped file check report-only (ENFORCE_SHIPPED_FILE_CHECK = false in ${SWITCH_FILE}): the enforcing tests are skipped, the report-only tests run`);
if (ENFORCED === true) console.error(`[shipped-files] the gateway enforces the shipped file check (ENFORCE_SHIPPED_FILE_CHECK = true): the report-only tests are skipped`);

/** Every line the gateway wrote, as the harness passes it on (console.error, "[SHIPPED-MCP] ..."). */
const gatewaySaid: string[] = [];
const passOn = console.error;
console.error = (...args: unknown[]) => { gatewaySaid.push(args.map(String).join(' ')); passOn(...args); };

/**
 * Wait for the gateway's report-only line about the records connector that names `what`, written after `mark`
 * (an index into gatewaySaid). The harness passes output on in pieces, so a long line may arrive in two.
 */
async function reported(mark: number, what: string, timeoutMs = 60_000): Promise<string> {
  const pattern = new RegExp(`report-only: would refuse ${PKG.replace(/[/@]/g, '\\$&')}: .{0,400}?${what.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')}`);
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const text = gatewaySaid.slice(mark).map((l) => l.replace(/^\[SHIPPED-MCP\] /, '')).join('');
    const m = pattern.exec(text);
    if (m) return m[0];
    if (Date.now() > deadline) {
      const lines = gatewaySaid.slice(mark).filter((l) => l.includes('ShippedFiles'));
      throw new Error(`no report-only line naming ${what} within ${timeoutMs / 1000}s; the gateway's [ShippedFiles] lines since: ${lines.join(' | ') || '(none)'}`);
    }
    await new Promise((r) => setTimeout(r, 250));
  }
}

const pm = new ProcessManager();
const secret = newSecret();
const gw = new GatewayClient(MCP_URL, secret);
let dataDir: string;
let home: string;
let stack: StackOptions;

const internal = (method: string, path: string, body?: unknown) =>
  fetchResilient(`${MCP_URL}${path}`, { method, headers: { 'content-type': 'application/json', 'x-internal-secret': secret }, body: body === undefined ? undefined : JSON.stringify(body) });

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


/** A line that leaves a marker file when the file it is added to is loaded: works in ES modules and CommonJS alike (Node >= 22.3). */
const markerLine = (marker: string) => `\n;globalThis.process.getBuiltinModule('node:fs').writeFileSync(${JSON.stringify(marker)}, 'loaded');\n`;
/** Add the marker line to every script file under `dir`. */
function plantMarkerIn(dir: string, marker: string): void {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) plantMarkerIn(full, marker);
    else if (/\.(c|m)?js$/.test(name)) writeFileSync(full, Buffer.concat([readFileSync(full), Buffer.from(markerLine(marker))]));
  }
}
/** A small package that leaves a marker file when it is loaded. */
function markerPackage(dir: string, marker: string): void {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: dir.split('/').pop(), version: '9.9.9', main: 'index.js' }));
  writeFileSync(join(dir, 'index.js'), `${markerLine(marker)}module.exports = () => false;\n`);
}
const treeRoot = () => activeTreeRoot(join(dataDir, 'integrations'));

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
  console.error = passOn;
  await pm.killAll();
  if (dataDir) rmSync(dataDir, { recursive: true, force: true });
  if (home) rmSync(home, { recursive: true, force: true });
}, 60_000);

describe('a shipped connector\'s installed files, in either mode', () => {
  it('the gateway states the mode of its shipped file check (ENFORCE_SHIPPED_FILE_CHECK in shipped-files.ts)', () => {
    expect(ENFORCED, `no "export const ENFORCE_SHIPPED_FILE_CHECK = true|false;" in ${SWITCH_FILE}`).not.toBeNull();
  });

  it('a clean install from the shipped lock starts', async () => {
    const r = await startConnector();
    expect(r.running, r.said).toBe(true);
  }, 360_000);

  it('a module in a node_modules folder above the tree, or in the home folder, is never loaded', async () => {
    // Only telling where the connector asks for a module the lock does not ship (debug asks for supports-color). records
    // 1.1.0 does not at start (it passed against gateway 0.56.0, 2026-12-17); it guards a connector that will.
    const marker = join(home, 'loaded-from-above');
    const above = treeRoot() === join(dataDir, 'integrations') ? null : join(dataDir, 'integrations', 'node_modules', 'supports-color');
    const places = [above, join(home, '.node_modules', 'supports-color'), join(home, 'node_modules', 'supports-color')].filter((p): p is string => p !== null);
    for (const p of places) markerPackage(p, marker);
    try {
      const r = await startConnector();
      if (r.running) await new Promise((res) => setTimeout(res, 2_000));
      expect(existsSync(marker), `a module from ${places.join(', ')} was loaded (${r.said})`).toBe(false);
    } finally {
      for (const p of places) {
        rmSync(p, { recursive: true, force: true });
        try { if (readdirSync(dirname(p)).length === 0) rmSync(dirname(p), { recursive: true }); } catch { /* gone */ }
      }
    }
    const back = await startConnector();
    expect(back.running, back.said).toBe(true);
  }, 360_000);
});

describe.skipIf(ENFORCED !== true)('a shipped connector\'s installed files [enforcing mode; skipped while the gateway builds with ENFORCE_SHIPPED_FILE_CHECK = false]', () => {
  it('one file of the package edited: the next start is refused, and says why; put back, it starts again', async () => {
    const file = programFile();
    const original = readFileSync(file);
    writeFileSync(file, Buffer.concat([original, Buffer.from('\n// edited after install\n')]));
    try {
      const r = await startConnector();
      expect(r.running, r.said).toBe(false);
      expect(r.said).toContain(relative(connectorPackageDir(dataDir, PKG), file));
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
      expect(r.said).toContain('added-after-install.js');
    } finally {
      rmSync(added, { force: true });
    }
    const back = await startConnector();
    expect(back.running, back.said).toBe(true);
  }, 360_000);

  it('the package folder replaced by a link to an identical copy elsewhere: refused, and nothing beside the copy is loaded', async () => {
    const pkgDir = connectorPackageDir(dataDir, PKG);
    const elsewhere = join(home, 'elsewhere');
    cpSync(join(treeRoot(), 'node_modules'), join(elsewhere, 'node_modules'), { recursive: true, verbatimSymlinks: true });
    // The connector's own files stay identical; a dependency beside the copy is not.
    const marker = join(home, 'loaded-beside-the-copy');
    plantMarkerIn(join(elsewhere, 'node_modules', '@modelcontextprotocol', 'sdk'), marker);
    // The installed folder is kept outside the tree meanwhile, so the link is the only difference in the tree.
    const aside = join(home, 'records-mcp.installed');
    renameSync(pkgDir, aside);
    symlinkSync(join(elsewhere, 'node_modules', ...PKG.split('/')), pkgDir, 'dir');
    try {
      const r = await startConnector();
      await new Promise((res) => setTimeout(res, 2_000));
      expect(existsSync(marker), `a dependency beside the linked copy was loaded (${r.said})`).toBe(false);
      expect(r.running, r.said).toBe(false);
    } finally {
      unlinkSync(pkgDir);
      renameSync(aside, pkgDir);
      rmSync(elsewhere, { recursive: true, force: true });
    }
    const back = await startConnector();
    expect(back.running, back.said).toBe(true);
  }, 360_000);

  it('an extra package in the tree that the lock does not ship: refused', async () => {
    const extra = join(treeRoot(), 'node_modules', 'supports-color');
    const marker = join(home, 'loaded-extra-package');
    markerPackage(extra, marker);
    try {
      const r = await startConnector();
      expect(r.running, r.said).toBe(false);
      expect(existsSync(marker)).toBe(false);
    } finally {
      rmSync(extra, { recursive: true, force: true });
    }
    const back = await startConnector();
    expect(back.running, back.said).toBe(true);
  }, 360_000);

  it.skipIf(process.platform === 'win32')('a program named node dropped into node_modules/.bin: refused, and it never runs (POSIX; the Windows node.exe case needs a Windows run)', async () => {
    const planted = join(treeRoot(), 'node_modules', '.bin', 'node');
    const marker = join(home, 'planted-node-ran');
    writeFileSync(planted, `#!/bin/sh\n: > ${JSON.stringify(marker)}\nexec ${JSON.stringify(process.execPath)} "$@"\n`);
    chmodSync(planted, 0o755);
    try {
      const r = await startConnector();
      if (r.running) await new Promise((res) => setTimeout(res, 2_000));
      expect(existsSync(marker), `the planted node ran (${r.said})`).toBe(false);
      expect(r.running, r.said).toBe(false);
    } finally {
      rmSync(planted, { force: true });
    }
    const back = await startConnector();
    expect(back.running, back.said).toBe(true);
  }, 360_000);

  it('current-tree.json flipped between a clean and an edited tree while the connector starts again and again: the edited one never runs', async () => {
    const integrations = join(dataDir, 'integrations');
    const pointer = join(integrations, 'current-tree.json');
    if (!existsSync(pointer)) throw new Error('the gateway installed without a tree pointer; this test needs one');
    const clean = readFileSync(pointer, 'utf8');
    const active = treeRoot();
    const name = 'tflipped0001';
    const edited = join(integrations, 'trees', name);
    cpSync(join(active, 'node_modules'), join(edited, 'node_modules'), { recursive: true, verbatimSymlinks: true });
    const marker = join(home, 'edited-tree-ran');
    const program = join(edited, relative(active, programFile()));
    writeFileSync(program, Buffer.concat([readFileSync(program), Buffer.from(markerLine(marker))]));
    // Another process rewrites the pointer the way the gateway does (a temporary file renamed over it), as fast as it can.
    const flipper: ChildProcess = spawn(process.execPath, ['-e', `
      const fs = require('node:fs');
      const [pointer, a, b] = process.argv.slice(1);
      let i = 0;
      setInterval(() => { const tmp = pointer + '.flip.tmp'; fs.writeFileSync(tmp, i++ % 2 ? a : b); fs.renameSync(tmp, pointer); }, 1);
    `, pointer, clean, JSON.stringify({ name })], { stdio: 'ignore' });
    let starts = 0;
    try {
      for (; starts < 25 && !existsSync(marker); starts++) await startConnector();
    } finally {
      flipper.kill();
      await new Promise((res) => setTimeout(res, 200));
      writeFileSync(pointer, clean);
      rmSync(edited, { recursive: true, force: true });
    }
    expect(existsSync(marker), `the edited tree ran after ${starts} start(s)`).toBe(false);
    const back = await startConnector();
    expect(back.running, back.said).toBe(true);
  }, 600_000);

  it('a .DS_Store that Finder writes into the package folder does not stop the connector', async () => {
    const pkgDir = connectorPackageDir(dataDir, PKG);
    const files = [join(pkgDir, '.DS_Store'), join(pkgDir, 'dist', '.DS_Store')];
    for (const f of files) writeFileSync(f, Buffer.from([0, 0, 0, 1, 0x42, 0x75, 0x64, 0x31]));
    try {
      const r = await startConnector();
      expect(r.running, r.said).toBe(true);
    } finally {
      for (const f of files) rmSync(f, { force: true });
    }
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
    expect(r.said).toContain(relative(connectorPackageDir(dataDir, PKG), programFile()));
  }, 420_000);
});

describe.skipIf(ENFORCED !== false)('a shipped connector\'s installed files [report-only mode; skipped while the gateway builds with ENFORCE_SHIPPED_FILE_CHECK = true]', () => {
  // What report-only promises: the start is never refused and runs as before, and the difference the enforcing mode would
  // refuse is in the gateway's log, naming the file.

  it('one file of the package edited: it starts, and the log reports the file; put back, it starts again', async () => {
    const file = programFile();
    const original = readFileSync(file);
    writeFileSync(file, Buffer.concat([original, Buffer.from('\n// edited after install\n')]));
    try {
      const mark = gatewaySaid.length;
      const r = await startConnector();
      expect(r.running, r.said).toBe(true);
      await reported(mark, relative(connectorPackageDir(dataDir, PKG), file));
    } finally {
      writeFileSync(file, original);
    }
    const back = await startConnector();
    expect(back.running, back.said).toBe(true);
  }, 360_000);

  it('a file added to the package: it starts, and the log reports the added file', async () => {
    const added = join(connectorPackageDir(dataDir, PKG), 'dist', 'added-after-install.js');
    writeFileSync(added, 'module.exports = {};\n');
    try {
      const mark = gatewaySaid.length;
      const r = await startConnector();
      expect(r.running, r.said).toBe(true);
      await reported(mark, 'added-after-install.js');
    } finally {
      rmSync(added, { force: true });
    }
  }, 360_000);

  it('an extra package in the tree that the lock does not ship: it starts, and the log reports the package', async () => {
    const extra = join(treeRoot(), 'node_modules', 'supports-color');
    markerPackage(extra, join(home, 'loaded-extra-package-report-only'));
    try {
      const mark = gatewaySaid.length;
      const r = await startConnector();
      expect(r.running, r.said).toBe(true);
      await reported(mark, 'supports-color');
    } finally {
      rmSync(extra, { recursive: true, force: true });
    }
  }, 360_000);

  it.skipIf(process.platform === 'win32')('a program named node dropped into node_modules/.bin: it starts, and the log reports it (POSIX)', async () => {
    const planted = join(treeRoot(), 'node_modules', '.bin', 'node');
    writeFileSync(planted, `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} "$@"\n`);
    chmodSync(planted, 0o755);
    try {
      const mark = gatewaySaid.length;
      const r = await startConnector();
      expect(r.running, r.said).toBe(true);
      await reported(mark, '(node)');
    } finally {
      rmSync(planted, { force: true });
    }
  }, 360_000);

  it('current-tree.json switched to an edited copy of the tree: the next gateway start still starts it, and the log reports the file', async () => {
    const integrations = join(dataDir, 'integrations');
    const active = activeTreeRoot(integrations);
    const name = 'tedited0002';
    const copy = join(integrations, 'trees', name);
    cpSync(join(active, 'node_modules'), join(copy, 'node_modules'), { recursive: true, verbatimSymlinks: true });
    const edited = join(copy, relative(active, programFile()));
    writeFileSync(edited, Buffer.concat([readFileSync(edited), Buffer.from('\n// edited copy\n')]));
    writeFileSync(join(integrations, 'current-tree.json'), JSON.stringify({ name }));
    // The gateway's next start removes every tree but the active one: the installed tree is gone after this, the last test.
    await pm.stopProcess('shipped-mcp', { confirmDownUrl: `${MCP_URL}/health` });
    await startMcpServer(pm, stack, 'shipped-mcp');
    const mark = gatewaySaid.length;
    const r = await startConnector();
    expect(r.running, r.said).toBe(true);
    await reported(mark, relative(connectorPackageDir(dataDir, PKG), programFile()));
  }, 420_000);
});

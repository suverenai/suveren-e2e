/**
 * Seam: the gateway's "Suveren for Claude Desktop" file (.mcpb) → the AI app that installs it → the gateway's MCP server.
 *
 * The rule (doc/engineering.md, "Seams: no stand-in where we ship"): the consumer gets the REAL output of the REAL producer.
 * Before this test, the gateway's own unit test zipped a fake bridge (`console.log("bridge")`), and CI ran the bridge file
 * copied out of the bundle with SUVEREN_MCP_URL typed by hand; nothing ran the file a person downloads, the way the app
 * runs it.
 *
 * Real: the Authority Server (`next start`), the installed gateway (`server.js` of an npm package), the .mcpb downloaded
 * from the gateway's own address with a signed-in page session, unpacked, and started exactly as its manifest says
 * (`server.mcp_config`: command, args, env, with `${__dirname}` and `${user_config.*}` filled in as the MCPB format
 * defines). An MCP client then talks to it over stdio, as Claude Desktop does.
 * The only stand-in: Claude Desktop itself (the MCP client here is the SDK's).
 *
 *   HAP_E2E_SEAM_GATEWAY_DIR=<installed @suveren/gateway> SUVEREN_DB_URL=... npx vitest run test/seam-claude-desktop-extension.test.ts
 *
 * Not covered: Claude Desktop's own installer (signature check, its bundled Node), Windows (no `unzip` there).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { npmLimits } from '../src/helpers/gateway-stack.js';
import { e2ePort } from '../src/helpers/ports.js';

const GW_DIR = process.env.HAP_E2E_SEAM_GATEWAY_DIR;
const HELPER = process.env.HAP_E2E_HELPER_APP;
const skipReason = !GW_DIR || !existsSync(join(GW_DIR, 'server.js'))
  ? 'set HAP_E2E_SEAM_GATEWAY_DIR to an installed @suveren/gateway package (the folder with server.js)'
  : !process.env.SUVEREN_DB_URL
    ? 'SUVEREN_DB_URL is not set (the Authority Server needs a Postgres)'
    : process.platform === 'win32' ? 'needs `unzip` (not on Windows)' : '';
if (skipReason) console.error(`[seam-claude-desktop-extension] SKIPPED: ${skipReason}`);

const BASE = process.env.HAP_E2E_SEAM_PORT_BASE ? Number(process.env.HAP_E2E_SEAM_PORT_BASE) + 5 : e2ePort(13605);
const AS_PORT = BASE;
const CP_PORT = BASE + 1;
const MCP_PORT = BASE + 2;
const AS_URL = `http://localhost:${AS_PORT}`;
const GW = `http://127.0.0.1:${CP_PORT}`;
const PASSWORD = 'seam-mcpb-password-1';

const pm = new ProcessManager();
const work = mkdtempSync(join(tmpdir(), 'hap-e2e-seam-mcpb-'));

async function json(base: string, method: string, path: string, o: { body?: unknown; headers?: Record<string, string> } = {}) {
  const res = await fetch(`${base}${path}`, {
    method, headers: { 'content-type': 'application/json', ...(o.headers ?? {}) },
    body: o.body === undefined ? undefined : JSON.stringify(o.body),
  });
  const text = await res.text();
  let body: any = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = { raw: text.slice(0, 500) }; }
  return { status: res.status, body, headers: res.headers };
}

/** `${__dirname}` and `${user_config.<key>}` filled in, as the MCPB manifest format defines them. */
function fill(value: string, dir: string, userConfig: Record<string, string>): string {
  return value
    .replace(/\$\{__dirname\}/g, dir)
    .replace(/\$\{user_config\.([A-Za-z0-9_]+)\}/g, (_m, k: string) => {
      if (!(k in userConfig)) throw new Error(`the manifest asks for user_config.${k}, which this test does not know`);
      return userConfig[k];
    });
}

describe.skipIf(!!skipReason)('seam: the Claude Desktop extension, run as its manifest says', () => {
  let h: Record<string, string>;

  beforeAll(async () => {
    await pm.startSP(AS_PORT, {
      name: 'as-seam-mcpb',
      env: { SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DASHBOARD_ORIGIN: AS_URL, SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS: '1' },
    });
    const home = join(work, 'home');
    mkdirSync(home, { recursive: true });
    const env: NodeJS.ProcessEnv = {};
    for (const [k, v] of Object.entries(process.env)) if (!/^(SUVEREN_|HAP_UI_DIST|NODE_EXTRA_CA_CERTS)/.test(k)) env[k] = v;
    Object.assign(env, {
      HOME: home,
      npm_config_cache: process.env.npm_config_cache ?? join(homedir(), '.npm'),
      SUVEREN_DATA_DIR: join(work, 'data'),
      SUVEREN_CP_PORT: String(CP_PORT),
      SUVEREN_MCP_PORT: String(MCP_PORT),
      SUVEREN_AS_URL: AS_URL,
      ...npmLimits(),
      ...(HELPER ? { SUVEREN_HELPER_APP: HELPER, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' } : {}),
    });
    await pm.startManaged('gw-seam-mcpb', process.execPath, [join(GW_DIR!, 'server.js')], {
      cwd: GW_DIR!, env, healthUrl: `${GW}/health`, port: CP_PORT, timeoutMs: 60_000,
    });
    await pm.waitForHealth(`http://127.0.0.1:${MCP_PORT}/health`, 60_000);

    const email = `seam-mcpb-${randomBytes(4).toString('hex')}@test.local`;
    const reg = await json(AS_URL, 'POST', '/api/auth/register', { body: { name: 'Seam Person', email } });
    expect([200, 201], JSON.stringify(reg.body)).toContain(reg.status);
    const apiKey = reg.body.apiKey as string;
    const login = await json(GW, 'POST', '/auth/login', { headers: { 'x-api-key': apiKey }, body: {} });
    expect(login.status, JSON.stringify(login.body)).toBe(200);
    const set = await json(GW, 'POST', '/auth/password/set', { headers: { origin: GW, 'x-api-key': apiKey }, body: { password: PASSWORD } });
    expect(set.status, JSON.stringify(set.body)).toBe(200);
    const cookie = /suveren_page_session=([^;]+)/.exec(set.headers.get('set-cookie') ?? '')?.[1];
    h = { origin: GW, cookie: `suveren_page_session=${cookie}`, 'x-suveren-session': set.body.sessionToken as string };
  }, 300_000);

  afterAll(async () => {
    await pm.killAll();
    rmSync(work, { recursive: true, force: true });
  }, 120_000);

  it('the downloaded .mcpb starts from its manifest and the AI gets the gateway\'s tools', async () => {
    // What the page's download link fetches (apps/ui: "Suveren for Claude Desktop").
    const res = await fetch(`${GW}/mcp/claude-desktop-extension`, { headers: h });
    expect(res.status, await res.clone().text().catch(() => '')).toBe(200);
    const file = join(work, 'suveren.mcpb');
    writeFileSync(file, Buffer.from(await res.arrayBuffer()));
    const dir = join(work, 'installed-extension');
    mkdirSync(dir);
    execFileSync('unzip', ['-q', file, '-d', dir]);

    const manifest = JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8'));
    const cfg = manifest.server?.mcp_config;
    expect(cfg?.command, JSON.stringify(manifest.server)).toBeTruthy();
    expect(existsSync(join(dir, manifest.server.entry_point)), `entry_point ${manifest.server.entry_point} is in the file`).toBe(true);
    // No token was set for this gateway, so the manifest must ask for none (else the app would demand one).
    expect(manifest.user_config ?? {}).toEqual({});

    const env: Record<string, string> = {};
    for (const [k, v] of Object.entries(cfg.env ?? {})) env[k] = fill(String(v), dir, {});
    // The app starts the command with its own environment: PATH only, no SUVEREN_* of this test.
    const transport = new StdioClientTransport({
      command: cfg.command,
      args: (cfg.args ?? []).map((a: string) => fill(a, dir, {})),
      env: { PATH: process.env.PATH ?? '', HOME: join(work, 'home'), ...env },
      stderr: 'pipe',
    });
    let stderr = '';
    transport.stderr?.on('data', (c: Buffer) => { stderr += c.toString(); });
    const client = new Client({ name: 'seam-claude-desktop', version: '1.0.0' }, { capabilities: {} });
    try {
      await client.connect(transport);
      const tools = await client.listTools();
      const names = tools.tools.map((t) => t.name);
      expect(names, `bridge stderr: ${stderr}`).toContain('list-authorizations');
      const r = await client.callTool({ name: 'list-authorizations', arguments: {} });
      const text = ((r.content ?? []) as Array<{ text?: string }>).map((x) => x.text ?? '').join('\n');
      expect(r.isError, text).not.toBe(true);
      expect(text.length, 'list-authorizations answers with text').toBeGreaterThan(0);
    } catch (e) {
      throw new Error(`${e instanceof Error ? e.message : String(e)}\nbridge stderr: ${stderr}`);
    } finally {
      await client.close().catch(() => undefined);
    }
  }, 120_000);
});

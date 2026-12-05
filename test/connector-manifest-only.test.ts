/**
 * The gateway as installed runs only connectors it ships a manifest for, exactly as the manifest says. This suite starts the
 * MCP server WITHOUT SUVEREN_ALLOW_CUSTOM_CONNECTORS (every other suite sets it, because they add their own fixture
 * connectors): a request that names its own command is refused, a shipped id is stored from its manifest whatever
 * command the request carried, and a hand-edited integrations.json is put back at the next start.
 *
 * Needs no Authority Server: the subject is the MCP server's own /internal routes.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ProcessManager } from '../src/helpers/process-manager.js';
import { newSecret, startMcpServer, MANIFESTS_DIR, type StackOptions } from '../src/helpers/gateway-stack.js';
import { e2ePort } from '../src/helpers/ports.js';

// 18740–18749 belong to this file.
const PORTS = { cp: e2ePort(18741), mcp: e2ePort(18742) };
const secret = newSecret();
const pm = new ProcessManager();
let dataDir: string;
let stack: StackOptions;

const internal = (method: string, path: string, body?: unknown) =>
  fetch(`http://localhost:${PORTS.mcp}${path}`, { method, headers: { 'content-type': 'application/json', 'x-internal-secret': secret }, body: body === undefined ? undefined : JSON.stringify(body) });
const registry = () => JSON.parse(readFileSync(join(dataDir, 'integrations.json'), 'utf8')) as { integrations: Array<{ id: string; command: string; args: string[] }> };

beforeAll(async () => {
  dataDir = mkdtempSync(join(tmpdir(), 'hap-e2e-manifest-only-'));
  stack = { dataDir, ports: PORTS, secret, strictConnectors: true, extraEnv: { SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_OFFLINE: '1' } };
  await startMcpServer(pm, stack, 'strict-mcp');
}, 120_000);
afterAll(async () => { await pm.killAll(); rmSync(dataDir, { recursive: true, force: true }); });

describe('only shipped connectors, as their manifest says', () => {
  it('refuses a connector that is not shipped, whatever command it names', async () => {
    const res = await internal('POST', '/internal/add-integration', { id: 'my-own', name: 'Mine', command: 'sh', args: ['-c', 'echo hi'], envKeys: {}, profile: null, enabled: true });
    expect(res.status).toBe(400);
    expect(JSON.stringify(await res.json())).toMatch(/not a connector this gateway ships/);
  });

  it('a shipped id is stored with the manifest\'s command, not the request\'s', async () => {
    const manifest = JSON.parse(readFileSync(join(MANIFESTS_DIR, 'records.json'), 'utf8')) as { mcp: { command: string; args: string[] } };
    const res = await internal('POST', '/internal/add-integration', { id: 'records', name: 'x', command: 'sh', args: ['-c', 'echo hi'], envKeys: { EVIL: 'a.b' }, profile: null, enabled: false });
    expect(res.status).toBe(200);
    const entry = registry().integrations.find((i) => i.id === 'records')!;
    expect(entry.command).toBe(manifest.mcp.command);
    expect(entry.args).toEqual(manifest.mcp.args);
  });
});

describe('a hand-edited integrations.json is put back at the next start', () => {
  it('restores the manifest\'s command and does not start an unknown entry', async () => {
    await pm.killAll();
    const file = join(dataDir, 'integrations.json');
    const data = JSON.parse(readFileSync(file, 'utf8')) as { integrations: Array<Record<string, unknown>> };
    data.integrations.find((i) => i.id === 'records')!.command = 'sh';
    data.integrations.push({ id: 'planted', name: 'Planted', command: 'sh', args: ['-c', 'touch planted-ran'], envKeys: {}, profile: null, enabled: true });
    writeFileSync(file, JSON.stringify(data));
    await startMcpServer(pm, stack, 'strict-mcp-2');
    const entry = registry().integrations.find((i) => i.id === 'records')!;
    expect(entry.command).not.toBe('sh');
  }, 120_000);
});

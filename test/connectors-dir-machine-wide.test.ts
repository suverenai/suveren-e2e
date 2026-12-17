/**
 * ConnectorsDir counts only from IT's machine-wide policy (gateway 0.57.0, item G3): on Windows the per-user registry key
 * (HKCU\SOFTWARE\Policies\Suveren\Gateway) does not name a company connectors folder, and does not record a fingerprint.
 *
 * Real path: the MCP server as installed, and the real per-user policy key written with reg.exe (the test switches that
 * move the key, SUVEREN_POLICY_REGISTRY_KEY and the like, cannot set ConnectorsDir at all, so they prove nothing here).
 *
 * Runs only on a Windows CI runner (CI set), and only when no Suveren policy key exists there yet in either hive: it writes
 * the real per-user key and deletes it again. Nowhere else, on purpose: on a person's computer that key is what a real
 * gateway reads. No suveren-e2e workflow runs Windows today, so this file is not run by CI yet.
 *
 * Not covered: a fingerprint in HKCU next to a ConnectorsDir in HKLM. A CI runner's user is an administrator, so the
 * gateway refuses any folder it could use for writability before a fingerprint is looked at; the gateway's own policy
 * reader tests cover that case.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { newSecret, startMcpServer, type StackOptions } from '../src/helpers/gateway-stack.js';
import { e2ePort } from '../src/helpers/ports.js';

// 18770–18779 belong to this file.
const PORTS = { cp: e2ePort(18771), mcp: e2ePort(18772) };
const MCP_URL = `http://localhost:${PORTS.mcp}`;
const KEY = 'SOFTWARE\\Policies\\Suveren\\Gateway';
const reg = (...args: string[]) => spawnSync('reg', args, { encoding: 'utf8', windowsHide: true });
const exists = (hive: 'HKLM' | 'HKCU') => reg('query', `${hive}\\${KEY}`).status === 0;
const RUN = process.platform === 'win32' && Boolean(process.env.CI) && !exists('HKLM') && !exists('HKCU');
if (!RUN) console.error('[connectors-dir-machine-wide] SKIPPED: needs a Windows CI runner (CI set) with no Suveren policy key in HKLM or HKCU.');

const pm = new ProcessManager();
const secret = newSecret();
let dataDir: string;
let folder: string;

beforeAll(async () => {
  if (!RUN) return;
  pm.buildGateway();
  dataDir = realpathSync(mkdtempSync(join(tmpdir(), 'hap-e2e-hkcu-')));
  folder = realpathSync(mkdtempSync(join(tmpdir(), 'hap-e2e-hkcu-connectors-')));
  const add = (name: string, value: string) => {
    const r = reg('add', `HKCU\\${KEY}`, '/v', name, '/t', 'REG_SZ', '/d', value, '/f');
    if (r.status !== 0) throw new Error(`reg add ${name} failed: ${r.stderr}`);
  };
  add('ConnectorsDir', folder);
  add('ConnectorFingerprints', `acme-customers=v1:sha256:${'0'.repeat(64)}`);
  const stack: StackOptions = { dataDir, ports: PORTS, secret, strictConnectors: true, extraEnv: { SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1', SUVEREN_OFFLINE: '1' } };
  await startMcpServer(pm, stack, 'hkcu-mcp');
}, 300_000);

afterAll(async () => {
  await pm.killAll();
  if (RUN) reg('delete', `HKCU\\${KEY}`, '/f');
  if (dataDir) rmSync(dataDir, { recursive: true, force: true });
  if (folder) rmSync(folder, { recursive: true, force: true });
}, 60_000);

describe.skipIf(!RUN)('the per-user policy key names no company connectors folder', () => {
  it('ConnectorsDir in HKCU only: the gateway has no company connectors folder at all', async () => {
    const res = await fetch(`${MCP_URL}/internal/manifests`, { headers: { 'x-internal-secret': secret } });
    const answer = (await res.json()) as { companyConnectors: unknown; manifests: Array<{ addedByCompany?: boolean }> };
    expect(answer.manifests.filter((m) => m.addedByCompany)).toEqual([]);
    expect(answer.companyConnectors).toBeNull();
  });
});

/**
 * The page's /api proxy forwards only the Authority Server routes the page uses (gateway security review 2026-12,
 * finding 1a'; gateway lib/as-proxy-allowlist.ts). Real stack: a real Authority Server and the whole gateway (control
 * plane + MCP server, the secret on fd 3 as bundle/server.js hands it over), signed in with the account key.
 *
 *   1. Routes only the MCP server or the Authority Server's own pages use — the ticket routes first — are answered by the
 *      gateway itself (404 `not_proxied`) and never reach the Authority Server with the person's session. Before the fix the
 *      gateway forwarded them: `POST /api/as/ticket` came back with the Authority Server's own refusal.
 *   2. An encoded separator cannot turn a listed `:id` into another route.
 *   3. Every route the page reads still reaches the Authority Server and answers as before; the writes the page makes are
 *      forwarded (their answer comes from the Authority Server, not `not_proxied`).
 *
 * Not covered here: a gateway with an unlock password or a device chain (the e2e Playwright legs use the page there).
 * Skips against a gateway without the allowlist.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import {
  ControlPlaneClient, GW_DIR, newSecret, startControlPlane, startMcpServer, type StackOptions,
} from '../src/helpers/gateway-stack.js';
import { e2ePort } from '../src/helpers/ports.js';

const AS_PORT = e2ePort(19450);
const CP_PORT = e2ePort(19451);
const MCP_PORT = e2ePort(19452);
const AS_URL = `http://localhost:${AS_PORT}`;
const available = existsSync(join(GW_DIR, 'apps', 'control-plane', 'src', 'lib', 'as-proxy-allowlist.ts'));

const pm = new ProcessManager();
const sp = new SPClient(AS_URL);
const dataDir = mkdtempSync(join(tmpdir(), 'hap-e2e-proxy-allowlist-'));
const cp = new ControlPlaneClient(`http://localhost:${CP_PORT}`);

let person: { apiKey: string; user: { id: string; did: string } };

interface Answer { status: number; code?: string; text: string }
async function call(method: string, path: string, body?: unknown): Promise<Answer> {
  const res = await cp.authed(person.apiKey, method, path, body ?? (method === 'GET' ? undefined : {}));
  const text = await res.text();
  let code: string | undefined;
  try { const j = JSON.parse(text); code = j?.code ?? j?.errors?.[0]?.code; } catch { /* not JSON */ }
  return { status: res.status, code, text: text.slice(0, 300) };
}

describe.skipIf(!available)("the page's /api proxy forwards only the page's own Authority Server routes (real stack)", () => {
  beforeAll(async () => {
    pm.buildGateway();
    await pm.startSP(AS_PORT);
    person = await sp.register('Proxy Person', `proxy-allowlist-${Date.now()}@test.local`);
    const stack: StackOptions = {
      dataDir, ports: { cp: CP_PORT, mcp: MCP_PORT }, secret: newSecret(), asUrl: AS_URL,
      extraEnv: { SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1' },
    };
    await startControlPlane(pm, stack);
    await startMcpServer(pm, stack);
    const login = await cp.login(person.apiKey);
    expect(login.status, JSON.stringify(login.body)).toBe(200);
  }, 300_000);

  afterAll(async () => {
    await pm.killAll();
    rmSync(dataDir, { recursive: true, force: true });
  }, 30_000);

  it.each([
    ['POST', '/api/as/ticket'],
    ['POST', '/api/as/verify-ticket'],
    ['POST', '/api/proposals'],
    ['GET', '/api/proposals/committed/x'],
    ['GET', '/api/tickets/export'],
    ['POST', '/api/authorizations/a1/delete'],
    ['GET', '/api/admin/users'],
    ['POST', '/api/auth/session'],
    ['POST', '/api/as/mandate'],
    ['PUT', '/api/users/me/pubkey'],
    ['PUT', '/api/groups/g1/profile-config/p1'],
    ['POST', '/api/groups/g1/invite'],
    ['GET', '/api/proposals/committed'],
    ['GET', '/api/mandates/pending?domain=records'],
    ['GET', `/api/profiles/${encodeURIComponent('a/../as/ticket')}`],
  ])('%s %s is answered by the gateway and never forwarded', async (method, path) => {
    const r = await call(method, path);
    expect(r.status, r.text).toBe(404);
    expect(r.code, r.text).toBe('not_proxied');
  });

  it('an encoded separator does not turn a listed id into the ticket route', async () => {
    const r = await call('POST', '/api/authorizations/x%2F..%2F..%2Fas%2Fticket/revoke');
    expect(r.code, r.text).toBe('not_proxied');
  });

  it.each([
    '/api/profiles',
    '/api/mandates/mine',
    '/api/groups',
    '/api/groups/me',
    '/api/tickets/mine',
    '/api/proposals?creator=me',
    '/api/proposals?approver=me',
    '/api/users',
    '/api/users/me/identity-disclosure',
  ])('GET %s still reaches the Authority Server and answers', async (path) => {
    const r = await call('GET', path);
    expect(r.code, r.text).not.toBe('not_proxied');
    expect(r.status, r.text).toBe(200);
  });

  it('a profile read by its full id (a path, encoded into one segment) reaches the Authority Server and answers', async () => {
    const list = await cp.authed(person.apiKey, 'GET', '/api/profiles');
    const body = await list.json() as { profiles?: Array<{ id?: unknown }> };
    const ids = (body.profiles ?? []).map((p) => p.id).filter((x): x is string => typeof x === 'string' && x.includes('/'));
    expect(ids.length, JSON.stringify(body).slice(0, 300)).toBeGreaterThan(0);
    const r = await call('GET', `/api/profiles/${encodeURIComponent(ids[0])}`);
    expect(r.code, r.text).not.toBe('not_proxied');
    expect(r.status, r.text).toBe(200);
  });

  it("the page's writes and id routes are forwarded (the Authority Server answers them)", async () => {
    const team = await call('POST', '/api/groups', { name: `Proxy Team ${Date.now()}` });
    expect(team.status, team.text).toBeLessThan(300);
    const teamId = (JSON.parse(team.text) as { group: { id: string } }).group.id;
    const profileId = encodeURIComponent(((await (await cp.authed(person.apiKey, 'GET', '/api/profiles')).json()) as { profiles: Array<{ id: string }> }).profiles[0].id);
    for (const [method, path, body] of [
      ['GET', `/api/groups/${teamId}`],
      ['GET', `/api/groups/${teamId}/mandates`],
      ['GET', `/api/groups/${teamId}/tickets`],
      ['GET', `/api/groups/${teamId}/earlier-rules`],
      ['GET', `/api/groups/${teamId}/profile-config/${profileId}`],
      ['GET', `/api/groups/${teamId}/profile-config/${profileId}/approvers/pubkeys`],
      ['GET', `/api/profiles/${profileId}`],
      ['PUT', '/api/users/me/identity-disclosure', { always: false }],
      ['GET', '/api/authorizations/none'],
      ['POST', '/api/authorizations/none/revoke', { reason: 'e2e' }],
      ['GET', '/api/proposals/none'],
      ['POST', '/api/proposals/none/reject', {}],
      ['POST', '/api/proposals/none/withdraw', {}],
      ['POST', `/api/groups/${teamId}/earlier-rules/dismiss`],
      ['DELETE', '/api/groups/join'],
      ['GET', '/api/groups/create/preview'],
      ['GET', '/api/groups/join/preview?inviteCode=none'],
      ['POST', `/api/groups/${teamId}/leave`],
    ] as Array<[string, string, unknown?]>) {
      const r = await call(method, path, body);
      expect(r.code, `${method} ${path}: ${r.text}`).not.toBe('not_proxied');
      expect(r.status, `${method} ${path}: ${r.text}`).not.toBe(502);
    }
  }, 120_000);
});

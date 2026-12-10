/**
 * Nobody joins a personal workspace. A personal workspace has exactly one
 * member, its owner (an account is Personal OR in one team, 2026-10-11), but
 * its row still carries an 8-character invite code. That code must open
 * nothing: the join route and the join screen answer it exactly as an unknown
 * code, so the code's existence is not revealed either. A team's code keeps
 * working. Real stack: the Authority Server over HTTP and its dashboard in a
 * real browser.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { chromium, type Browser, type Page } from '@playwright/test';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { AS_DIR } from '../src/helpers/as-dir.js';
import { e2ePort } from '../src/helpers/ports.js';

const AS_PORT = e2ePort(19975);
const AS_URL = `http://localhost:${AS_PORT}`;
/** Only meaningful against an AS that has join requests (WS0). */
const available = existsSync(join(AS_DIR, 'src', 'app', 'api', 'groups', '[id]', 'requests', 'route.ts'));

const pm = new ProcessManager();
const sp = new SPClient(AS_URL);

type User = { apiKey: string; user: { id: string } };
let owner: User; // has only a personal workspace
let eve: User; // tries to join it
let admin: User; // runs a team
let personal: { id: string; inviteCode: string };
let team: { group: { id: string }; inviteCode: string };
let browser: Browser;

async function as(u: User, method: string, path: string, body?: unknown) {
  const res = await fetch(`${AS_URL}${path}`, {
    method, headers: { 'X-API-Key': u.apiKey, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, body: await res.json().catch(() => ({})) as any };
}

async function dashboard(u: User): Promise<Page> {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  await page.goto(`${AS_URL}/login`, { waitUntil: 'networkidle' });
  // With device keys on, the API key field sits behind "Sign in with an API key instead".
  { const k = page.getByTestId('api-key-signin'); if (await k.count()) await k.locator('summary').click(); }
  await page.locator('input[name="apiKey"]').fill(u.apiKey);
  await page.locator('form:has(input[name="apiKey"]) button[type="submit"]').click();
  await page.waitForURL((url) => !url.toString().includes('/login'), { timeout: 45_000 });
  return page;
}

/** What the join screen says after "Join" with `code`. */
async function joinScreenAnswer(page: Page, code: string): Promise<string> {
  await page.goto(`${AS_URL}/dashboard/groups/join`, { waitUntil: 'networkidle' });
  await page.locator('input[name="inviteCode"]').fill(code);
  await page.locator('form:has(input[name="inviteCode"]) button[type="submit"]').click();
  const msg = page.getByText(/invalid or expired invite code/i);
  await msg.waitFor({ timeout: 20_000 });
  return (await msg.innerText()).trim();
}

describe.skipIf(!available)('nobody joins a personal workspace (real Authority Server + browser)', () => {
  beforeAll(async () => {
    browser = await chromium.launch({ headless: true, args: ['--disable-blink-features=AutomationControlled'] });
    await pm.startSP(AS_PORT);
    const t = Date.now();
    owner = await sp.register('Olga Owner', `pj-owner-${t}@test.local`);
    eve = await sp.register('Eve Outsider', `pj-eve-${t}@test.local`);
    admin = await sp.register('Anton Admin', `pj-admin-${t}@test.local`);
    team = await sp.createGroup(admin.apiKey, `PJ Team ${t}`);

    const groups = await as(owner, 'GET', '/api/groups');
    expect(groups.status, JSON.stringify(groups.body)).toBe(200);
    const p = (groups.body.groups as Array<{ id: string; inviteCode: string; isPersonal?: boolean }>).find((g) => g.isPersonal);
    expect(p, 'the owner has a personal workspace').toBeTruthy();
    personal = { id: p!.id, inviteCode: p!.inviteCode };
    expect(personal.inviteCode).toMatch(/^[0-9a-f]{8}$/);
  }, 180_000);

  afterAll(async () => {
    if (browser) await browser.close().catch(() => {});
    await pm.killAll();
  }, 30_000);

  it('POST /api/groups/join answers a personal code exactly like an unknown code; no request is made', async () => {
    const viaPersonal = await as(eve, 'POST', '/api/groups/join', { inviteCode: personal.inviteCode });
    const viaUnknown = await as(eve, 'POST', '/api/groups/join', { inviteCode: 'zz99zz99' });
    expect(viaPersonal.status).toBe(404);
    expect(viaPersonal).toEqual(viaUnknown);

    const me = await as(eve, 'GET', '/api/groups/me');
    expect(me.body.pendingRequest ?? null).toBeNull();
    const requests = await as(owner, 'GET', `/api/groups/${personal.id}/requests`);
    expect(JSON.stringify(requests.body)).not.toContain(eve.user.id);
  }, 30_000);

  it('the join preview answers a personal code exactly like an unknown code', async () => {
    const viaPersonal = await as(eve, 'GET', `/api/groups/join/preview?inviteCode=${personal.inviteCode}`);
    const viaUnknown = await as(eve, 'GET', '/api/groups/join/preview?inviteCode=zz99zz99');
    expect(viaPersonal.status).toBe(404);
    expect(viaPersonal).toEqual(viaUnknown);
  }, 30_000);

  it('the join screen in the dashboard says the same for a personal code as for an unknown one', async () => {
    const page = await dashboard(eve);
    try {
      const forPersonal = await joinScreenAnswer(page, personal.inviteCode);
      const forUnknown = await joinScreenAnswer(page, 'zz99zz99');
      expect(forPersonal).toBe(forUnknown);
      await expect(page.getByRole('button', { name: 'Ask to join' }).count()).resolves.toBe(0);
    } finally { await page.close(); }
  }, 120_000);

  it('a personal workspace gets no new invite code', async () => {
    const r = await as(owner, 'POST', `/api/groups/${personal.id}/invite`, {});
    expect(r.status).toBe(400);
  }, 30_000);

  it('twin: a team code still creates a request the admin confirms', async () => {
    const asked = await as(eve, 'POST', '/api/groups/join', { inviteCode: team.inviteCode });
    expect(asked.status, JSON.stringify(asked.body)).toBe(202);
    expect(asked.body.request).toMatchObject({ groupId: team.group.id, status: 'pending' });

    const confirmed = await as(admin, 'POST', `/api/groups/${team.group.id}/requests/${eve.user.id}`, { action: 'confirm' });
    expect(confirmed.status, JSON.stringify(confirmed.body)).toBe(200);
    const me = await as(eve, 'GET', '/api/groups/me');
    expect(me.body.group?.id).toBe(team.group.id);
  }, 30_000);

  it('the personal workspace still has exactly one member, its owner', async () => {
    const r = await as(owner, 'GET', `/api/groups/${personal.id}`);
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    expect((r.body.members as Array<{ userId: string }>).map((m) => m.userId)).toEqual([owner.user.id]);
  }, 30_000);
});

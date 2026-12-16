/**
 * (No approver is named: the gateway refuses a team mandate whose approver has no device chain, "a mandate does not mix
 * accounts with and without one", and the company administrator has only a passkey here, no gateway or phone yet. The
 * mandate this job gives is automatic and has no approval cap, so none is needed.)
 *
 * Kit with a gateway, part 1: what the company's administrator does on the freshly installed Authority Server (the kit's
 * README, steps 7 on, and the team pages): sign in with a passkey, find the team install.sh made, enable one profile for it
 * (Team > Profiles > Configure > "May create mandates"), and add one person with the server's own command.
 *
 * Supported paths only, no database writes:
 *   - the administrator's passkey: made and used over the HTTP routes the dashboard uses (src/helpers/admin-passkey.ts, a
 *     software passkey: the server verifies it like a browser's);
 *   - the profile: PUT /api/groups/:id/profile-config/:profileId, the route the Configure form saves to;
 *   - the person: `docker compose exec as suveren-as create-user`, the command the README and the CLI usage name.
 *
 * Reads $KITGW_DIR/state.json (01-install-kit.sh) and adds teamId, recordsProfile and the person's sign-in code to it.
 */
import { test, expect } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { adminPasskeySession } from '../../src/helpers/admin-passkey';
import { readState, writeState } from '../../src/helpers/kit-state';

test.describe.configure({ mode: 'serial' });

let st = readState();
let cookie = '';

async function as(method: string, path: string, body?: unknown): Promise<{ status: number; json: any }> {
  const res = await fetch(`${st.asUrl}${path}`, {
    method,
    headers: { cookie: `hap-session=${cookie}`, origin: st.asUrl, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json: any = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  return { status: res.status, json };
}
const show = (r: { status: number; json: unknown }): string => `${r.status} ${JSON.stringify(r.json)}`;

test('1. the administrator registers a passkey from the install key and signs in with it', async () => {
  cookie = await adminPasskeySession(st.asUrl, st.adminApiKey);
  const me = await as('GET', '/api/groups/me');
  expect(me.status, show(me)).toBe(200);
  console.log(`ok: administrator signed in with a passkey; team "${me.json.group?.name}"`);
  expect(me.json.group, 'install.sh made the company team').toBeTruthy();
  st = writeState({ teamId: me.json.group.id as string, teamName: me.json.group.name as string });
  const users = await as('GET', '/api/users');
  expect(users.status, show(users)).toBe(200);
  const admin = (users.json.users ?? users.json).find((u: any) => u.email === st.adminEmail);
  expect(admin?.id, show(users)).toBeTruthy();
  st = writeState({ adminId: admin.id as string });
});

test('2. one profile is enabled for the team: the newest records profile, everyone may create mandates', async () => {
  const list = await as('GET', '/api/profiles?q=records');
  expect(list.status, show(list)).toBe(200);
  const ids: string[] = (list.json.profiles as Array<{ id: string }>).map((p) => p.id).filter((id) => /\/records@[0-9.]+$/.test(id));
  expect(ids.length, 'the server serves a records profile').toBeGreaterThan(0);
  ids.sort((a, b) => a.split('@')[1].localeCompare(b.split('@')[1], undefined, { numeric: true }));
  const profile = ids.at(-1)!;
  const put = await as('PUT', `/api/groups/${st.teamId}/profile-config/${encodeURIComponent(profile)}`, {
    approvers: [], grantors: 'all',
  });
  expect(put.status, show(put)).toBe(200);
  const got = await as('GET', `/api/groups/${st.teamId}/profile-config/${encodeURIComponent(profile)}`);
  expect(got.status, show(got)).toBe(200);
  expect(got.json.config.grantors, show(got)).toBe('all');
  console.log(`ok: ${profile} enabled for team ${st.teamId}: grantors=all, no approvers`);
  st = writeState({ recordsProfile: profile });
});

test('3. one person is added with suveren-as create-user and gets a one-time sign-in code', async () => {
  const email = process.env.KITGW_PERSON_EMAIL ?? 'person@company.test';
  const name = 'Pat Person';
  const out = execFileSync('docker', ['compose', 'exec', '-T', 'as', 'suveren-as', 'create-user', '--email', email, '--name', name], { cwd: st.kitDir, encoding: 'utf8' });
  const code = /Sign-in code:\s+(\S+)/.exec(out)?.[1];
  // The code itself is a secret: it is not printed.
  console.log(out.replace(/(Sign-in code:\s+)\S+/, '$1<hidden>'));
  expect(code, 'create-user prints a sign-in code').toBeTruthy();
  st = writeState({ person: { email, name, code: code! } });
  const members = await as('GET', `/api/groups/${st.teamId}`);
  expect(members.status, show(members)).toBe(200);
  expect((members.json.members as Array<{ email: string }>).map((m) => m.email)).toContain(email);
  console.log(`ok: ${email} is a member of the team`);
});

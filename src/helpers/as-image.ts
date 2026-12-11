/**
 * The Authority Server as SHIPPED: the self-hosted container image, instead of `next start` from the checkout.
 *
 *   E2E_AS_MODE=image  E2E_AS_IMAGE=<image tag or id>   npx vitest run / npx playwright test
 *
 * Everything else stays as it is: the gateway is built from source, the connectors are real, Playwright drives real
 * browsers. Only the Authority Server process is different, and it is started the way the install kit starts it:
 *
 *   - SUVEREN_EDITION=self-hosted, its own public address (SUVEREN_PUBLIC_URL), a company name
 *     (SUVEREN_ISSUER_NAME), SUVEREN_TRUSTED_PROXY=1 (see below), profiles from its bundled folder;
 *   - the signing key from a key file (SUVEREN_SIGNING_KEY_FILE), unless a suite pins a key with SP_PRIVATE_KEY;
 *   - migrations applied by the image's own command (`suveren-as migrate`), the administrator made with
 *     `suveren-as create-admin` and named in ADMIN_USER_IDS before the server starts, as the kit's install.sh does.
 *
 * The self-hosted edition deliberately has no public registration (POST /api/auth/register answers 404) and refuses
 * the seeded test operator (SUVEREN_SEED_DEV_USERS=1). So accounts are made the only way a self-hosted server makes
 * them: `docker exec <container> suveren-as create-admin` (see `registerAccount`), after which the harness takes the
 * administrator role away again where the image stores it in the database (`notServerAdmin`), so a test account is a
 * plain member with an API key, as on images from before that role existed. A self-hosted server is team only:
 * `create-admin` puts every account into the company team (the first one creates it and is its team admin), and no
 * account has a Personal workspace. Images from before that made accounts with no workspace at all; for those the
 * harness adds the Personal workspace registration makes (the same two rows `createPersonalWorkspace` writes) and
 * says so in the log. E2E_AS_IMAGE_PERSONAL_WORKSPACE: `auto` (default) adds it only when the image left the new
 * account in no workspace (an older image), `on` always adds it (the old behaviour), `off` never.
 *
 * Network: Docker's default bridge. The suite's port is published on both loopback addresses (127.0.0.1 and ::1,
 * as `next start` listens on both). The container reaches the harness's Postgres through `host.docker.internal`
 * (Docker Desktop's name for the host; `--add-host=host.docker.internal:host-gateway` provides it on Linux). It does
 * NOT reach other services a suite runs on the host's loopback (a stand-in push service): the cases that need that
 * are skipped in image mode, and say so.
 */
import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import pg from 'pg';
import { setContainerFor } from './process-registry';

export const AS_IMAGE_MODE = process.env.E2E_AS_MODE === 'image';

if (process.env.E2E_AS_MODE && process.env.E2E_AS_MODE !== 'image' && process.env.E2E_AS_MODE !== 'source') {
  throw new Error(`E2E_AS_MODE must be "source" or "image" (got "${process.env.E2E_AS_MODE}")`);
}

/** The image under test. Required in image mode; there is no default, so a run never tests an image by accident. */
export function asImage(): string {
  const image = process.env.E2E_AS_IMAGE;
  if (!image) throw new Error('E2E_AS_MODE=image needs E2E_AS_IMAGE (the self-hosted image to test, e.g. suveren-as:check).');
  return image;
}

/** One container per Authority Server port; a port is used by one server at a time, so the name is unique. */
export function containerNameFor(port: number): string {
  return `${process.env.E2E_AS_CONTAINER_PREFIX ?? 'suveren-e2e'}-as-${port}`;
}

/** The name this server signs tickets as (self-hosted: the company's name). */
export const IMAGE_ISSUER_NAME = 'E2E self-hosted';

const STATE_DIR = join(tmpdir(), 'suveren-e2e-as-image');

interface ImageAsState {
  container: string;
  /** The database as the HARNESS reaches it (host address). */
  dbUrl: string;
  admin: { id: string; apiKey: string; did?: string };
}

function statePath(port: number): string {
  return join(STATE_DIR, `as-${port}.json`);
}

function readState(port: number): ImageAsState {
  const p = statePath(port);
  if (!existsSync(p)) throw new Error(`No self-hosted Authority Server was started on port ${port} by this run (${p} missing).`);
  return JSON.parse(readFileSync(p, 'utf8')) as ImageAsState;
}

function writeState(port: number, s: ImageAsState): void {
  mkdirSync(STATE_DIR, { recursive: true });
  writeFileSync(statePath(port), JSON.stringify(s), { mode: 0o600 });
}

function portOf(asUrl: string): number {
  const u = new URL(asUrl);
  return Number(u.port || (u.protocol === 'https:' ? 443 : 80));
}

/** The database URL as the container reaches it: a loopback host becomes host.docker.internal. */
export function containerDbUrl(hostUrl: string): string {
  const u = new URL(hostUrl);
  if (['localhost', '127.0.0.1', '::1', '[::1]'].includes(u.hostname)) u.hostname = 'host.docker.internal';
  return u.toString();
}


/** Variables of the harness's own environment the server gets, as source mode passes `process.env` on. */
function passedThrough(): Record<string, string> {
  const drop = new Set([
    'SUVEREN_DB_URL', // the harness provisions one per server
    'SUVEREN_SEED_DEV_USERS', // refused by the self-hosted edition (on purpose)
    'SUVEREN_TEST_DIRECT_REGISTER', // registration does not exist self-hosted
    'SUVEREN_ALLOW_EPHEMERAL', // a self-hosted install has a key file
    'SUVEREN_EDITION', 'SUVEREN_PUBLIC_URL', 'SUVEREN_ISSUER_NAME', 'SUVEREN_TRUSTED_PROXY',
    // The gateway's own settings (the harness's environment is shared with the gateways it starts).
    'SUVEREN_DATA_DIR', 'SUVEREN_AS_URL', 'SUVEREN_PROFILES_DIR', 'SUVEREN_SIMULATION',
  ]);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined || drop.has(k)) continue;
    if (/^(SUVEREN_|EMAIL_TRANSPORT$|SMTP_|BREVO_)/.test(k)) out[k] = v;
  }
  return out;
}

export interface ImageAsOptions {
  port: number;
  /** The server's database as the harness reaches it. */
  dbUrl: string;
  /** Extra env from the suite (device keys, a pinned SP_PRIVATE_KEY, a shifted clock, ...). */
  env?: Record<string, string>;
  /** A folder laid out as `bundled-profiles/` (index.json + files); mounted over the image's own. Omit: the image's own. */
  bundledProfilesDir?: string;
}

export interface ImageAs {
  /** The foreground `docker run`: its output is the server's output, its exit is the server's exit. */
  proc: ChildProcess;
  container: string;
  admin: { id: string; apiKey: string };
}

/**
 * Start the image on `port` (published on 127.0.0.1 only). Resolves once the container is started; the caller waits
 * for health. Call `imageAsReady(port)` after that.
 */
export function startImageAs(opts: ImageAsOptions): ImageAs {
  const image = asImage();
  const container = containerNameFor(opts.port);
  // A stopped leftover of an earlier run under the same name would refuse the name.
  try { execFileSync('docker', ['rm', '-f', container], { stdio: 'ignore' }); } catch { /* none */ }

  const work = mkdtempSync(join(tmpdir(), 'suveren-e2e-as-image-'));
  const suiteEnv = { ...(opts.env ?? {}) };
  for (const k of ['ALLOW_REGISTRATION', 'SUVEREN_TEST_DIRECT_REGISTER', 'SUVEREN_SEED_DEV_USERS', 'SUVEREN_ALLOW_EPHEMERAL', 'ADMIN_USER_IDS', 'PORT']) delete suiteEnv[k];

  const env: Record<string, string> = {
    // The kit's Compose file runs its own Postgres service without TLS (`SUVEREN_DB_TLS: ${DB_TLS:-off}`). The
    // self-hosted edition otherwise demands verified TLS for every host but loopback, and host.docker.internal is not
    // loopback. The harness's environment may still set it (passed through below).
    SUVEREN_DB_TLS: 'off',
    ...passedThrough(),
    ...suiteEnv,
    SUVEREN_EDITION: 'self-hosted',
    SUVEREN_DB_URL: containerDbUrl(opts.dbUrl),
    SUVEREN_PUBLIC_URL: `http://localhost:${opts.port}`,
    SUVEREN_ISSUER_NAME: IMAGE_ISSUER_NAME,
    // As the kit's compose.yaml sets it: Caddy is always in front and replaces X-Forwarded-For with the address it saw,
    // so the server counts attempts per caller by the last entry. The harness plays that proxy: a suite that makes many
    // calls names a caller address per call (src/helpers/phone-app.ts `http`), which is what Caddy would send for many
    // callers. With `none` (a server with no proxy in front) every call of the run fell into one shared bucket and the
    // per-caller limits refused the suite's own later calls (429 RATE_LIMITED); the limits themselves are unchanged.
    SUVEREN_TRUSTED_PROXY: '1',
    SUVEREN_PROFILE_SOURCE: 'bundled',
  };

  const mounts: string[] = [];
  // The signing key: a key file, as the kit writes it, unless the suite pins one through SP_PRIVATE_KEY.
  if (!env.SP_PRIVATE_KEY) {
    const { privateKey } = generateKeyPairSync('ed25519');
    const seed = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'der' })).subarray(-32).toString('hex');
    const keyFile = join(work, 'signing_key');
    writeFileSync(keyFile, seed + '\n');
    // Readable by the container's own user (uid 1001), which is not the uid that wrote it.
    chmodSync(keyFile, 0o444);
    mounts.push('-v', `${keyFile}:/run/secrets/signing_key:ro`);
    env.SUVEREN_SIGNING_KEY_FILE = '/run/secrets/signing_key';
  }
  if (opts.bundledProfilesDir) mounts.push('-v', `${opts.bundledProfilesDir}:/app/apps/as/bundled-profiles:ro`);
  // A shifted clock (clock.ts): the preload and the offset file are host paths; mount them at the same paths.
  if (env.HAP_E2E_CLOCK_FILE) {
    mounts.push('-v', `${dirname(env.HAP_E2E_CLOCK_FILE)}:${dirname(env.HAP_E2E_CLOCK_FILE)}:ro`);
    const preload = /--require\s+"?([^"\s]+)"?/.exec(env.NODE_OPTIONS ?? '')?.[1];
    if (preload) mounts.push('-v', `${preload}:${preload}:ro`);
  }
  // With SUVEREN_APP_ORIGIN set the image's start.js also serves its own phone app (port 3001 inside the container).
  // The suites serve the app under test themselves, so that port stays unpublished.
  // A push key needs a contact address in the self-hosted edition (the kit's push option sets one); a suite that
  // gives only the key gets one here, so the server starts as an installed one would.
  if ((env.SUVEREN_VAPID_PRIVATE_KEY || env.SUVEREN_VAPID_PRIVATE_KEY_FILE) && !env.SUVEREN_VAPID_SUBJECT) {
    env.SUVEREN_VAPID_SUBJECT = 'mailto:push@e2e.test';
  }

  // Values travel in the docker CLI's environment (`-e NAME` without a value), never in its arguments.
  const envFlags = (e: Record<string, string>) => Object.keys(e).flatMap((k) => ['-e', k]);
  const dockerEnv = (e: Record<string, string>) => ({ ...process.env, ...e });
  const common = ['--add-host=host.docker.internal:host-gateway', ...mounts];
  // ::1 too where Docker publishes on it (Docker Desktop): a browser asking for "localhost" may try ::1 first and stop
  // at a refusal. E2E_AS_IMAGE_PUBLISH_V6=0/1 overrides the default (on for macOS, off elsewhere).
  const v6 = (process.env.E2E_AS_IMAGE_PUBLISH_V6 ?? (process.platform === 'darwin' ? '1' : '0')) === '1';
  const ports = ['-p', `127.0.0.1:${opts.port}:3000`, ...(v6 ? ['-p', `[::1]:${opts.port}:3000`] : [])];

  // 1. Migrate and make the administrator, with the image's own command, before the server starts (install.sh
  //    does the same with a running server, then recreates it so ADMIN_USER_IDS takes effect).
  const oneOffEnv: Record<string, string> = { ...env, E2E_ADMIN_EMAIL: `admin-${opts.port}-${randomBytes(4).toString('hex')}@e2e.test` };
  delete oneOffEnv.NODE_OPTIONS;
  delete oneOffEnv.HAP_E2E_CLOCK_FILE;
  let out: string;
  try {
    out = execFileSync('docker', [
      'run', '--rm', ...envFlags(oneOffEnv), ...common, image,
      'sh', '-c', 'suveren-as migrate >/dev/null && suveren-as create-admin --email "$E2E_ADMIN_EMAIL" --name "Admin (local)"',
    ], { env: dockerEnv(oneOffEnv), encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 300_000 });
  } catch (e) {
    const err = e as { stdout?: string; stderr?: string; message: string };
    throw new Error(`suveren-as migrate / create-admin failed in ${image}: ${err.stderr || err.stdout || err.message}`);
  }
  const admin = parseCreateAdmin(out);
  env.ADMIN_USER_IDS = admin.id;
  writeState(opts.port, { container, dbUrl: opts.dbUrl, admin });

  // 2. The server, in the foreground: --rm, so a stopped server leaves nothing behind.
  const proc = spawn('docker', [
    'run', '--rm', '--name', container, '--label', 'suveren-e2e.as-image=1',
    ...ports, ...envFlags(env), ...common, image,
  ], { env: dockerEnv(env), detached: true, stdio: ['pipe', 'pipe', 'pipe'] });
  if (proc.pid) setContainerFor(proc.pid, container);
  return { proc, container, admin };
}

function parseCreateAdmin(out: string): { id: string; apiKey: string } {
  const id = /User id:\s+(\S+)/.exec(out)?.[1];
  const apiKey = /API key:\s+(\S+)/.exec(out)?.[1];
  if (!id || !apiKey) throw new Error(`suveren-as create-admin printed no user id / API key:\n${out}`);
  return { id, apiKey };
}

/** After health: record the administrator's DID (from the server itself). */
export async function imageAsReady(port: number): Promise<void> {
  const s = readState(port);
  s.admin.did = await didOf(`http://localhost:${port}`, s.admin.apiKey);
  writeState(port, s);
}

/** The administrator `suveren-as create-admin` made for the server on this address (ADMIN_USER_IDS names it). */
export function imageAdmin(asUrl: string): { id: string; apiKey: string; did: string } {
  const { admin } = readState(portOf(asUrl));
  if (!admin.did) throw new Error('the administrator\'s DID is not known yet (imageAsReady was not called)');
  return admin as { id: string; apiKey: string; did: string };
}

async function didOf(asUrl: string, apiKey: string): Promise<string> {
  const r = await fetch(`${asUrl}/api/auth/session`, { method: 'POST', headers: { 'X-API-Key': apiKey } });
  if (!r.ok) throw new Error(`POST /api/auth/session for a new account answered ${r.status}`);
  const body = await r.json() as { user?: { did?: string } };
  if (!body.user?.did) throw new Error('POST /api/auth/session returned no DID');
  return body.user.did;
}

let warnedPersonal = false;

type PersonalSwitch = 'auto' | 'on' | 'off';
function personalSwitch(): PersonalSwitch {
  const v = process.env.E2E_AS_IMAGE_PERSONAL_WORKSPACE ?? 'auto';
  if (v !== 'auto' && v !== 'on' && v !== 'off') throw new Error(`E2E_AS_IMAGE_PERSONAL_WORKSPACE must be auto, on or off (got "${v}")`);
  return v;
}

/** How many workspaces (team or Personal) the account is in, read from the server's database. */
async function workspaceCount(dbUrl: string, userId: string): Promise<number> {
  const c = new pg.Client({ connectionString: dbUrl });
  await c.connect();
  try {
    const r = await c.query<{ n: number }>('select count(*)::int as n from group_members where user_id = $1', [userId]);
    return r.rows[0]?.n ?? 0;
  } finally {
    await c.end();
  }
}

/**
 * The Personal stand-in for an account `create-admin` just made, per E2E_AS_IMAGE_PERSONAL_WORKSPACE. `auto`: only
 * when the image put the account in no workspace (an image from before accounts were team only).
 */
async function personalStandIn(dbUrl: string, userId: string, name: string): Promise<void> {
  const mode = personalSwitch();
  if (mode === 'off') return;
  if (mode === 'auto' && (await workspaceCount(dbUrl, userId)) > 0) return;
  await addPersonalWorkspace(dbUrl, userId, name);
}

/**
 * Make an account on the self-hosted server at `asUrl` — the response shape of POST /api/auth/register, so callers
 * do not change: a plain member of the company team that holds an API key.
 *
 * Self-hosted, the only command that makes an account WITH an API key is `suveren-as create-admin`. `create-user`
 * makes a member with no API key (a one-time sign-in code for Connect instead), and a member has no product way to an
 * API key of their own: generate-key needs the member's own dashboard session, which only a passkey or a login link
 * from the administrator in person opens, and it answers 410 while API keys are retired. So the harness keeps
 * `create-admin` and makes the account a plain member afterwards (`notServerAdmin`).
 */
export async function imageRegister(asUrl: string, name: string, email: string): Promise<{
  user: { id: string; name: string; email: string; did: string };
  apiKey: string;
}> {
  const s = readState(portOf(asUrl));
  let out: string;
  try {
    out = execFileSync('docker', ['exec', s.container, 'suveren-as', 'create-admin', '--email', email, '--name', name], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 180_000,
    });
  } catch (e) {
    const err = e as { stdout?: string; stderr?: string; message: string };
    throw new Error(`register failed (suveren-as create-admin): ${(err.stderr || err.stdout || err.message).trim()}`);
  }
  const { id, apiKey } = parseCreateAdmin(out);
  await personalStandIn(s.dbUrl, id, name);
  await notServerAdmin(s.dbUrl, id);
  const did = await didOf(asUrl, apiKey);
  return { user: { id, name, email: email.toLowerCase().trim(), did }, apiKey };
}

let warnedAdmin = false;

/**
 * Make an account `create-admin` just made a plain member again. Images from before administrator rights were stored
 * in the database: an account was an administrator only when ADMIN_USER_IDS named it, and the harness never names a
 * test account, so there is nothing to do (no `server_admins` table). Newer images: `create-admin` also writes the
 * account's `server_admins` row, and an administrator without a passkey is sent to the admin pages when it signs in
 * with its key, so the harness deletes that one row.
 *
 * Why not the product's own way: removing a server administrator (DELETE /api/admin/users/<id>/admin) is open only to
 * an administrator signed in with a passkey on the dashboard, which needs device keys on and a dashboard address, and
 * would give the harness's own administrator a passkey for every other suite of the run. The harness writes no
 * `server_admin_events` line: no administrator made this change.
 */
async function notServerAdmin(dbUrl: string, userId: string): Promise<void> {
  const c = new pg.Client({ connectionString: dbUrl });
  await c.connect();
  try {
    const t = await c.query<{ t: string | null }>(`select to_regclass('public.server_admins')::text as t`);
    if (!t.rows[0]?.t) return;
    const r = await c.query('delete from server_admins where user_id = $1', [userId]);
    if ((r.rowCount ?? 0) > 0 && !warnedAdmin) {
      warnedAdmin = true;
      console.error('[E2E] Self-hosted image: `suveren-as create-admin` made each test account a server administrator; ' +
        'the harness removes that role (its server_admins row), so test accounts are plain members with an API key.');
    }
  } finally {
    await c.end();
  }
}

/**
 * The Personal workspace registration makes (groups-store.ts createPersonalWorkspace: one personal group, the account
 * its only member with the `owner` domain, profiles enabled on first use) and `create-admin` does not.
 */
async function addPersonalWorkspace(dbUrl: string, userId: string, userName: string): Promise<void> {
  if (!warnedPersonal) {
    warnedPersonal = true;
    console.error('[E2E] Self-hosted image: this image made an account with no workspace (an image from before accounts ' +
      'were team only); the harness adds the Personal workspace registration makes (E2E_AS_IMAGE_PERSONAL_WORKSPACE=off ' +
      'runs without it).');
  }
  const id = `grp_${randomBytes(16).toString('hex')}`;
  const invite = randomBytes(6).toString('hex').toUpperCase();
  const now = Math.floor(Date.now() / 1000);
  const c = new pg.Client({ connectionString: dbUrl });
  await c.connect();
  try {
    await c.query('begin');
    await c.query(
      `insert into groups (id, name, created_by, invite_code, invite_expires_at, created_at, is_personal, owner_user_id, allow_lazy_enable)
       values ($1, $2, $3, $4, null, $5, true, $3, true)`,
      [id, `${userName}'s Workspace`, userId, invite, now],
    );
    await c.query(
      `insert into group_members (group_id, user_id, domains, joined_at) values ($1, $2, $3::jsonb, $4)`,
      [id, userId, JSON.stringify(['owner']), now],
    );
    await c.query('commit');
  } catch (e) {
    await c.query('rollback').catch(() => {});
    throw e;
  } finally {
    await c.end();
  }
}

/** Freeze / thaw the server (it keeps accepting connections and answers nothing), as SIGSTOP does in source mode. */
export function pauseImageAs(port: number): void {
  execFileSync('docker', ['pause', containerNameFor(port)], { stdio: 'pipe' });
}
export function unpauseImageAs(port: number): void {
  execFileSync('docker', ['unpause', containerNameFor(port)], { stdio: 'pipe' });
}

/** What is under test, printed once per run: the image id and what its /api/health says. */
export function describeImage(): string {
  const image = asImage();
  try {
    return execFileSync('docker', ['image', 'inspect', '--format', '{{.Id}} created {{.Created}}', image], { encoding: 'utf8' }).trim();
  } catch {
    throw new Error(`E2E_AS_IMAGE=${image}: no such image (build it from suveren-authority-server's Dockerfile first).`);
  }
}

/**
 * Make an account on the Authority Server at `asUrl` and return what POST /api/auth/register returns. Source mode:
 * that endpoint (the AS runs with SUVEREN_TEST_DIRECT_REGISTER). Image mode: `imageRegister`.
 */
export async function registerAccount(asUrl: string, name: string, email: string): Promise<{
  user: { id: string; name: string; email: string; did: string };
  apiKey: string;
}> {
  if (AS_IMAGE_MODE) return imageRegister(asUrl, name, email);
  const r = await fetch(`${asUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, email }),
  });
  if (!r.ok) throw new Error(`register failed (${r.status}): ${await r.text()}`);
  return r.json() as Promise<{ user: { id: string; name: string; email: string; did: string }; apiKey: string }>;
}

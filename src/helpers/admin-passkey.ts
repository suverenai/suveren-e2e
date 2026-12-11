/**
 * The server administrator signed in to the dashboard WITH A PASSKEY, without a browser. Every admin action that
 * changes something (verify an account, suspend, the waitlist, …) needs that sign-in; the API key alone only reads.
 *
 * The way an administrator does it: sign in once with the API key (POST /api/auth/session), register a passkey from that
 * session (POST /api/admin/passkey/options, /credential), then sign in with the passkey (POST /api/passkeys/login).
 * The passkey is a real P-256 key made here (attestation "none", user present + verified, what a browser sends for a
 * platform passkey); the Authority Server verifies all of it. Nothing is mocked.
 *
 * Needs an Authority Server started with ADMIN_PASSKEY_ENV (device keys on, the dashboard address = the server's own).
 */
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';

/** The settings an Authority Server needs for an administrator's passkey sign-in at `asUrl`. */
export function adminPasskeyEnv(asUrl: string): Record<string, string> {
  return { SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DASHBOARD_ORIGIN: asUrl, SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS: '1' };
}

const sha = (b: Uint8Array | string): Buffer => createHash('sha256').update(b).digest();
const b64u = (b: Uint8Array): string => Buffer.from(b).toString('base64url');

type C = number | string | Uint8Array | Map<C, C>;
function head(major: number, n: number): Buffer {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  return Buffer.from([(major << 5) | 25, n >> 8, n & 255]);
}
function cbor(v: C): Buffer {
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === 'string') { const b = Buffer.from(v); return Buffer.concat([head(3, b.length), b]); }
  if (v instanceof Uint8Array) return Buffer.concat([head(2, v.length), Buffer.from(v)]);
  return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)])]);
}

interface Key { priv: KeyObject; credId: Buffer; userHandle: string }

/** One passkey per server and administrator key, made on first use: a second registration would be refused. */
const keys = new Map<string, Key>();

function cookieOf(res: Response): string {
  const m = /hap-session=([^;]+)/.exec(res.headers.get('set-cookie') ?? '');
  if (!m) throw new Error(`no session cookie in the answer (HTTP ${res.status})`);
  return m[1];
}

async function post(url: string, init: { cookie?: string; apiKey?: string; body?: unknown; origin: string }): Promise<Response> {
  const headers: Record<string, string> = { origin: init.origin, 'content-type': 'application/json' };
  if (init.cookie) headers.cookie = `hap-session=${init.cookie}`;
  if (init.apiKey) headers['x-api-key'] = init.apiKey;
  return fetch(url, { method: 'POST', headers, body: JSON.stringify(init.body ?? {}) });
}

async function ok(res: Response, what: string): Promise<any> {
  const text = await res.text();
  if (!res.ok) throw new Error(`${what}: HTTP ${res.status} ${text.slice(0, 300)}`);
  return text ? JSON.parse(text) : {};
}

async function register(asUrl: string, apiKey: string): Promise<Key> {
  const keySession = cookieOf(await post(`${asUrl}/api/auth/session`, { apiKey, origin: asUrl }));
  const opts = await ok(await post(`${asUrl}/api/admin/passkey/options`, { cookie: keySession, origin: asUrl }), 'administrator passkey: creation options');
  const pk = opts.publicKey;
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const cose = cbor(new Map<C, C>([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x!, 'base64url')], [-3, Buffer.from(jwk.y!, 'base64url')]]));
  const credId = randomBytes(16);
  const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: pk.challenge, origin: asUrl, crossOrigin: false }));
  const authData = Buffer.concat([
    sha(pk.rp.id), Buffer.from([0x45]), Buffer.alloc(4), Buffer.alloc(16),
    Buffer.from([credId.length >> 8, credId.length & 255]), credId, cose,
  ]);
  const att = cbor(new Map<C, C>([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
  await ok(await post(`${asUrl}/api/admin/passkey/credential`, {
    cookie: keySession, origin: asUrl,
    body: {
      request_id: opts.request_id,
      registration: { cred_id: b64u(credId), pub: b64u(cose), rp_id: pk.rp.id, client_data_json: b64u(clientData), attestation_object: b64u(att) },
    },
  }), 'administrator passkey: registration');
  return { priv: privateKey, credId, userHandle: pk.user.id };
}

/**
 * A dashboard session of the administrator whose API key is `apiKey`, opened with a passkey. Send it as the
 * `hap-session` cookie, with `origin: asUrl`, to an admin route that changes something.
 */
export async function adminPasskeySession(asUrl: string, apiKey: string): Promise<string> {
  const id = `${asUrl} ${apiKey}`;
  let key = keys.get(id);
  if (!key) {
    key = await register(asUrl, apiKey);
    keys.set(id, key);
  }
  const o = await ok(await post(`${asUrl}/api/passkeys/login/options`, { origin: asUrl }), 'passkey sign-in: challenge');
  const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: o.challenge, origin: asUrl, crossOrigin: false }));
  const authData = Buffer.concat([sha(o.rpId), Buffer.from([0x05]), Buffer.from([0, 0, 0, 1])]);
  const signature = sign('sha256', Buffer.concat([authData, sha(clientData)]), key.priv);
  const res = await post(`${asUrl}/api/passkeys/login`, {
    origin: asUrl,
    body: {
      challenge: o.challenge, cred_id: b64u(key.credId), authenticator_data: b64u(authData), client_data_json: b64u(clientData),
      signature: b64u(signature), user_handle: key.userHandle,
    },
  });
  if (!res.ok) throw new Error(`passkey sign-in: HTTP ${res.status} ${(await res.text()).slice(0, 300)}`);
  return cookieOf(res);
}

/** The administrator marks `userId` verified under `name` (POST /api/admin/users/:id/verify), signed in with a passkey. */
export async function adminVerify(asUrl: string, apiKey: string, userId: string, name: string): Promise<Response> {
  const cookie = await adminPasskeySession(asUrl, apiKey);
  return post(`${asUrl}/api/admin/users/${encodeURIComponent(userId)}/verify`, { cookie, origin: asUrl, body: { name } });
}

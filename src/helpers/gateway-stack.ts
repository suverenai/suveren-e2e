/**
 * The whole gateway — control plane AND MCP server — wired together the way
 * `bundle/server.js` wires them, for suites whose subject lives in the
 * control plane (sign-in, pairing, locking) or in how the two halves agree.
 *
 * Most suites use `ProcessManager.startGateway`, which runs both halves with
 * these same helpers and signs in once with a given API key. The pairing
 * suites need control over sign-in itself (that is where the Authority
 * Server's key is pinned), so they drive the halves directly. Everything here
 * runs from the gateway's own build output; nothing is stubbed.
 *
 * Environment hygiene matters more than usual: the control plane and MCP
 * server fall back to the developer's live ports (3402 / 3430) and to
 * ~/.suveren when a variable is missing. Every variable that could point at a
 * live gateway is set explicitly, and the ones that must NOT leak in from the
 * caller's shell (SUVEREN_AS_URL, NODE_EXTRA_CA_CERTS, …) are removed.
 */
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { cpSync, existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import type { ProcessManager } from './process-manager';
import type { SPClient } from './sp-client';
import { computeBoundsHash, computeScopeHash, hashGateContent } from './crypto';
import { mandateVersionOf } from './hap-version';
import { PROFILE_V07, profileHashFor, executionContextHashFor } from './profiles';
import { AS_IMAGE_MODE, imageAdmin } from './as-image';

// src/helpers/ → src → hap-e2e → workspace root
export const ROOT = join(import.meta.dirname, '..', '..', '..');
export const GW_DIR = join(ROOT, 'suveren-gateway');
/** The sibling hap-profiles checkout, or HAP_E2E_PROFILES_DIR (e.g. a worktree of an
 *  unmerged profile branch, while the sibling checkout is on another branch). */
export const PROFILES_DIR = process.env.HAP_E2E_PROFILES_DIR ?? join(ROOT, 'hap-profiles');
export const RECORDS_DIST = join(ROOT, 'hap-records-mcp', 'dist', 'index.js');
export const MANIFESTS_DIR = join(GW_DIR, 'content', 'integrations');

/** The Authority Server's seeded local operator (in-memory store only). Present
 *  on EVERY fresh AS process, which is what lets one API key sign in to two
 *  independent servers — the precondition for telling them apart by key. */
export const SEED_API_KEY = 'local-dev-key';
export const SEED_DID = 'did:key:local-admin';

/**
 * The operator account of the Authority Server at `asUrl` (its own address, not a relay in front of it): the seeded
 * one when the server runs from source; with E2E_AS_MODE=image the administrator `suveren-as create-admin` made for
 * that server (named in its ADMIN_USER_IDS), because the self-hosted edition refuses the seeded one. Then every
 * server has its own key, so suites that need ONE key on TWO servers cannot run (they say so).
 */
export function seedOperator(asUrl: string): { id: string; apiKey: string; did: string } {
  if (AS_IMAGE_MODE) return imageAdmin(asUrl);
  return { id: 'local-admin', apiKey: SEED_API_KEY, did: SEED_DID };
}

export const RECORDS_PROFILE_ID = PROFILE_V07.records;
const RECORDS_BOUNDS_KEY_ORDER = ['profile', 'read_access', 'write_daily_max', 'delete_access', 'archive_access'];

/** Raw Ed25519 keypair in the hex form the AS reads from SP_PRIVATE_KEY / SP_PUBLIC_KEY. */
export function ed25519Keypair(): { privateKeyHex: string; publicKeyHex: string } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    privateKeyHex: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'der' })).subarray(-32).toString('hex'),
    publicKeyHex: Buffer.from(publicKey.export({ type: 'spki', format: 'der' })).subarray(-32).toString('hex'),
  };
}

export function asKeyEnv(kp: { privateKeyHex: string; publicKeyHex: string }): Record<string, string> {
  return { SP_PRIVATE_KEY: kp.privateKeyHex, SP_PUBLIC_KEY: kp.publicKeyHex };
}

export interface StackPorts {
  cp: number;
  mcp: number;
}

export interface StackOptions {
  dataDir: string;
  ports: StackPorts;
  /** Shared CP↔MCP secret, as bundle/server.js generates one per start. */
  secret: string;
  /** Sets SUVEREN_AS_URL. Omit to exercise saved-config / default resolution. */
  asUrl?: string;
  /**
   * The gateway runs only connectors it ships a manifest for (`/internal/add-integration` builds the entry from the manifest). The
   * suites add their own fixture connectors, so by default the stack sets SUVEREN_ALLOW_CUSTOM_CONNECTORS=1. `strictConnectors: true`
   * leaves it off: the gateway as installed (see test/connector-manifest-only.test.ts).
   */
  strictConnectors?: boolean;
  /** Applied last, e.g. NODE_EXTRA_CA_CERTS for an AS behind an internal CA. */
  extraEnv?: Record<string, string>;
}

/**
 * A connector install on a dead network must fail the test, not hang the whole run (a run hung
 * overnight on `npm install`, 2026-11-19). npm's own network limits, plus the gateway's inactivity
 * limit for the install (gateway >= the npm-inactivity fix). A value the caller set wins.
 */
export function npmLimits(env: NodeJS.ProcessEnv = process.env): Record<string, string> {
  return {
    npm_config_fetch_timeout: env.npm_config_fetch_timeout ?? '60000',
    npm_config_fetch_retries: env.npm_config_fetch_retries ?? '1',
    npm_config_fetch_retry_maxtimeout: env.npm_config_fetch_retry_maxtimeout ?? '20000',
    SUVEREN_NPM_INSTALL_IDLE_MS: env.SUVEREN_NPM_INSTALL_IDLE_MS ?? '120000',
  };
}

export function newSecret(): string {
  return randomBytes(32).toString('hex');
}

/** The env both halves get — the same object, as in bundle/server.js. */
export function stackEnv(o: StackOptions): NodeJS.ProcessEnv {
  // Same contract as ProcessManager.getDataDir(): suites that bring their own
  // dataDir must get the preinstalled connectors too, or SUVEREN_OFFLINE=1
  // leaves them with none (README "Unpublished connector builds"). Copied once
  // — a restart on the same dataDir keeps what the gateway installed.
  const preinstalled = process.env.HAP_E2E_PREINSTALLED_INTEGRATIONS;
  const integrationsDir = join(o.dataDir, 'integrations');
  if (preinstalled && !existsSync(integrationsDir)) cpSync(preinstalled, integrationsDir, { recursive: true });
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const k of ['SUVEREN_AS_URL', 'SUVEREN_AS_API_KEY', 'NODE_EXTRA_CA_CERTS', 'SUVEREN_CP_INTERNAL_URL', 'SUVEREN_INTERNAL_SECRET']) delete env[k];
  Object.assign(env, {
    SUVEREN_DATA_DIR: o.dataDir,
    SUVEREN_CP_PORT: String(o.ports.cp),
    SUVEREN_MCP_PORT: String(o.ports.mcp),
    SUVEREN_MCP_INTERNAL_URL: `http://127.0.0.1:${o.ports.mcp}`,
    // As bundle/server.js: the secret travels on a pipe at fd 3 (startManaged's `fd3Secret`), never in the environment,
    // so every suite exercises the same handover an installed gateway uses (0.52.0 shipped a reader that only saw the env).
    SUVEREN_INTERNAL_SECRET_FD: '3',
    SUVEREN_PROFILES_DIR: PROFILES_DIR,
    SUVEREN_MANIFESTS_DIR: MANIFESTS_DIR,
    SUVEREN_INTEGRATIONS_DIR: join(o.dataDir, 'integrations'),
    ...npmLimits(),
  });
  delete env.SUVEREN_ALLOW_CUSTOM_CONNECTORS;
  if (!o.strictConnectors) env.SUVEREN_ALLOW_CUSTOM_CONNECTORS = '1';
  if (o.asUrl) env.SUVEREN_AS_URL = o.asUrl;
  Object.assign(env, o.extraEnv ?? {});
  return env;
}

export async function startControlPlane(pm: ProcessManager, o: StackOptions, name = 'cp'): Promise<void> {
  await pm.startManaged(name, process.execPath, ['apps/control-plane/dist/index.mjs'], {
    cwd: GW_DIR,
    env: stackEnv(o),
    healthUrl: `http://localhost:${o.ports.cp}/health`,
    port: o.ports.cp,
    fd3Secret: o.secret,
  });
}

export async function startMcpServer(pm: ProcessManager, o: StackOptions, name = 'mcp'): Promise<void> {
  await pm.startManaged(name, process.execPath, ['apps/mcp-server/dist/http.mjs'], {
    cwd: GW_DIR,
    env: stackEnv(o),
    healthUrl: `http://localhost:${o.ports.mcp}/health`,
    port: o.ports.mcp,
    fd3Secret: o.secret,
  });
}

/** The control plane's HTTP surface, as the gateway UI uses it. */
export class ControlPlaneClient {
  constructor(private baseUrl: string) {}

  /** POST /auth/login — never throws, so refusals can be asserted on. */
  async login(apiKey: string): Promise<{ status: number; body: Record<string, unknown> }> {
    const res = await fetch(`${this.baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
      body: JSON.stringify({}),
    });
    return { status: res.status, body: (await res.json().catch(() => ({}))) as Record<string, unknown> };
  }

  async health(): Promise<{
    vaultUnlocked: boolean;
    spUrl: string;
    session: { state: 'active' | 'locked'; lockedReason?: string };
  }> {
    const res = await fetch(`${this.baseUrl}/health`);
    return res.json() as never;
  }

  /** Poll /health until `pred` holds (the MCP→CP lock signal is fire-and-forget). */
  async waitForHealth(pred: (h: Awaited<ReturnType<ControlPlaneClient['health']>>) => boolean, timeoutMs = 10_000) {
    const deadline = Date.now() + timeoutMs;
    let last = await this.health();
    while (!pred(last) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 250));
      last = await this.health();
    }
    return last;
  }

  async authed(apiKey: string, method: string, path: string, body?: unknown): Promise<Response> {
    return fetch(`${this.baseUrl}${path}`, {
      method,
      headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
      body: body != null ? JSON.stringify(body) : undefined,
    });
  }
}

export interface PairingFile {
  asUrl: string;
  publicKeyHex: string;
  pairedAt: string;
}

export function readPairingFile(dataDir: string): PairingFile | null {
  const p = join(dataDir, 'as-pairing.json');
  if (!existsSync(p)) return null;
  return JSON.parse(readFileSync(p, 'utf-8')) as PairingFile;
}

/**
 * Titles of every record in the records connector's own database, read by a
 * SEPARATE records-mcp process pointed at the same data dir — the downstream
 * system's view, not the gateway's. This is the side-effect oracle: "the tool
 * was not called" means no row, whatever the gateway reported.
 */
export async function recordTitles(dataDir: string): Promise<string[]> {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [RECORDS_DIST],
    env: { ...(process.env as Record<string, string>), HAP_DATA_DIR: dataDir },
    stderr: 'ignore',
  });
  const client = new Client({ name: 'hap-e2e-records-oracle', version: '0.1.0' }, { capabilities: {} });
  await client.connect(transport);
  try {
    const result = await client.callTool({ name: 'list_records', arguments: { limit: 1000 } });
    const text = (result.content as Array<{ text?: string }>)[0]?.text ?? '[]';
    const parsed = JSON.parse(text) as Array<{ title?: string }> | { records?: Array<{ title?: string }> };
    const rows = Array.isArray(parsed) ? parsed : parsed.records ?? [];
    return rows.map((r) => r.title ?? '');
  } finally {
    await client.close().catch(() => {});
  }
}

/** The local records connector, gated under the records profile (same
 *  declarations as read-gate-records / deferred-commitment). */
export const RECORDS_INTEGRATION = {
  id: 'records',
  name: 'Records',
  command: 'node',
  args: [RECORDS_DIST],
  envKeys: {},
  profile: 'records',
  enabled: true,
  toolGating: {
    default: { executionMapping: {}, staticExecution: {} },
    overrides: {
      create_record: { executionMapping: {}, staticExecution: { action_type: 'write' } },
      list_records: { category: 'read', boundField: 'read_access', requiredValue: 'unlimited' },
      get_record: { category: 'read', boundField: 'read_access', requiredValue: 'unlimited' },
      search_records: { category: 'read', boundField: 'read_access', requiredValue: 'unlimited' },
      export_records: { category: 'disabled' },
    },
  },
};

/**
 * A group the seeded operator can grant records mandates in. The seed user has
 * no personal group (those are made at registration), so it gets a team group
 * in which it holds the owner domain and is the records approver — the
 * minimum the AS requires before it will sign a team mandate.
 */
export async function seedOperatorGroup(sp: SPClient, userId?: string): Promise<string> {
  const op = seedOperator(sp.url);
  const uid = userId ?? op.id;
  // A team-only self-hosted image: the operator already leads the company team `create-admin` made, and no other
  // team can be created there; use that one. Source mode and older images: a team of its own, as before.
  const own = AS_IMAGE_MODE ? await operatorTeamId(sp.url, op.apiKey) : null;
  const groupId = own ?? (await sp.createGroup(op.apiKey, `e2e-${Date.now()}`)).group.id;
  await sp.setMemberDomains(op.apiKey, groupId, uid, ['owner']);
  await sp.setProfileConfig(op.apiKey, groupId, RECORDS_PROFILE_ID, { approvers: [uid] });
  return groupId;
}

/** The team the account at `apiKey` is the team admin of, or null. */
export async function operatorTeamId(asUrl: string, apiKey: string): Promise<string | null> {
  const res = await fetch(`${asUrl}/api/groups`, { headers: { 'X-API-Key': apiKey } });
  if (!res.ok) throw new Error(`GET /api/groups answered ${res.status}`);
  const { groups } = await res.json() as { groups: Array<{ id: string; isPersonal?: boolean; isAdmin?: boolean }> };
  return groups.find((g) => !g.isPersonal && g.isAdmin)?.id ?? null;
}

export { GATEWAY_SUPPORTED_VERSIONS } from './hap-version';

/**
 * The DID the account has now. The seeded operator starts with an old-style DID, and the Authority Server replaces it with a
 * key-bearing one at the account's first v0.8 mandate (its lib/users.ts, ensureKeyBearingDid); the old one is then DID_MISMATCH.
 */
async function currentDid(asUrl: string, apiKey: string): Promise<string> {
  const res = await fetch(`${asUrl}/api/auth/session`, { method: 'POST', headers: { 'X-API-Key': apiKey } });
  const body = await res.json() as { user?: { did?: string } };
  if (!body.user?.did) throw new Error(`POST /api/auth/session: no did (${res.status})`);
  return body.user.did;
}

/**
 * Grant a records mandate on `sp`, v0.8 as a released gateway gets it. Pass `supportedVersions: V07_ONLY` for the mandate an older
 * gateway holds. `version` is the one that was signed.
 */
export async function grantRecordsMandate(
  sp: SPClient,
  opts: {
    apiKey: string; did: string; intent: string; mode: 'automatic' | 'review'; groupId?: string; writeDailyMax?: number;
    supportedVersions?: string[];
  },
): Promise<{ authorizationId: string; boundsHash: string; scopeHash: string; gateContent: { intent: string }; version: string }> {
  const groupId = opts.groupId ?? await sp.getPersonalGroupId(opts.apiKey);
  const did = opts.did === SEED_DID ? await currentDid(sp.url, opts.apiKey) : opts.did;
  const bounds = {
    profile: RECORDS_PROFILE_ID,
    read_access: 'unlimited',
    write_daily_max: opts.writeDailyMax ?? 20,
    delete_access: 'allowed',
    archive_access: 'allowed',
  };
  const boundsHash = computeBoundsHash(bounds, RECORDS_BOUNDS_KEY_ORDER);
  const scopeHash = computeScopeHash({}, []);
  const gateContent = { intent: opts.intent };
  const att = await sp.submitMandate(opts.apiKey, {
    profile_id: RECORDS_PROFILE_ID,
    profile_hash: profileHashFor(RECORDS_PROFILE_ID, PROFILES_DIR),
    group_id: groupId,
    bounds,
    bounds_hash: boundsHash,
    scope_hash: scopeHash,
    domain: 'owner',
    did,
    commitment_mode: opts.mode,
    gate_content_hashes: hashGateContent(gateContent),
    execution_context_hash: executionContextHashFor(RECORDS_PROFILE_ID, PROFILES_DIR),
    ...(opts.supportedVersions ? { supported_versions: opts.supportedVersions } : {}),
  });
  return { authorizationId: att.authorization_id, boundsHash, scopeHash, gateContent, version: mandateVersionOf(att.blob) };
}

/** The Authority Server's own count against the mandate's daily write limit: how many writes it has counted. */
export async function writesCounted(asUrl: string, apiKey: string, authorizationId: string): Promise<number> {
  const res = await fetch(`${asUrl}/api/authorizations/${authorizationId}`, { headers: { 'X-API-Key': apiKey } });
  if (!res.ok) throw new Error(`GET /api/authorizations/${authorizationId} answered ${res.status}`);
  const { cumulative_usage: usage } = (await res.json()) as { cumulative_usage?: Array<{ field: string; action_type: string; used: number }> };
  const row = usage?.find((u) => u.field === 'write_daily_max' && u.action_type === 'write');
  if (!row) throw new Error(`no write_daily_max count for "write" in ${JSON.stringify(usage)}`);
  return row.used;
}

export function textOf(result: unknown): string {
  const content = (result as { content?: Array<{ text?: string }> }).content ?? [];
  return content.map((c) => c.text ?? '').join(' ');
}

export const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

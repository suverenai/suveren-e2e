import { randomUUID } from 'node:crypto';
import { fetchResilient } from './http.js';
import { AS_IMAGE_MODE, imageRegister } from './as-image.js';

/** Monotonic counter so auto-defaulted idempotency keys are unique per call. */
let ticketKeySeq = 0;

/**
 * Mint a per-ceremony authorization identity, exactly as the gateway UI does
 * at ceremony start. UUIDv4 collision odds are negligible, and the AS creates
 * the record NX — a genuine duplicate would surface as AUTHZ_MISMATCH, never
 * a silent merge.
 */
export function mintAuthorizationId(): string {
  return `authz_${randomUUID()}`;
}

/**
 * Thin HTTP client for the Suveren Authority Server's REST API (v0.7).
 *
 * This is the seam that makes the live suite Suveren-specific. HAP fixes
 * payloads, canonicalisation and refusals but deliberately defines no
 * endpoints, so every route below is Suveren's choice rather than the
 * protocol's. Pointing this suite at a different Authority Server means
 * reimplementing this file for that server — see "Bring your own Authority
 * Server" in the README for the adapter split that would make it portable.
 *
 * ("Service Provider" was the role's name until v0.5; it is retired. The class
 * name and the `sp*` identifiers here still carry it because renaming them
 * touches every suite, and the wire they speak has not been renamed either.)
 */
export class SPClient {
  constructor(
    private baseUrl: string,
    private apiKey?: string,
  ) {}

  /** The Authority Server this client talks to. */
  get url(): string {
    return this.baseUrl;
  }

  private async request(
    method: string,
    path: string,
    body?: unknown,
    overrideApiKey?: string,
  ): Promise<Response> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    const key = overrideApiKey ?? this.apiKey;
    if (key) {
      headers['X-API-Key'] = key;
    }
    return fetchResilient(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body != null ? JSON.stringify(body) : undefined,
    });
  }

  // ── Auth ────────────────────────────────────────────────

  async register(
    name: string,
    email: string,
  ): Promise<{
    user: { id: string; name: string; email: string; did: string };
    apiKey: string;
  }> {
    // The self-hosted image has no registration endpoint: accounts come from `suveren-as create-admin` (as-image.ts).
    if (AS_IMAGE_MODE) return imageRegister(this.baseUrl, name, email);
    const res = await this.request('POST', '/api/auth/register', { name, email });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(`register failed (${res.status}): ${JSON.stringify(body)}`);
    }
    return res.json();
  }

  // ── Profiles ────────────────────────────────────────────

  /**
   * POST /api/profiles — create a community (author-your-own) profile.
   * The AS auto-prefixes the id to `community/<userId>/<given id>` unless it
   * already starts with `community/`. Used by tests that need a profile shape
   * no published hap-profiles profile has yet — never a substitute for
   * publishing a real profile version.
   */
  async createProfile(
    apiKey: string,
    profile: Record<string, unknown>,
  ): Promise<{ profile_id: string; created_at: number }> {
    const res = await this.request('POST', '/api/profiles', { profile }, apiKey);
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(`createProfile failed (${res.status}): ${JSON.stringify(body)}`);
    }
    return res.json();
  }

  // ── Groups ──────────────────────────────────────────────

  async getPersonalGroupId(apiKey: string): Promise<string> {
    const res = await this.request('GET', '/api/groups', undefined, apiKey);
    if (!res.ok) throw new Error(`getGroups failed (${res.status})`);
    const data = await res.json() as { groups: Array<{ id: string; name: string; allowLazyEnable?: boolean }> };
    const personal = data.groups.find(g => g.allowLazyEnable || g.name === 'Personal');
    if (!personal) throw new Error('No personal group found');
    return personal.id;
  }

  async createGroup(
    apiKey: string,
    name: string,
  ): Promise<{ group: { id: string; inviteCode: string }; inviteCode: string }> {
    const res = await this.request('POST', '/api/groups', { name }, apiKey);
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(`createGroup failed (${res.status}): ${JSON.stringify(body)}`);
    }
    return res.json();
  }

  /**
   * Join a team with its invite code. Since 2026-10-11 the
   * code only creates a request (202) and the team admin confirms it; pass the
   * admin's key to confirm in the same step. An older AS still joins at once
   * (200) — both work.
   */
  async joinGroup(
    apiKey: string,
    inviteCode: string,
    adminKey?: string,
  ): Promise<{ group?: unknown; member: unknown; ended?: { mandates: number; proposals: number } }> {
    const res = await this.request('POST', '/api/groups/join', { inviteCode }, apiKey);
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(`joinGroup failed (${res.status}): ${JSON.stringify(body)}`);
    }
    if (res.status !== 202) return res.json();
    const { request } = await res.json() as { request: { groupId: string } };
    if (!adminKey) throw new Error('joinGroup: the AS wants the admin to confirm — pass adminKey');
    const list = await this.request('GET', `/api/groups/${request.groupId}/requests`, undefined, adminKey);
    const { requests } = await list.json() as { requests: Array<{ userId: string }> };
    if (requests.length !== 1) throw new Error(`joinGroup: expected one pending request, got ${requests.length}`);
    const confirm = await this.request('POST', `/api/groups/${request.groupId}/requests/${requests[0].userId}`, { action: 'confirm' }, adminKey);
    if (!confirm.ok) {
      const body = await confirm.json().catch(() => ({}));
      throw new Error(`joinGroup confirm failed (${confirm.status}): ${JSON.stringify(body)}`);
    }
    return confirm.json();
  }

  async setMemberDomains(
    apiKey: string,
    groupId: string,
    userId: string,
    domains: string[],
  ): Promise<{ member: unknown }> {
    const res = await this.request(
      'PUT',
      `/api/groups/${groupId}/members/${userId}`,
      { domains },
      apiKey,
    );
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(`setMemberDomains failed (${res.status}): ${JSON.stringify(body)}`);
    }
    return res.json();
  }

  /**
   * v0.7 profile config — `caps` are the per-bound thresholds above which approval
   * is required; `approvers` are the userIds who can approve above-cap requests.
   * PUT /api/groups/:id/profile-config/:profileId — body { approvers, caps? }.
   * For personal-group bound-enforcement flows this is usually NOT needed: the
   * mandate's own bounds are enforced directly.
   */
  async setProfileConfig(
    apiKey: string,
    groupId: string,
    profileId: string,
    config: { approvers: string[]; caps?: Record<string, number> },
  ): Promise<{ profileId: string; config: { approvers: string[]; caps?: Record<string, number> } }> {
    const res = await this.request(
      'PUT',
      `/api/groups/${groupId}/profile-config/${encodeURIComponent(profileId)}`,
      config,
      apiKey,
    );
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(`setProfileConfig failed (${res.status}): ${JSON.stringify(body)}`);
    }
    return res.json();
  }

  // ── Mandate (v0.7) ──────────────────────────────────────

  /**
   * POST /api/as/mandate — issue a signed mandate (v0.7).
   *
   * The caller (the ceremony) mints the `authorization_id` (`authz_<uuid>`);
   * when omitted the helper mints one, mirroring the gateway UI. The AS
   * creates the identity NX — replaying the same id with the same content is
   * an idempotent retry; different content is a 409 AUTHZ_MISMATCH.
   */
  async submitMandate(
    apiKey: string,
    body: {
      /** Per-ceremony identity (authz_<uuid>). Auto-minted when omitted. */
      authorization_id?: string;
      /** Renew (extend expiry of) an existing authorization — content must match. */
      renew?: boolean;
      profile_id: string;
      /** v0.7 requires group_id on every mandate (use personal group for individual flows). */
      profile_hash?: string;
      group_id: string;
      /** v0.7 bounds */
      bounds?: Record<string, unknown>;
      bounds_hash?: string;
      scope_hash: string;
      domain: string;
      did: string;
      /** v0.7: 'automatic' (ticket issued at call time) or 'review' (human commits proposal) */
      commitment_mode: 'automatic' | 'review' | 'review_above_cap';
      gate_content_hashes: Record<string, string>;
      execution_context_hash: string;
      supported_versions?: string[];
    },
  ): Promise<{
    authorization_id: string;
    mandate_id: string;
    bounds_hash?: string;
    scope_hash: string;
    blob: string;
    status: string;
    attested_domains: string[];
    required_domains: string[];
    version: number;
  }> {
    // Add version negotiation if not provided
    const withDefaults = {
      supported_versions: ['0.7'],
      authorization_id: mintAuthorizationId(),
      ...body,
    };
    const res = await this.request('POST', '/api/as/mandate', withDefaults, apiKey);
    if (!res.ok) {
      const respBody = await res.json().catch(() => ({}));
      throw new Error(`submitMandate failed (${res.status}): ${JSON.stringify(respBody)}`);
    }
    return res.json();
  }

  /**
   * Like submitMandate but never throws — returns { status, body } so
   * tests can assert on rejection paths (409 AUTHZ_MISMATCH / AUTHZ_REVOKED,
   * 403 foreign group) without try/catch gymnastics.
   */
  async submitMandateRaw(
    apiKey: string,
    body: Record<string, unknown>,
  ): Promise<{ status: number; body: Record<string, unknown> }> {
    const withDefaults = {
      supported_versions: ['0.7'],
      ...body,
    };
    const res = await this.request('POST', '/api/as/mandate', withDefaults, apiKey);
    const responseBody = await res.json().catch(() => ({})) as Record<string, unknown>;
    return { status: res.status, body: responseBody };
  }

  /** POST /api/authorizations/:id/revoke — permanent; there is no un-revoke. */
  async revokeAuthorization(
    apiKey: string,
    authorizationId: string,
    reason?: string,
  ): Promise<{ revocation: unknown }> {
    const res = await this.request(
      'POST',
      `/api/authorizations/${encodeURIComponent(authorizationId)}/revoke`,
      { reason },
      apiKey,
    );
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(`revokeAuthorization failed (${res.status}): ${JSON.stringify(body)}`);
    }
    return res.json();
  }

  /** GET /api/authorizations/:id/status */
  async getAuthorizationStatus(
    apiKey: string,
    authorizationId: string,
  ): Promise<{ status: number; body: Record<string, unknown> }> {
    const res = await this.request(
      'GET',
      `/api/authorizations/${encodeURIComponent(authorizationId)}/status`,
      undefined,
      apiKey,
    );
    const body = await res.json().catch(() => ({})) as Record<string, unknown>;
    return { status: res.status, body };
  }

  /** GET /api/authorizations/:id — the summary the gateway's tool-proxy reads. */
  async getAuthorizationSummary(
    apiKey: string,
    authorizationId: string,
  ): Promise<{ status: number; body: Record<string, unknown> }> {
    const res = await this.request(
      'GET',
      `/api/authorizations/${encodeURIComponent(authorizationId)}`,
      undefined,
      apiKey,
    );
    const body = await res.json().catch(() => ({})) as Record<string, unknown>;
    return { status: res.status, body };
  }

  // ── Tickets (v0.7) ──────────────────────────────────────

  /**
   * POST /api/as/ticket — request the signed ticket pre-flight (v0.7;
   * moved from POST /api/as/receipt, which now answers 410).
   * Returns status and response body; does NOT throw on errors.
   *
   * Wire (v0.7, protocol.md → *Ticket Request Schema*): fields are camelCase
   * — unlike the Mandate Request Schema (snake_case) — and this is
   * unchanged from v0.6: only the path (`/receipt` → `/ticket`) and the
   * success envelope's key (`receipt` → `ticket`) moved. The request names
   * the governing grant by `authorizationId` (Authorization Identity);
   * `boundsHash` is an optional integrity cross-check (409 on disagreement).
   */
  async postTicket(
    apiKey: string,
    body: {
      authorizationId: string;
      /** Optional cross-check — the AS 409s if it disagrees with the record. */
      boundsHash?: string;
      profileId: string;
      action: string;
      actionType?: string;
      amount?: number;
      executionContext?: Record<string, unknown>;
      /** v0.7 M3 — replay protection. Same key → same ticket, no double-count. */
      idempotencyKey?: string;
      /** Review-mode: the committed proposal this ticket settles. */
      proposalId?: string;
      toolArgs?: Record<string, unknown>;
      /** v0.5 Content Provenance (optional). */
      contentHash?: string;
      contentBinding?: Record<string, unknown>;
    },
  ): Promise<{ status: number; body: Record<string, unknown> }> {
    // Synchronous (automatic-mode) tickets REQUIRE an idempotency key. Default a
    // unique one when the caller didn't set its own — mirrors the real gateway.
    // An explicit `idempotencyKey` in `body` overrides this.
    const withKey = { idempotencyKey: `e2e-${Date.now()}-${++ticketKeySeq}`, ...body };
    const res = await this.request('POST', '/api/as/ticket', withKey, apiKey);
    const responseBody = await res.json().catch(() => ({})) as Record<string, unknown>;
    return { status: res.status, body: responseBody };
  }

  /**
   * Test that the old /api/as/receipt endpoint returns 410 with VERSION_UNSUPPORTED.
   */
  async postReceiptRetired(
    apiKey: string,
    body: Record<string, unknown>,
  ): Promise<{ status: number; body: Record<string, unknown> }> {
    const res = await this.request('POST', '/api/as/receipt', body, apiKey);
    const responseBody = await res.json().catch(() => ({})) as Record<string, unknown>;
    return { status: res.status, body: responseBody };
  }

  async getGroupTickets(
    apiKey: string,
    groupId: string,
  ): Promise<{ tickets: Array<Record<string, unknown>> }> {
    const res = await this.request(
      'GET',
      `/api/groups/${groupId}/tickets`,
      undefined,
      apiKey,
    );
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(`getGroupTickets failed (${res.status}): ${JSON.stringify(body)}`);
    }
    return res.json();
  }

  /**
   * A page of the caller's own tickets. With no `before` the AS returns the
   * most recent window; `nextBefore` is the cursor for the next (older) window
   * (null at the history floor). Mirrors the gateway UI's "Load older".
   */
  async getMyTicketsPage(
    apiKey: string,
    options?: { before?: string; limit?: number },
  ): Promise<{ tickets: Array<Record<string, unknown>>; nextBefore: string | null }> {
    const params = new URLSearchParams();
    if (options?.before) params.set('before', options.before);
    if (options?.limit) params.set('limit', String(options.limit));
    const qs = params.toString();
    const res = await this.request('GET', `/api/tickets/mine${qs ? '?' + qs : ''}`, undefined, apiKey);
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(`getMyTicketsPage failed (${res.status}): ${JSON.stringify(body)}`);
    }
    const data = await res.json() as { tickets?: Array<Record<string, unknown>>; nextBefore?: string | null };
    return { tickets: data.tickets ?? [], nextBefore: data.nextBefore ?? null };
  }

}

/**
 * One team scenario, two protocol versions. Suveren's Authority Server works each mandate under its own
 * version's rules (its lib/hap-version.ts), and until the switch SUVEREN_HAP_V08_ONLY it still issues v0.7 to a gateway that offers nothing newer. So the
 * team suites run every scenario under v0.8, which released gateways get, and again under v0.7. This file holds what
 * differs in the REQUESTS; what differs in the answers stands in the tests, with the rule.
 */
import { randomUUID } from 'node:crypto';
import { canonicalize } from '@humanagencyp/hap-core';
import { hashExecutionContext, sha256Hash } from './crypto.js';
import { GATEWAY_SUPPORTED_VERSIONS, V07_ONLY, type HapVersion } from './hap-version.js';
import { executionContextHashFor, localProfilesDir } from './profiles.js';

export interface LegUser { id: string; did: string; apiKey: string }
export interface SignedMandate { version: string; mandate_id: string; bounds_hash: string; commitment_mode: string; mandate_owners: Array<{ did: string }>; above_cap_approvers?: string[]; above_cap_approvals?: number; above_cap_caps?: Record<string, number> }

export const payloadOf = (blob: unknown): SignedMandate =>
  (JSON.parse(Buffer.from(String(blob), 'base64url').toString('utf8')) as { payload: SignedMandate }).payload;

/** Well-formed and never opened: the Authority Server cannot decrypt it, so these AS-only suites need no real ciphertext. */
export const sealedEnvelope = (readers: string[]) => ({
  ciphertext: Buffer.from(randomUUID() + randomUUID()).toString('base64url'),
  encrypted_keys: Object.fromEntries(readers.map((d) => [d, { ct: Buffer.alloc(48, 1).toString('base64url'), enc: Buffer.alloc(32, 2).toString('base64url') }])),
  readers, unreadable: [] as string[],
});

export const fingerprintOf = (args: Record<string, unknown>): string => sha256Hash(canonicalize(args));

export function versionLeg(version: HapVersion) {
  const v08 = version === '0.8';
  return {
    version,
    v08,
    supported_versions: v08 ? GATEWAY_SUPPORTED_VERSIONS : V07_ONLY,
    /** v0.8: the hash of the profile's executionContextSchema (*Execution Context Schema*). v0.7 signs the value as sent. */
    executionContextHash: (profileId: string, ctx: Record<string, unknown>): string =>
      v08 ? executionContextHashFor(profileId, localProfilesDir()) : hashExecutionContext(ctx),
    /** v0.8: only what a bound reads travels (*Ticket Request Schema*, rule 7). `scope` is what a v0.7 gateway sent beside it. */
    executionContext: (values: Record<string, unknown>, scope: Record<string, unknown>): Record<string, unknown> =>
      v08 ? values : { ...values, ...scope },
    /** How a refusal names the approvers: v0.8 the signed DIDs (*Group roles*, rule 2), v0.7 the configured account ids. */
    approvers: (users: LegUser[]): string[] => users.map((u) => (v08 ? u.did : u.id)),
    /** A proposal: v0.8 sealed to the owner and every signed approver, with a fingerprint (*Proposals*, rules 2 and 5); v0.7 in the clear. */
    proposal: (p: {
      authorizationId: string; mandate: SignedMandate; profileId: string; tool: string; actionType: string;
      args: Record<string, unknown>; executionContext: Record<string, unknown>; owner: LegUser; approvers: LegUser[];
    }): Record<string, unknown> => ({
      authorization_id: p.authorizationId, profile_id: p.profileId, tool: p.tool, execution_context: p.executionContext,
      pending_approvers: p.approvers.map((u) => u.id),
      ...(v08
        ? {
            mandateId: p.mandate.mandate_id, boundsHash: p.mandate.bounds_hash, action: p.tool, actionType: p.actionType,
            executionContext: p.executionContext, proposalContentHash: fingerprintOf(p.args),
            content: sealedEnvelope([...new Set([p.owner.did, ...p.approvers.map((u) => u.did)])]),
          }
        : { tool_args: p.args }),
    }),
    /** A decision carries the fingerprint (*Proposals*, rule 8); v0.7 had none. */
    decision: (args: Record<string, unknown>): Record<string, unknown> | undefined =>
      v08 ? { proposalContentHash: fingerprintOf(args) } : undefined,
    /** The ticket for an approved proposal: v0.8 by fingerprint, never the arguments (*Proposals*, rule 9). */
    ticketForProposal: (proposalId: string, args: Record<string, unknown>): Record<string, unknown> =>
      v08 ? { proposalId, proposalContentHash: fingerprintOf(args) } : { proposalId, toolArgs: args },
  };
}

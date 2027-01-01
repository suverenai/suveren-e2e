/**
 * Which protocol version the suite's mandate requests negotiate. This is the one place the default is set:
 * `SPClient` (vitest) and `spApiAttest` (Playwright) both read it.
 *
 * The default is what every released gateway since v0.8 support sends (hap-core `SUPPORTED_VERSIONS`, used in the
 * gateway's mandate-ceremony.ts), copied so the suite does not follow the implementation by construction. The
 * Authority Server then issues the highest version both support, 0.8 (content/0.8/protocol.md, *Version
 * negotiation*, rule 1), and signs every ticket in its mandate's version (rule 2).
 *
 * A test that is about a v0.7 mandate asks for it by name, with `V07_ONLY`, and says v0.7 in its title. What must
 * keep working under v0.7 until the Authority Server stops issuing it is test/v07-compat.test.ts and the v0.7 legs
 * of the team suites.
 */
export type HapVersion = '0.7' | '0.8';

export const GATEWAY_SUPPORTED_VERSIONS: string[] = ['0.8', '0.7'];

/** What a gateway that does not know v0.8 sends. */
export const V07_ONLY: string[] = ['0.7'];

/** The version signed into a mandate blob as the Authority Server returns it. */
export function mandateVersionOf(blob: unknown): string {
  const { payload } = JSON.parse(Buffer.from(String(blob), 'base64url').toString('utf8')) as { payload: { version: string } };
  return payload.version;
}

/** The highest version a mandate request offers; a request without the field is read as 0.6 (*Version negotiation*, rule 1). */
export function highestOffered(supported: unknown): string {
  const list = Array.isArray(supported) && supported.length ? supported.map(String) : ['0.6'];
  return [...list].sort((a, b) => a.localeCompare(b, 'en', { numeric: true })).pop()!;
}

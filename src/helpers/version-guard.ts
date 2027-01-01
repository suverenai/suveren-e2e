/**
 * Fails a mapped test that negotiates another protocol version than the conformance map says.
 *
 * Why: until 2027-01-01 eighteen mapped tests proved v0.7 behaviour for requirements released gateways meet under
 * v0.8, because the client's default asked for 0.7 and nothing compared the two.
 *
 * vitest: `watchMandateRequests` wraps `fetch` in the test process and notes, for every POST to a `/api/as/mandate`
 * route, the highest version the request offers and the version signed into the mandate that comes back.
 * `checkMappedFile` compares them with the map after the file's last test: a version the map does not name always
 * fails; a version the map names and the file never negotiated fails when every test of the file ran.
 * Playwright: `spApiAttest` calls `assertMappedVersion` on each mandate it requests.
 *
 * Not seen: a mandate given in the gateway's own page (the gateway negotiates there, as in production). A refused request
 * counts with the version it offered. A file with a skipped test is not held to "never negotiated", and Playwright is
 * held only to "no version the map does not name".
 */
import { mappedVersions } from '../../conformance/core-musts.js';
import { highestOffered, mandateVersionOf } from './hap-version.js';

const seen = new Set<string>();

/** `…/suveren-e2e/test/x.test.ts` → `test/x.test.ts` (Windows paths too). */
export function mapPathOf(file: string): string {
  const f = file.replaceAll('\\', '/');
  return /^(?:.*\/)?((?:test|e2e)\/.*)$/.exec(f)?.[1] ?? f;
}

export function watchMandateRequests(): void {
  const real = globalThis.fetch;
  globalThis.fetch = async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
    const res = await real(input, init);
    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
    const url = input instanceof Request ? input.url : String(input);
    if (method !== 'POST' || !new URL(url).pathname.endsWith('/api/as/mandate')) return res;
    if (typeof init?.body === 'string') {
      try { seen.add(highestOffered((JSON.parse(init.body) as { supported_versions?: unknown }).supported_versions)); } catch { /* not a mandate request */ }
    }
    if (res.ok) {
      const body = await res.clone().json().catch(() => null) as { blob?: unknown } | null;
      if (body?.blob) seen.add(mandateVersionOf(body.blob));
    }
    return res;
  };
}

/** The rule itself. `allRan`: no test of the file was skipped, filtered out or failed. Null when it holds or the file is not mapped. */
export function versionProblem(file: string, negotiated: Iterable<string>, allRan: boolean): string | null {
  const expected = mappedVersions(file);
  if (!expected) return null;
  const got = [...new Set(negotiated)].sort();
  const says = `conformance/core-musts.ts says ${file} negotiates [${expected.join(', ')}]`;
  const extra = got.filter((v) => !(expected as string[]).includes(v));
  if (extra.length) return `${says}, but it negotiated ${extra.join(', ')}. Use the default (src/helpers/hap-version.ts), or move the v0.7 case to test/v07-compat.test.ts.`;
  const missing = expected.filter((v) => !got.includes(v));
  if (allRan && missing.length) return `${says}, but no mandate request of it negotiated ${missing.join(', ')}.`;
  return null;
}

interface Task { type?: string; mode?: string; result?: { state?: string }; tasks?: Task[] }
const everyTestPassed = (t: Task): boolean =>
  t.tasks ? t.mode !== 'skip' && t.mode !== 'todo' && t.tasks.every(everyTestPassed) : t.result?.state === 'pass';

export function checkMappedFile(testPath: string, file: Task): void {
  const problem = versionProblem(mapPathOf(testPath), seen, everyTestPassed(file));
  if (problem) throw new Error(problem);
}

export function assertMappedVersion(testPath: string, blob: unknown): void {
  const problem = versionProblem(mapPathOf(testPath), [mandateVersionOf(blob)], false);
  if (problem) throw new Error(problem);
}

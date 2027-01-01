/**
 * The conformance map must stay true.
 *
 * A map that drifts is worse than none: it asserts coverage that has since
 * been renamed away. This checks the claims mechanically —
 *
 *   • every entry resolves to real test files, or names where the gap is
 *     recorded (never neither, never both);
 *   • every referenced test file exists;
 *   • every ledger reference points at a file that exists and actually
 *     mentions the thing it claims to record;
 *   • ids are unique and the enforcement core is covered;
 *   • the protocol version each mapped test negotiates is the one the map
 *     says. The live half of that check runs in every mapped file
 *     (src/helpers/version-guard.ts); here its rule is tested.
 *
 * It cannot check that a test *proves* its requirement — no checker can. What
 * it removes is the failure that actually happened here: a MUST with no test
 * and nobody aware of it.
 */
import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CORE_MUSTS, TEST_ROOTS, TEST_VERSIONS, AS_TEST_PREFIX, mappedVersions, type CoreMust } from '../conformance/core-musts';
import { versionProblem, mapPathOf } from '../src/helpers/version-guard';
import { highestOffered, GATEWAY_SUPPORTED_VERSIONS, V07_ONLY } from '../src/helpers/hap-version';
import { AS_REPO_DIR } from '../src/helpers/as-dir';

const E2E_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const REPO_ROOT = join(E2E_ROOT, '..');

/**
 * Resolve a `tests` entry to a file on disk.
 *
 * Authority Server entries (`../suveren-authority-server/…`) resolve inside
 * the checkout the suite actually uses — `AS_REPO_DIR`, which honours
 * HAP_E2E_AS_REPO_DIR — so a checkout outside the sibling layout is verified
 * too. Everything else is joined with each of `TEST_ROOTS` in turn.
 */
function resolveTest(rel: string): string | null {
  if (rel.startsWith(AS_TEST_PREFIX)) {
    const p = join(AS_REPO_DIR, rel.slice(AS_TEST_PREFIX.length));
    return existsSync(p) ? p : null;
  }
  for (const root of TEST_ROOTS) {
    const p = join(E2E_ROOT, root, rel);
    if (existsSync(p)) return p;
  }
  return null;
}

/**
 * "content/0.6/review.md → Register 2 → …" — resolve the part before the first
 * arrow. The spec repo is the parent directory in a local checkout and a
 * sibling (`hap-protocol/`) in CI, so both layouts are tried.
 */
const LEDGER_ROOTS = [REPO_ROOT, join(REPO_ROOT, 'hap-protocol')];

function ledgerFile(ref: string): string | null {
  const rel = ref.split('→')[0].trim();
  for (const root of LEDGER_ROOTS) {
    const p = join(root, rel);
    if (existsSync(p)) return p;
  }
  return null;
}

describe('conformance map — the enforcement core of protocol.md v0.6', () => {
  it('covers all three core sections', () => {
    const sections = new Set(CORE_MUSTS.map(m => m.section));
    expect(sections).toEqual(
      new Set(['Receipt Issuance', 'Gatekeeper & Executor', 'Read Authorization', 'Mandate Issuance', 'Proposals']),
    );
    expect(CORE_MUSTS.length).toBeGreaterThanOrEqual(45);
  });

  it('uses unique ids', () => {
    const ids = CORE_MUSTS.map(m => m.id);
    expect(new Set(ids).size, `duplicate id in the map: ${ids.join(', ')}`).toBe(ids.length);
  });

  it('resolves every requirement to either tests or a recorded gap — never neither, never both', () => {
    for (const m of CORE_MUSTS) {
      const hasTests = Array.isArray(m.tests) && m.tests.length > 0;
      const hasLedger = typeof m.ledgered === 'string' && m.ledgered.length > 0;
      expect(
        hasTests || hasLedger,
        `${m.id} is unmapped. Either point it at a test, or record the gap in the ledger and reference it here — ` +
          'an unmapped MUST is exactly the state this map exists to make impossible.',
      ).toBe(true);
      expect(
        hasTests && hasLedger,
        `${m.id} claims both tests and a recorded gap. Pick one: a tested requirement is not a gap.`,
      ).toBe(false);
    }
  });

  /**
   * A mapping that points nowhere must fail — that is this checker's whole job.
   * But "nowhere" has two meanings, and only one of them is a defect.
   *
   * A referenced file can be missing because the test was renamed or deleted,
   * which unmaps a requirement silently and must be caught. Or the repository
   * holding it may simply not be checked out: the Authority Server is
   * proprietary, and the offline CI job deliberately clones only the public
   * repositories so that a fork's pull request can run it without secrets.
   *
   * So: if the repository root a reference lives under is absent entirely, the
   * reference is *unverifiable here* and says so loudly. If the root is present
   * and the file is not, that is the defect, and it fails. The full suite has
   * every checkout and therefore enforces the whole map; the offline job
   * enforces what it can see and reports the rest.
   */
  const rootOf = (rel: string): string => (rel.startsWith('..') ? rel.split('/').slice(0, 2).join('/') : '.');
  const rootPresent = (rel: string): boolean =>
    existsSync(rel.startsWith(AS_TEST_PREFIX) ? AS_REPO_DIR : join(E2E_ROOT, rootOf(rel)));

  it.each(CORE_MUSTS.filter(m => m.tests?.length).map(m => [m.id, m] as [string, CoreMust]))(
    '%s — its test files exist',
    (_id, m) => {
      const unverifiable: string[] = [];
      for (const rel of m.tests!) {
        if (!rootPresent(rel)) { unverifiable.push(rel); continue; }
        expect(
          resolveTest(rel),
          `${m.id} references ${rel}, which does not exist under any of: ${[AS_REPO_DIR, ...TEST_ROOTS].join(', ')}. ` +
            'Either the test was renamed (update the map) or deleted (the requirement is now unmapped).',
        ).not.toBeNull();
      }
      if (unverifiable.length) {
        // eslint-disable-next-line no-console
        console.warn(
          `\n!! ${m.id}: cannot verify ${unverifiable.join(', ')} — ` +
            `${rootOf(unverifiable[0])} is not checked out in this run. ` +
            'The full suite verifies it; this run does not.\n',
        );
      }
    },
  );

  it.each(CORE_MUSTS.filter(m => m.ledgered).map(m => [m.id, m] as [string, CoreMust]))(
    '%s — its ledger reference is real',
    (_id, m) => {
      const file = ledgerFile(m.ledgered!);
      expect(
        file,
        `${m.id} references a ledger file that exists in none of: ${LEDGER_ROOTS.join(', ')}`,
      ).not.toBeNull();

      // The reference must actually be recorded, not merely pointed at. Take
      // the last arrow-separated part as the phrase that should appear.
      const phrase = m.ledgered!.split('→').pop()!.trim().replace(/^"|"$/g, '');
      const body = readFileSync(file!, 'utf8');
      expect(
        body.toLowerCase().includes(phrase.toLowerCase()),
        `${m.id} claims to be recorded as "${phrase}" in ${file}, but that text is not there. ` +
          'A gap that is not actually written down is an untested MUST wearing a ledger reference.',
      ).toBe(true);
    },
  );
});

describe('the protocol version a mapped test negotiates', () => {
  it('every file with a version entry is a mapped test, and its entry differs from the default', () => {
    for (const [file, versions] of Object.entries(TEST_VERSIONS)) {
      expect(CORE_MUSTS.some((m) => m.tests?.includes(file)), `${file} has a TEST_VERSIONS entry, but no requirement names it`).toBe(true);
      expect(versions, `${file}: ['0.8'] is the default; remove the entry`).not.toEqual(['0.8']);
    }
  });

  it('a mapped file is held to v0.8 unless the map says otherwise; an unmapped one to nothing', () => {
    expect(mappedVersions('test/idempotency.test.ts')).toEqual(['0.8']);
    expect(mappedVersions('test/team-roles-caps.test.ts')).toEqual(['0.7', '0.8']);
    expect(mappedVersions('test/v07-compat.test.ts')).toBeNull();
  });

  it('negotiating a version the map does not name fails, whether or not the rest of the file ran', () => {
    for (const allRan of [true, false]) {
      expect(versionProblem('test/idempotency.test.ts', ['0.7'], allRan)).toMatch(/negotiated 0\.7/);
      expect(versionProblem('test/idempotency.test.ts', ['0.7', '0.8'], allRan)).toMatch(/negotiated 0\.7/);
    }
    expect(versionProblem('test/idempotency.test.ts', ['0.8'], true)).toBeNull();
  });

  it('never negotiating a version the map names fails once every test of the file ran', () => {
    expect(versionProblem('test/team-roles-caps.test.ts', ['0.7'], true)).toMatch(/no mandate request of it negotiated 0\.8/);
    expect(versionProblem('test/idempotency.test.ts', [], true)).toMatch(/negotiated 0\.8/);
    // A skipped or filtered run proves nothing either way.
    expect(versionProblem('test/team-roles-caps.test.ts', ['0.7'], false)).toBeNull();
  });

  it('finds the map path of a file, and the version a request offers', () => {
    expect(mapPathOf('/work/suveren-e2e/test/idempotency.test.ts')).toBe('test/idempotency.test.ts');
    expect(mapPathOf('C:\\work\\test\\suveren-e2e\\e2e\\journey-6-expiry.spec.ts')).toBe('e2e/journey-6-expiry.spec.ts');
    expect(highestOffered(GATEWAY_SUPPORTED_VERSIONS)).toBe('0.8');
    expect(highestOffered(V07_ONLY)).toBe('0.7');
    expect(highestOffered(undefined)).toBe('0.6');
  });
});

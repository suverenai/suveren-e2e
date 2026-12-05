/**
 * Gateway 0.52.0 specs need profile versions that only exist on hap-profiles `sec/limits` until it is merged (calendar@0.7,
 * publish@0.10, email@0.12). Without them such a spec has nothing to test.
 *
 * Locally that is a skip with a loud warning. Where the run is meant to prove the release (`CI` set, or
 * `E2E_REQUIRE_NEW_PROFILES=1`) a missing profile checkout is a FAILURE: a green run that quietly skipped them proves nothing.
 */
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'vitest';
import { PROFILES_DIR } from './gateway-stack.js';

const NEEDED: Array<[string, string]> = [['calendar', '0.7'], ['publish', '0.10'], ['email', '0.12']];

/** Which of the new profile files the profiles checkout lacks. */
export function missingNewProfiles(dir: string = PROFILES_DIR): string[] {
  return NEEDED.filter(([name, version]) => !existsSync(join(dir, name, `${version}.profile.json`))).map(([n, v]) => `${n}@${v}`);
}

/** Must the new profiles be there (a release-proving run)? */
export function newProfilesRequired(env: NodeJS.ProcessEnv = process.env): boolean {
  return !!env.CI || env.E2E_REQUIRE_NEW_PROFILES === '1';
}

/**
 * Call at the top of a spec file. Returns whether the file may run. When it may not and the run requires them, registers one
 * failing test (so the file is red, not skipped); otherwise warns loudly and the caller skips.
 */
export function newProfilesAvailable(spec: string, o: { dir?: string; env?: NodeJS.ProcessEnv } = {}): boolean {
  const env = o.env ?? process.env;
  const missing = missingNewProfiles(o.dir);
  const unset = !env.HAP_E2E_PROFILES_DIR;
  if (missing.length === 0 && !(newProfilesRequired(env) && unset)) return true;
  const why = missing.length > 0 ? `the profiles checkout lacks ${missing.join(', ')}` : 'HAP_E2E_PROFILES_DIR is not set';
  const text = `${spec}: needs hap-profiles with calendar@0.7, publish@0.10 and email@0.12 (set HAP_E2E_PROFILES_DIR to the sec/limits checkout); ${why}.`;
  if (newProfilesRequired(env)) {
    describe(`${spec}: the new profiles are required`, () => { it('the profiles checkout has calendar@0.7, publish@0.10 and email@0.12', () => { throw new Error(text); }); });
  } else {
    console.warn(`[${spec}] SKIPPED — ${text}`);
  }
  return false;
}

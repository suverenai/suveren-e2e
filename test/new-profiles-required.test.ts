/** The 0.52.0 specs fail, not skip, where a release-proving run lacks the new profiles (src/helpers/new-profiles.ts). */
import { describe, it, expect } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { missingNewProfiles, newProfilesRequired } from '../src/helpers/new-profiles.js';

describe('which profiles are missing, and when that is a failure', () => {
  it('names the profile versions the checkout lacks', () => {
    const dir = mkdtempSync(join(tmpdir(), 'hap-e2e-np-'));
    expect(missingNewProfiles(dir)).toEqual(['calendar@0.7', 'publish@0.10', 'email@0.12']);
    for (const [n, v] of [['calendar', '0.7'], ['publish', '0.10'], ['email', '0.12']]) {
      mkdirSync(join(dir, n), { recursive: true });
      writeFileSync(join(dir, n, `${v}.profile.json`), '{}');
    }
    expect(missingNewProfiles(dir)).toEqual([]);
  });

  it('CI, or E2E_REQUIRE_NEW_PROFILES=1, makes them required; a local run does not', () => {
    expect(newProfilesRequired({ CI: 'true' } as NodeJS.ProcessEnv)).toBe(true);
    expect(newProfilesRequired({ E2E_REQUIRE_NEW_PROFILES: '1' } as NodeJS.ProcessEnv)).toBe(true);
    expect(newProfilesRequired({} as NodeJS.ProcessEnv)).toBe(false);
    expect(newProfilesRequired({ E2E_REQUIRE_NEW_PROFILES: '0' } as NodeJS.ProcessEnv)).toBe(false);
  });
});

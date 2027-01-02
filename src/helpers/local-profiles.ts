/**
 * Serve the spawned Authority Server the profiles of the LOCAL hap-profiles
 * checkout instead of GitHub main.
 *
 * By default the AS fetches profiles from github.com/humanagencyprotocol/
 * hap-profiles at `main` (profile-fetcher.ts). A suite that tests a profile
 * version which is still on a branch — or that must test exactly the profiles
 * the gateway under test loads (it reads PROFILES_DIR) — needs the AS to read
 * the same files. The AS's own offline mode does that:
 * `SUVEREN_PROFILE_SOURCE=bundled` reads `<cwd>/bundled-profiles/`.
 *
 * Nothing in the AS checkout is touched: the server runs from a throwaway
 * working directory holding a copy of the local profiles (index.json and the
 * files it lists, as scripts/sync-bundled-profiles.ts lays them out) and a link
 * to the AS's `migrations/` (also read from the cwd), while `next start` is
 * pointed at the AS app directory itself.
 */
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { AS_DIR } from './as-dir';

export interface LocalProfilesAs {
  /** Working directory for `next start <AS_DIR>`. */
  cwd: string;
  env: Record<string, string>;
}

export function localProfilesForAs(profilesDir: string): LocalProfilesAs {
  const cwd = mkdtempSync(join(tmpdir(), 'hap-e2e-as-cwd-'));
  const target = join(cwd, 'bundled-profiles');
  const index = JSON.parse(readFileSync(join(profilesDir, 'index.json'), 'utf8')) as { profiles: Record<string, string> };
  mkdirSync(target, { recursive: true });
  cpSync(join(profilesDir, 'index.json'), join(target, 'index.json'));
  for (const rel of Object.values(index.profiles)) {
    const src = join(profilesDir, rel);
    if (!existsSync(src)) throw new Error(`hap-profiles index.json lists ${rel}, which does not exist in ${profilesDir}`);
    mkdirSync(dirname(join(target, rel)), { recursive: true });
    cpSync(src, join(target, rel));
  }
  symlinkSync(join(AS_DIR, 'migrations'), join(cwd, 'migrations'), 'dir');
  return { cwd, env: { SUVEREN_PROFILE_SOURCE: 'bundled' } };
}

/**
 * A throwaway copy of `baseDir` (a hap-profiles checkout) with extra fixture
 * profiles added to its index.json, keyed by their own `id`. Hand the result to
 * `localProfilesForAs` to start an Authority Server that serves them, the same
 * way it serves any configured source. This replaces authoring fixture profiles
 * through the AS (the community-profile upload, which no longer exists).
 */
export function profilesDirWithFixtures(baseDir: string, fixtures: Array<Record<string, unknown>>): string {
  const dir = mkdtempSync(join(tmpdir(), 'hap-e2e-profiles-'));
  const index = JSON.parse(readFileSync(join(baseDir, 'index.json'), 'utf8')) as { profiles: Record<string, string> };
  cpSync(baseDir, dir, { recursive: true, filter: (src) => !src.includes('/.git') && !src.includes('node_modules') });
  fixtures.forEach((doc, i) => {
    const id = doc.id as string;
    if (!id) throw new Error('a fixture profile needs an id');
    const rel = `fixtures/${i}.profile.json`;
    mkdirSync(join(dir, 'fixtures'), { recursive: true });
    writeFileSync(join(dir, rel), JSON.stringify(doc));
    index.profiles[id] = rel;
  });
  writeFileSync(join(dir, 'index.json'), JSON.stringify(index));
  return dir;
}

/**
 * A throwaway copy of `baseDir` whose index.json lists no profile for which `leaveOut` answers true: the profiles of an OLDER
 * gateway, beside an Authority Server that serves `baseDir` as it is. Throws when nothing was left out (the test would prove nothing).
 */
export function profilesDirWithout(baseDir: string, leaveOut: (id: string) => boolean): string {
  const dir = mkdtempSync(join(tmpdir(), 'hap-e2e-profiles-'));
  cpSync(baseDir, dir, { recursive: true, dereference: true, filter: (src) => !src.includes('/.git') && !src.includes('node_modules') });
  const index = JSON.parse(readFileSync(join(baseDir, 'index.json'), 'utf8')) as { profiles: Record<string, string> };
  const kept = Object.entries(index.profiles).filter(([id]) => !leaveOut(id));
  if (kept.length === Object.keys(index.profiles).length) throw new Error(`profilesDirWithout: nothing of ${baseDir} was left out`);
  writeFileSync(join(dir, 'index.json'), JSON.stringify({ ...index, profiles: Object.fromEntries(kept) }));
  return dir;
}

/** Changes one word in the copy of `id` under `dir` (a throwaway copy, never a checkout): the same version, other content. */
export function changeProfileCopy(dir: string, id: string): void {
  const index = JSON.parse(readFileSync(join(dir, 'index.json'), 'utf8')) as { profiles: Record<string, string> };
  const file = join(dir, index.profiles[id]);
  const profile = JSON.parse(readFileSync(file, 'utf8')) as { description?: string };
  writeFileSync(file, JSON.stringify({ ...profile, description: `${profile.description ?? ''} (edited)` }));
}

import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Where the Authority Server lives, resolved at runtime.
 *
 * The checkout: the private repo `suverenai/suveren-authority-server`, cloned
 * beside this repo as `suveren-authority-server/` (CI checks it out to the same
 * path). Set HAP_E2E_AS_REPO_DIR to the checkout's root to use one elsewhere;
 * a relative value is resolved against the current directory. There is no
 * fallback to the old `suveren-as` checkout: a missing Authority Server fails
 * loudly downstream instead of testing an outdated copy.
 *
 * The app inside it: `apps/as/` (npm-workspaces monorepo; `next` may be
 * hoisted to the checkout's root `node_modules`), or the checkout root itself
 * for a standalone app. Node's module resolution climbs parent directories
 * looking for `node_modules`, which is why `resolveNextBin` below works either
 * way — only the directory we resolve from has to be right.
 */
export const AS_REPO_NAME = 'suveren-authority-server';

/** The Authority Server checkout's root: the env override, else `<root>/suveren-authority-server`. */
export function resolveAsRepoDir(root: string, override = process.env.HAP_E2E_AS_REPO_DIR): string {
  return override ? resolve(override) : join(root, AS_REPO_NAME);
}

/** The Authority Server app directory inside a checkout: `apps/as/` if present, else the checkout root. */
export function resolveAsDir(repoDir: string): string {
  const nested = join(repoDir, 'apps', 'as');
  return existsSync(join(nested, 'package.json')) ? nested : repoDir;
}

// src/helpers/ -> src -> suveren-e2e -> workspace root (where the sibling repos sit)
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');

/** Absolute path to the Authority Server checkout's root. */
export const AS_REPO_DIR = resolveAsRepoDir(ROOT);

/** Absolute path to the Authority Server app directory (either layout). */
export const AS_DIR = resolveAsDir(AS_REPO_DIR);

/**
 * Resolve the `next` CLI script for a given Authority Server app directory.
 *
 * Deliberately not `npx next start`: npx spawns the real server as a further
 * child process, so a SIGTERM delivered to the npx wrapper does not reach it
 * — the wrapper exits, the server keeps serving, and a test that believed the
 * service was down would quietly assert nothing (see ProcessManager.stopProcess).
 * Resolving the CLI script ourselves and running it directly under
 * `process.execPath` removes that extra hop, and — because Node's resolution
 * climbs parent `node_modules` directories — finds a hoisted `next` in the
 * monorepo layout just as reliably as a local one in a standalone app.
 */
export function resolveNextBin(asDir: string): string {
  return createRequire(import.meta.url).resolve('next/dist/bin/next', { paths: [asDir] });
}

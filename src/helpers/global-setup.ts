import { execSync } from 'node:child_process';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AS_DIR } from './as-dir';
import { beginRun, finishRun } from './process-registry';
import { AS_IMAGE_MODE, asImage, describeImage } from './as-image';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');

/**
 * Build everything the suite needs, once.
 *
 * Why this exists: the suite used to rebuild the world per test file — 19 of
 * the 27 suites called `pnpm build` on the whole gateway monorepo, and every
 * suite started the Authority Server with `next dev`, which then compiled each
 * route on first request. Identical work, repeated ~20 times, for no isolation
 * benefit: a build is a pure function of the source, and the source does not
 * change mid-run.
 *
 * On a developer machine that was merely slow. On a 2-core CI runner it was
 * fatal — suites that take ~10s locally took ~200s, and the run was killed
 * partway through, which is why the nightly reported nothing at all from
 * 2026-08-17 onward.
 *
 * Per-suite isolation is unaffected. Each suite still starts its own Authority
 * Server process with its own in-memory store; only the *compilation* is
 * shared, and compiled output is read-only at runtime.
 *
 * Set HAP_E2E_SKIP_BUILD=1 to reuse existing build output when iterating
 * locally on a single suite. Never set it in CI — a stale build would test
 * code that is not the code under review.
 */
export default async function setup(): Promise<() => Promise<void>> {
  // Workers inherit HAP_E2E_PID_DIR: every server a suite starts is recorded
  // there, and the teardown below reports (and kills) any that outlived its suite.
  beginRun();
  await build();
  return async () => {
    await finishRun();
  };
}

async function build(): Promise<void> {
  if (process.env.HAP_E2E_SKIP_BUILD === '1') {
    console.error('[E2E] HAP_E2E_SKIP_BUILD=1 — reusing existing build output.');
    if (AS_IMAGE_MODE) console.error(`[E2E] Authority Server: self-hosted image ${asImage()} (${describeImage()}).`);
    process.env.HAP_E2E_PREBUILT = '1';
    return;
  }

  const started = Date.now();

  console.error('[E2E] Building Suveren gateway (once for the whole run)...');
  // Built as it ships (publish-npm.yml: a plain `pnpm build`), so without the NODE_ENV=test that vitest sets for
  // itself (`NODE_ENV ??= "test"`). Inherited, it made `vite build` produce React's development build of the
  // gateway page. A Playwright suite that runs after vitest without rebuilding (the phone suite on a sharded leg)
  // then tested that development build, not the shipped one.
  const { NODE_ENV: _vitestNodeEnv, ...asShipped } = process.env;
  execSync('pnpm build', {
    cwd: join(ROOT, 'suveren-gateway'),
    stdio: 'pipe',
    timeout: 300_000,
    env: asShipped,
  });

  // E2E_AS_MODE=image: the Authority Server is the shipped image (as-image.ts), so there is nothing to build from
  // source. Say exactly which image runs, and fail now if it does not exist.
  if (AS_IMAGE_MODE) {
    console.error(`[E2E] Authority Server: self-hosted image ${asImage()} (${describeImage()}) — not built from source.`);
    process.env.HAP_E2E_PREBUILT = '1';
    console.error(`[E2E] Builds complete in ${Math.round((Date.now() - started) / 1000)}s.`);
    return;
  }

  // A production build, so suites can start the AS with `next start`. `next
  // dev` re-compiles every route on first request in every suite, which is
  // where the bulk of the CI time went.
  //
  // AS_DIR is the Authority Server app (`suveren-authority-server/apps/as/`)
  // — see src/helpers/as-dir.ts.
  console.error('[E2E] Building Authority Server (once for the whole run)...');
  // Storage: the AS has no in-memory
  // fallback, and `next build` attempts to statically render several API
  // routes, which touch the store — so the build itself needs a reachable
  // Postgres, not just each suite's spawned server. Uses process.env.SUVEREN_DB_URL
  // as-is (the same server ProcessManager.provisionAsStorage carves throwaway
  // per-suite databases from); the build writes nothing meaningful, so
  // pointing it at that same connection is safe. If SUVEREN_DB_URL is not
  // set, this fails exactly like a real deploy without a database would —
  // no fallback of ours to hide that.
  if (!process.env.SUVEREN_DB_URL) {
    throw new Error(
      '[E2E] SUVEREN_DB_URL is not set. The Authority Server has no in-memory ' +
        'fallback — building and running it ' +
        'requires a reachable Postgres. Set SUVEREN_DB_URL before running this suite.',
    );
  }
  // No signing key needed here: `next build` serves no request, and the AS
  // allows a missing key during the build phase. Each server started later
  // gets its own generated key (ProcessManager.startSP).
  execSync('npm run build', {
    cwd: AS_DIR,
    stdio: 'pipe',
    timeout: 300_000,
    env: process.env,
  });

  // Read by ProcessManager.buildGateway(), which the suites still call. Vitest
  // forks its workers after this hook, so they inherit the flag.
  process.env.HAP_E2E_PREBUILT = '1';

  console.error(`[E2E] Builds complete in ${Math.round((Date.now() - started) / 1000)}s.`);
}

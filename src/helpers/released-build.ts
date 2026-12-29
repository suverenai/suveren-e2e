import { execSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Build the gateway as it is released: a plain `pnpm build` (suveren-gateway publish-npm.yml), with no NODE_ENV.
 *
 * Vitest sets NODE_ENV=test for itself, and a child process inherits it. `vite build` then makes React's DEVELOPMENT build of
 * the gateway page, and that build behaves differently: React's StrictMode runs each new component's effects twice, in the
 * development build only. After an account-key sign-in on a gateway with device keys on, the released page offers the
 * unlock password once (suveren-gateway apps/ui/src/App.tsx, the effect that calls navigate('/device-password')). The
 * `/login` route's <Navigate to="/"> is new at that moment, so in the development build its effect runs again AFTER the
 * offer and takes the page back to "/": the offer never shows. Tests built that way tested a page nobody gets.
 */
export function buildGatewayAsReleased(gatewayDir: string, timeout: number): void {
  const env = { ...process.env };
  delete env.NODE_ENV;
  execSync('pnpm build', { cwd: gatewayDir, stdio: 'pipe', timeout, env });
  assertReleasedBuild(gatewayDir);
}

/** Fail unless the built gateway page is React's production build, as released. Also for build output that is reused. */
export function assertReleasedBuild(gatewayDir: string): void {
  // Proof: React's development build carries this sentence; the production build does not.
  const assets = join(gatewayDir, 'apps', 'ui', 'dist', 'assets');
  const scripts = existsSync(assets) ? readdirSync(assets).filter((f) => f.endsWith('.js')) : [];
  if (scripts.length === 0) throw new Error(`no gateway page scripts in ${assets}`);
  for (const f of scripts) {
    if (readFileSync(join(assets, f), 'utf8').includes('Download the React DevTools')) {
      throw new Error(`the gateway page is React's development build (${f}), not the released one`);
    }
  }
}

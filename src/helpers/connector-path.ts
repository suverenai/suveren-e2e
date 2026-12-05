/**
 * Where an installed connector package is on disk.
 *
 * The gateway installs connectors from its shipped lock into a fresh tree, `<integrations>/trees/<name>/`, and names the
 * active tree in `<integrations>/current-tree.json` (gateway: apps/mcp-server/src/lib/connector-tree.ts). With no pointer file
 * (a copy preinstalled by the harness) the active tree is the integrations folder itself. A test that runs a connector's own
 * command line, or reads its package, must ask here, never assume `<integrations>/node_modules`.
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

/** The folder whose `node_modules` holds the connectors now. Same rule as the gateway's `activeTreeRoot`. */
export function activeTreeRoot(integrationsDir: string): string {
  try {
    const p = JSON.parse(readFileSync(join(integrationsDir, 'current-tree.json'), 'utf8')) as { name?: unknown };
    if (typeof p.name === 'string' && /^[A-Za-z0-9_-]{6,64}$/.test(p.name)) {
      const root = join(integrationsDir, 'trees', p.name);
      if (existsSync(join(root, 'node_modules'))) return root;
    }
  } catch { /* no pointer, or unreadable: the folder itself */ }
  return integrationsDir;
}

/** `<tree>/node_modules/<pkg>` for the gateway whose data directory is `dataDir`. */
export function connectorPackageDir(dataDir: string, pkg: string): string {
  return join(activeTreeRoot(join(dataDir, 'integrations')), 'node_modules', ...pkg.split('/'));
}

/** A file inside an installed connector package, e.g. `connectorFile(dir, '@humanagencyp/email-mcp', 'dist', 'index.js')`. */
export function connectorFile(dataDir: string, pkg: string, ...rest: string[]): string {
  return join(connectorPackageDir(dataDir, pkg), ...rest);
}

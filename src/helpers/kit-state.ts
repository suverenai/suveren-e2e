/**
 * The state the kit-with-gateway job's install steps leave behind (ci/kit-gateway/*.sh write it, the specs in e2e/kit/ read
 * and extend it). One JSON file in $KITGW_DIR.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export interface KitState {
  asUrl: string;
  appOrigin: string;
  asHost: string;
  appHost: string;
  /** The company CA (PEM). */
  ca: string;
  /** The folder install.sh ran in (docker compose commands run there). */
  kitDir: string;
  adminEmail: string;
  /** The administrator's API key, read from secrets/admin_api_key before the install steps removed it. */
  adminApiKey: string;
  fingerprint: string;
  // Written by 01-team.spec.ts
  teamId?: string;
  teamName?: string;
  adminId?: string;
  recordsProfile?: string;
  person?: { email: string; name: string; code: string };
}

export const KITGW_DIR = process.env.KITGW_DIR ?? '';
const file = (): string => join(KITGW_DIR, 'state.json');

export function readState(): KitState {
  if (!KITGW_DIR || !existsSync(file())) throw new Error(`KITGW_DIR must name the folder of the install steps (state.json not found in "${KITGW_DIR}")`);
  return JSON.parse(readFileSync(file(), 'utf8')) as KitState;
}

export function writeState(patch: Partial<KitState>): KitState {
  const next = { ...readState(), ...patch };
  writeFileSync(file(), JSON.stringify(next, null, 2), { mode: 0o600 });
  return next;
}

/**
 * A company computer of its own for the kit-with-gateway job: the installed gateway package, started as a person starts it, with
 * its own data folder, home folder and ports. Used where one job needs several computers (e2e/kit/03-no-email.spec.ts).
 *
 * KITGW_BIN: the `suveren-gateway` to run (default: the one on PATH, installed by 03-install-gateway.sh).
 * KITGW_COMPUTERS_PORT: the first of the ports used (default 3520; each computer takes two).
 * HAP_E2E_HELPER_APP: on macOS, the unlock helper's DEBUG build (software keys, no prompt). Without it the gateway is told never
 * to ask for a touch, so no run can open a Touch ID window on somebody's screen.
 */
import { spawn } from 'node:child_process';
import { mkdirSync, openSync, readFileSync, rmSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { KITGW_DIR, readState } from './kit-state';

const BIN = process.env.KITGW_BIN ?? 'suveren-gateway';
const FIRST_PORT = Number(process.env.KITGW_COMPUTERS_PORT ?? 3520);
export const TOUCH = !!process.env.HAP_E2E_HELPER_APP;

export class KitComputer {
  readonly url: string;
  private readonly dir: string;
  constructor(readonly name: string, private readonly slot: number) {
    this.dir = join(KITGW_DIR, 'computers', name);
    this.url = `http://localhost:${FIRST_PORT + 2 * slot}`;
  }

  private env(): NodeJS.ProcessEnv {
    const env: NodeJS.ProcessEnv = {};
    for (const [k, v] of Object.entries(process.env)) if (!/^(SUVEREN_|NODE_EXTRA_CA_CERTS|NODE_OPTIONS)/.test(k)) env[k] = v;
    const home = join(this.dir, 'home');
    return {
      ...env, HOME: home, npm_config_cache: process.env.npm_config_cache ?? join(homedir(), '.npm'),
      SUVEREN_DATA_DIR: join(this.dir, 'data'), SUVEREN_INSTALL_SETTINGS_FILE: join(home, 'install-settings.json'),
      SUVEREN_CP_PORT: String(FIRST_PORT + 2 * this.slot), SUVEREN_MCP_PORT: String(FIRST_PORT + 2 * this.slot + 1),
      SUVEREN_AS_URL: readState().asUrl, SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DISABLE_AUTO_INTEGRATIONS: '1',
      ...(TOUCH ? { SUVEREN_HELPER_APP: process.env.HAP_E2E_HELPER_APP, SUVEREN_HELPER_ARGS: '--backend software --allow-any-caller' } : { SUVEREN_HELPER_NO_PROMPT: '1' }),
    };
  }

  /** `suveren-gateway <args>`; its output goes to a file (a started gateway would hold a pipe open). */
  private async cli(...args: string[]): Promise<string> {
    const log = join(this.dir, 'cli.log');
    const fd = openSync(log, 'w');
    const child = spawn(BIN, args, { env: this.env(), stdio: ['ignore', fd, fd] });
    await new Promise<void>((ok, bad) => { child.on('exit', () => ok()); child.on('error', bad); });
    return readFileSync(log, 'utf8');
  }

  /** A brand new computer: nothing of an earlier run. */
  async startFresh(): Promise<void> {
    mkdirSync(join(this.dir, 'home'), { recursive: true });
    await this.stop();
    rmSync(join(this.dir, 'data'), { recursive: true, force: true });
    // IT's policy file names the CA where there is one; elsewhere (a run by hand) the saved setting does. Refused when locked: fine.
    await this.cli('config', 'set', 'ca-file', readState().ca);
    const out = await this.cli('start', '--detach');
    for (let i = 0; i < 60; i++) {
      if (await fetch(`${this.url}/health`).then((r) => r.ok, () => false)) return;
      await new Promise((r) => setTimeout(r, 1_000));
    }
    throw new Error(`the gateway of ${this.name} did not start:\n${out}`);
  }
  /** Stolen or broken: switched off for good; its ports are free for the next one. */
  lost = false;
  async lose(): Promise<void> { await this.stop(); this.lost = true; }
  async stop(): Promise<void> { mkdirSync(this.dir, { recursive: true }); await this.cli('stop'); }

  /** The address `suveren-gateway open` would give a browser on first start: the page with the one-time start code. */
  startPage(): string {
    return `${this.url}/#claim=${readFileSync(join(this.dir, 'data', 'first-start-claim'), 'utf8').trim()}`;
  }
}

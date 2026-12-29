import { HOSTED_LIKE_AS_ENV } from './as-settings';
import { spawn, execSync, type ChildProcess } from 'node:child_process';
import { createServer } from 'node:net';
import { cpSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { Client } from 'pg';
import { AS_DIR, resolveNextBin } from './as-dir';
import { localProfilesForAs } from './local-profiles';
import { ControlPlaneClient, asKeyEnv, ed25519Keypair, newSecret, startControlPlane, startMcpServer, type StackOptions } from './gateway-stack';
import { registerGatewaySecret } from './gateway-client';
import { assertPortFree, isRunning, stopTracked, trackProcess } from './process-registry';
import { AS_IMAGE_MODE, imageAsReady, startImageAs } from './as-image';

// src/helpers/ → src → hap-e2e → HAP repo root
const ROOT = join(import.meta.dirname, '..', '..', '..');

/** The sibling hap-profiles checkout (v0.7 versions, draft branch) — same
 *  resolution gateway-stack.ts uses, duplicated here to avoid a cycle
 *  (gateway-stack imports ProcessManager's type). */
const PROFILES_DIR = process.env.HAP_E2E_PROFILES_DIR ?? join(ROOT, 'hap-profiles');

interface ManagedProcess {
  name: string;
  proc: ChildProcess;
  /** Last stderr/stdout lines, for the message when it dies before it is ready. */
  tail: string[];
}

/** Every ProcessManager of this test process. A suite that builds its stack in
 *  a helper which throws half way never hands the manager to its afterAll; the
 *  vitest setup file (vitest-setup.ts) stops these after every test file. */
const allManagers = new Set<ProcessManager>();

export class ProcessManager {
  /** Stop everything every ProcessManager in this process started. */
  static async killEverything(): Promise<void> {
    for (const pm of [...allManagers]) await pm.killAll();
  }

  constructor() {
    allManagers.add(this);
  }

  private processes: ManagedProcess[] = [];
  private dataDir: string | null = null;
  /**
   * Throwaway Postgres databases this instance created (Redis → Postgres
   * move) — one per startSP call, so a suite that runs two Authority Servers,
   * or restarts one as a DIFFERENT server, gives each its own store, as the
   * in-memory AS used to. All dropped in killAll().
   */
  private asDbs: Array<{ name: string; adminUrl: string }> = [];

  /**
   * Temporary data directory for the gateway (cleaned up in killAll).
   *
   * HAP_E2E_PREINSTALLED_INTEGRATIONS=<dir> copies a ready connector install
   * (`<dir>/node_modules/...`) into it as the gateway's integrations dir. With
   * SUVEREN_OFFLINE=1 the gateway then runs those connectors instead of
   * installing from npm — the way to run the suite against connector builds
   * that are not published yet. Their package versions must equal the
   * manifests' npmVersion pins, or the gateway refuses to start them.
   */
  getDataDir(): string {
    if (!this.dataDir) {
      this.dataDir = mkdtempSync(join(tmpdir(), 'hap-e2e-'));
      const preinstalled = process.env.HAP_E2E_PREINSTALLED_INTEGRATIONS;
      if (preinstalled) cpSync(preinstalled, join(this.dataDir, 'integrations'), { recursive: true });
    }
    return this.dataDir;
  }

  /**
   * Build the gateway workspace (pnpm build).
   * Run once before starting the gateway.
   */
  buildGateway(): void {
    // Built once per run by the vitest globalSetup. Nineteen suites call this;
    // rebuilding identical output nineteen times bought no isolation and was
    // the single biggest cost in CI. Kept as a call site so suites read the
    // same, and so a suite run outside the harness still builds.
    if (process.env.HAP_E2E_PREBUILT === '1') return;

    console.error('[E2E] Building Suveren gateway...');
    execSync('pnpm build', {
      cwd: join(ROOT, 'suveren-gateway'),
      stdio: 'pipe',
      timeout: 180_000,
    });
    console.error('[E2E] Gateway build complete.');
  }

  /**
   * Start the Authority Server.
   * Method name kept as `startSP` for caller compatibility; the service is the
   * Suveren Authority Server (formerly "SP").
   *
   * Runs the production server against the build made once in globalSetup.
   * `next dev` was compiling every route on first request, in every one of the
   * 27 suites — ~9s to boot plus a stall on each new endpoint, against ~1s to
   * boot here.
   *
   * Storage: the Authority Server has no
   * in-memory fallback anymore — it requires SUVEREN_DB_URL unconditionally.
   * Dual-mode, and deliberately with no silent fallback of our own:
   *   - SUVEREN_DB_URL set in THIS process's env (the caller's Postgres) →
   *     create a throwaway per-suite database on that same server (same
   *     host/user/credentials, a fresh random database name) and point the
   *     spawned AS at it, so "a fresh process (and so a fresh store) per
   *     suite" still holds — 27 suites sharing one database would cross-
   *     contaminate the very isolation this comment used to get from separate
   *     in-memory processes. Dropped again in killAll().
   *   - SUVEREN_DB_URL not set → nothing Postgres-related is passed through,
   *     and the spawned AS fails its OWN startup with a clear "SUVEREN_DB_URL
   *     is not set" message (lib/db.ts) — the same fail-closed behaviour a
   *     real deployment gets, not a suite-specific workaround.
   *
   * AS_DIR is the Authority Server app (`suveren-authority-server/apps/as/`,
   * see src/helpers/as-dir.ts). We run the `next` CLI
   * directly (resolved via Node's own module resolution, which finds a
   * hoisted `next` just as well as a local one) rather than through `npx`, so
   * there is no wrapper process between us and the server — see
   * resolveNextBin's doc comment and stopProcess below for why that matters.
   */
  async startSP(
    port: number,
    opts: {
      /** Process name for stopProcess — distinct names let a suite run two AS instances. */
      name?: string;
      /** Extra env, e.g. SP_PRIVATE_KEY/SP_PUBLIC_KEY to pin the signing key. */
      env?: Record<string, string>;
      /**
       * Working directory for the server process. Default: a throwaway dir
       * serving the LOCAL hap-profiles checkout's v0.7 profile versions
       * (local-profiles.ts) — explicit `cwd: AS_DIR` opts back into the AS's
       * default (GitHub `main`, which has no v0.7 profile versions yet, so a
       * mandate request under any profile_id would fail PROFILE_INVALID /
       * PROFILE_HASH_MISMATCH there). The AS reads `bundled-profiles/` and
       * `migrations/` from its cwd; `next start` is always pointed at AS_DIR.
       */
      cwd?: string;
    } = {},
  ): Promise<ChildProcess> {
    console.error(`[E2E] Starting Authority Server on port ${port}...`);
    await assertPortFree(port, `the Authority Server${opts.name ? ` "${opts.name}"` : ''}`);

    const storageEnv = await this.provisionAsStorage();
    const localProfiles = opts.cwd ? null : localProfilesForAs(PROFILES_DIR);

    // E2E_AS_MODE=image: the shipped self-hosted image instead of `next start` (as-image.ts). Same profiles: the
    // folder a source-mode server would read as `<cwd>/bundled-profiles` is mounted over the image's own.
    if (AS_IMAGE_MODE) {
      if (!storageEnv.SUVEREN_DB_URL) throw new Error('E2E_AS_MODE=image needs SUVEREN_DB_URL (the Postgres the harness provisions per server).');
      const cwd = opts.cwd ?? localProfiles!.cwd;
      const bundled = cwd === AS_DIR ? undefined : join(cwd, 'bundled-profiles');
      const { proc } = startImageAs({
        port,
        dbUrl: storageEnv.SUVEREN_DB_URL,
        env: { ...(opts.env ?? {}) },
        ...(bundled ? { bundledProfilesDir: bundled } : {}),
      });
      const entry = this.register(opts.name ?? 'as', proc, `docker run (self-hosted image) -p ${port}`);
      this.pipeOutput(proc, 'AS', entry);
      await this.readyOrDied(entry, `http://localhost:${port}/api/as/pubkey`, 90_000, port);
      await imageAsReady(port);
      console.error(`[E2E] Authority Server (self-hosted image) ready on port ${port}.`);
      return proc;
    }

    // A production build signs only with a configured key, so each server gets
    // a throwaway one unless the suite pins its own (opts.env) or the caller's
    // environment already names one. A new key per start, as each start had
    // its own random key before.
    const keyGiven = [opts.env, process.env].some((e) => e?.SP_PRIVATE_KEY || e?.SUVEREN_SIGNING_KEY_FILE);
    const keyEnv = keyGiven ? {} : asKeyEnv(ed25519Keypair());

    const nextBin = resolveNextBin(AS_DIR);
    const cwd = opts.cwd ?? localProfiles!.cwd;
    const args = cwd === AS_DIR ? [nextBin, 'start', '-p', String(port)] : [nextBin, 'start', AS_DIR, '-p', String(port)];
    const proc = spawn(process.execPath, args, {
      cwd,
      // Own process group, so stopProcess/killAll can signal the whole tree
      // (Next may itself fork a worker; signalling only the top process could
      // leave that behind).
      detached: true,
      env: {
        ...process.env,
        // suveren.ai's settings (as-settings.ts): the server this suite tests in source mode.
        ...HOSTED_LIKE_AS_ENV,
        ALLOW_REGISTRATION: 'true',
        SUVEREN_TEST_DIRECT_REGISTER: 'true',
        // Seed local-admin (key 'local-dev-key') is an operator → can verify
        // identities (v0.6 Identity Assurance e2e). Its own flag, tied to
        // nothing else: seeding writes a PUBLIC, hardcoded credential into whatever
        // durable store SUVEREN_DB_URL points at (fine for the throwaway
        // per-suite database provisionAsStorage creates below, never fine for
        // a persistent one), so the AS gates it separately (lib/config.ts
        // refuses SUVEREN_SEED_DEV_USERS=1 outright under
        // SUVEREN_EDITION=self-hosted).
        ADMIN_USER_IDS: 'local-admin',
        SUVEREN_SEED_DEV_USERS: '1',
        PORT: String(port),
        ...keyEnv,
        ...storageEnv,
        ...(localProfiles?.env ?? {}),
        ...opts.env,
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const entry = this.register(opts.name ?? 'as', proc, `next start -p ${port}`);
    this.pipeOutput(proc, 'AS', entry);

    await this.readyOrDied(entry, `http://localhost:${port}/api/as/pubkey`, 60_000, port);
    console.error(`[E2E] Authority Server ready on port ${port}.`);
    return proc;
  }

  /**
   * Provision this suite's AS storage. Returns the env vars to overlay onto
   * the spawned process — never mutates process.env, and never invents a
   * fallback: if the caller gave us no SUVEREN_DB_URL, we hand back {} and
   * the child fails closed on its own (see startSP's doc comment).
   */
  private async provisionAsStorage(): Promise<Record<string, string>> {
    const callerUrl = process.env.SUVEREN_DB_URL;
    if (!callerUrl) return {};

    const admin = new URL(callerUrl);
    // HAP_E2E_DB_PREFIX: a local run that shares the Postgres with other work can name its databases apart.
    const prefix = /^[a-z_][a-z0-9_]{0,30}$/.test(process.env.HAP_E2E_DB_PREFIX ?? '') ? process.env.HAP_E2E_DB_PREFIX : 'hap_e2e_';
    const dbName = `${prefix}${randomBytes(6).toString('hex')}`;

    const adminClient = new Client({ connectionString: admin.toString() });
    await adminClient.connect();
    await adminClient.query(`create database ${dbName}`);
    await adminClient.end();

    const suiteUrl = new URL(callerUrl);
    suiteUrl.pathname = `/${dbName}`;

    this.asDbs.push({ name: dbName, adminUrl: admin.toString() });

    console.error(`[E2E] Created throwaway AS database ${dbName} (Redis → Postgres move).`);
    return { SUVEREN_DB_URL: suiteUrl.toString() };
  }

  /**
   * Connection URL of the most recently started AS's throwaway database — for
   * tests that must inspect what the AS actually stored (e.g. that a proposal
   * row holds no readable content). Null when no SUVEREN_DB_URL was given.
   */
  asDatabaseUrl(): string | null {
    const last = this.asDbs[this.asDbs.length - 1];
    if (!last) return null;
    const url = new URL(last.adminUrl);
    url.pathname = `/${last.name}`;
    return url.toString();
  }

  /** Drops every throwaway AS database provisionAsStorage created. */
  private async dropAsStorage(): Promise<void> {
    const dbs = this.asDbs;
    this.asDbs = [];
    for (const { name: dbName, adminUrl } of dbs) {
      try {
        const adminClient = new Client({ connectionString: adminUrl });
        await adminClient.connect();
        await adminClient.query(
          `select pg_terminate_backend(pid) from pg_stat_activity where datname = $1 and pid <> pg_backend_pid()`,
          [dbName],
        );
        await adminClient.query(`drop database if exists ${dbName}`);
        await adminClient.end();
      } catch (err) {
        console.error(`[E2E] Failed to drop throwaway AS database ${dbName} (best-effort):`, err);
      }
    }
  }

  /**
   * Start the whole gateway — control plane AND MCP server, sharing one
   * SUVEREN_INTERNAL_SECRET and one data dir, as bundle/server.js, Docker and
   * `pnpm dev` always run it — then sign in to the control plane with
   * `spApiKey`, the way a person does.
   *
   * It used to start the MCP server alone. That stopped being a real install
   * once the gateway began encrypting proposal content: sealing needs the
   * vault's HPKE key, which only the control plane holds, so the MCP server
   * alone (correctly) refuses every review proposal.
   *
   * Signature kept for the ~40 callers: `port` is the MCP port; the control
   * plane gets `cpPort`, or an OS-assigned free port (outside the fixed
   * 16xxx–19xxx range the suites use, so it cannot collide). The MCP
   * server's /internal routes now require the secret — GatewayClient picks it
   * up by port (registerGatewaySecret), raw fetches use internalSecretHeaders.
   * SUVEREN_AS_API_KEY is still passed: the MCP server reads it at boot.
   * An empty `spApiKey` (a session-only suite) starts both halves signed out.
   */
  async startGateway(opts: {
    port: number;
    spUrl: string;
    spApiKey: string;
    profilesDir: string;
    mode?: 'personal' | 'team';
    /** Control-plane port. Default: a free port the OS assigns. */
    cpPort?: number;
    /**
     * Sign in to the control plane with `spApiKey` (default true). Skipped
     * anyway when `spApiKey` is empty. Pass false for a suite that reads the
     * gateway's on-disk stores (denial log, ticket archive) directly: sign-in
     * unlocks the vault and those stores are then encrypted at rest, as in
     * any real install. Such a suite configures the MCP server itself and so
     * cannot make review proposals (sealing them needs the signed-in vault).
     */
    signIn?: boolean;
    /**
     * Run the gateway in simulation mode (SUVEREN_SIMULATION=1). A gateway is
     * EITHER in simulation OR in production, never both: in simulation every
     * connector whose current mode is not simulated (records, calendar, email in Gmail mode,
     * mollie, or crm/erp set to live) is paused; in production a connector in
     * simulated mode (crm/erp/mail at their default) does not start. A suite
     * that uses the practice CRM/ERP/mailbox as its downstream therefore
     * passes `simulation: true`; one that needs a real connector must not.
     */
    simulation?: boolean;
    /**
     * Run the gateway as installed: it starts only the connectors it ships a manifest for, run as that manifest says (command,
     * arguments, tool rules, pinned package from the shipped lock). Default false: the harness allows custom connectors, and the
     * request body is then used as it is. A suite that wants the shipped connector exactly as a person gets it sets this.
     */
    strictConnectors?: boolean;
    /** Extra environment for both halves of the gateway, applied after the defaults. */
    env?: Record<string, string>;
  }): Promise<ChildProcess> {
    const dataDir = this.getDataDir();
    const cpPort = opts.cpPort ?? await freePort();
    const secret = newSecret();
    console.error(`[E2E] Starting gateway (control plane :${cpPort}, MCP :${opts.port})...`);

    const stack: StackOptions = {
      dataDir,
      ports: { cp: cpPort, mcp: opts.port },
      secret,
      asUrl: opts.spUrl,
      ...(opts.strictConnectors ? { strictConnectors: true } : {}),
      extraEnv: {
        SUVEREN_PROFILES_DIR: opts.profilesDir,
        SUVEREN_AS_API_KEY: opts.spApiKey,
        ...(opts.simulation ? { SUVEREN_SIMULATION: '1' } : {}),
        ...(opts.env ?? {}),
        // opts.mode is retained for caller compatibility; the gateway no
        // longer reads a MODE env var (group type is set via the AS).
      },
    };
    registerGatewaySecret(opts.port, secret);
    await startControlPlane(this, stack, 'gateway-cp');
    await startMcpServer(this, stack, 'gateway');
    const proc = [...this.processes].reverse().find((p) => p.name === 'gateway')!.proc;

    if (opts.signIn === false || !opts.spApiKey) {
      console.error(`[E2E] Gateway ready, not signed in (control plane :${cpPort}, MCP :${opts.port}).`);
      return proc;
    }
    const login = await new ControlPlaneClient(`http://localhost:${cpPort}`).login(opts.spApiKey);
    if (login.status !== 200) {
      throw new Error(`Gateway sign-in failed (${login.status}): ${JSON.stringify(login.body)}`);
    }
    // The gateway registers this account's reader key on the Authority Server AFTER it answered the sign-in, without
    // waiting (suveren-gateway apps/control-plane/src/routes/auth.ts, "Auto-register E2EE public key"). A suite that
    // reads GET /api/users/:id/pubkey right away raced it (an intermittent 404). Ready means registered.
    await waitForReaderKey(opts.spUrl, opts.spApiKey);
    console.error(`[E2E] Gateway ready and signed in (control plane :${cpPort}, MCP :${opts.port}).`);
    return proc;
  }

  /**
   * Start an arbitrary long-running process under this manager — for suites
   * that need a shape `startGateway` does not give them (the control plane,
   * the npm CLI, a restart of one half of the gateway). The caller owns the
   * whole environment: nothing from `startGateway`'s defaults is applied.
   *
   * Spawned as its own process group so stopProcess/killAll reach anything
   * it forks (the CLI re-execs itself and spawns two children).
   */
  async startManaged(
    name: string,
    command: string,
    args: string[],
    opts: {
      cwd: string;
      env: NodeJS.ProcessEnv;
      healthUrl?: string;
      timeoutMs?: number;
      /** Fixed port the process will listen on: checked free BEFORE spawning. */
      port?: number;
      /** Hand this secret over a pipe at fd 3, then close it — exactly as bundle/server.js does. */
      fd3Secret?: string;
    },
  ): Promise<ChildProcess> {
    console.error(`[E2E] Starting ${name}: ${command} ${args.join(' ')}`);
    if (opts.port != null) await assertPortFree(opts.port, name);
    const proc = spawn(command, args, {
      cwd: opts.cwd,
      env: opts.env,
      detached: true,
      stdio: opts.fd3Secret !== undefined ? ['pipe', 'pipe', 'pipe', 'pipe'] : ['pipe', 'pipe', 'pipe'],
    });
    if (opts.fd3Secret !== undefined) {
      const pipe = proc.stdio[3] as NodeJS.WritableStream & { on(e: 'error', f: () => void): void };
      pipe.on('error', () => {}); // a child that died before reading is reported by readyOrDied
      pipe.end(opts.fd3Secret);
    }
    const entry = this.register(name, proc, `${command} ${args.join(' ')}`);
    this.pipeOutput(proc, name.toUpperCase(), entry);
    if (opts.healthUrl) {
      await this.readyOrDied(entry, opts.healthUrl, opts.timeoutMs ?? 30_000, opts.port);
      console.error(`[E2E] ${name} ready.`);
    }
    return proc;
  }

  private register(name: string, proc: ChildProcess, cmd: string): ManagedProcess {
    const entry: ManagedProcess = { name, proc, tail: [] };
    this.processes.push(entry);
    trackProcess(proc, name, cmd);
    return entry;
  }

  /**
   * Wait for `healthUrl` — but a process that exits first is a start failure,
   * reported as such. Health alone is not proof: when an old process holds the
   * port, the new one dies with EADDRINUSE while the old one answers.
   */
  private async readyOrDied(entry: ManagedProcess, healthUrl: string, timeoutMs: number, port?: number): Promise<void> {
    const { name, proc } = entry;
    const abort = new AbortController();
    const died = new Promise<never>((_, reject) => {
      const fail = (code: number | null, sig: NodeJS.Signals | null) => {
        const out = entry.tail.join('\n');
        const busy = /EADDRINUSE/.test(out) || (port != null && /address already in use/i.test(out));
        reject(new Error(
          `${name} exited (${sig ?? `code ${code}`}) before ${healthUrl} answered` +
          (busy ? ` — port ${port ?? '?'} is in use by another process` : '') +
          (out ? `\nLast output:\n${out}` : ''),
        ));
      };
      if (!isRunning(proc)) fail(proc.exitCode, proc.signalCode);
      else proc.once('exit', fail);
    });
    died.catch(() => {}); // settled by the race below, or ignored once ready
    try {
      await Promise.race([this.waitForHealth(healthUrl, timeoutMs, abort.signal), died]);
      // Answered — but make sure the answer came from OUR process.
      await sleep(100);
      if (!isRunning(proc)) await died;
    } finally {
      abort.abort();
    }
  }

  /**
   * Poll until a URL stops answering at all (connection refused / timeout).
   */
  async waitForDown(url: string, timeoutMs: number): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      try {
        await fetch(url, { signal: AbortSignal.timeout(1_000) });
      } catch {
        return;
      }
      if (Date.now() > deadline) throw new Error(`Still answering after ${timeoutMs}ms: ${url}`);
      await sleep(250);
    }
  }

  /**
   * Signal ONLY the managed process itself, not its process group — to test
   * that a process relays signals to its own children.
   */
  signalOnly(name: string, sig: NodeJS.Signals): void {
    const entry = this.processes.find(p => p.name === name);
    if (!entry) throw new Error(`No managed process named "${name}"`);
    entry.proc.kill(sig);
  }

  /**
   * Poll a URL until it returns 200 (or timeout).
   */
  async waitForHealth(url: string, timeoutMs: number, signal?: AbortSignal): Promise<void> {
    const start = Date.now();
    const interval = 1_000;
    while (Date.now() - start < timeoutMs) {
      if (signal?.aborted) return;
      try {
        const res = await fetch(url, { signal: AbortSignal.timeout(5_000) });
        if (res.ok) return;
      } catch {
        // not ready yet
      }
      await sleep(interval);
    }
    throw new Error(`Health check timed out after ${timeoutMs}ms: ${url}`);
  }

  /**
   * Stop one managed process by name and wait for it to actually exit.
   *
   * Exists for the fail-closed test: "no receipt, no execution" can only be
   * proven by taking the Authority Server away from a running gateway and
   * watching the next call refuse. Waiting for the exit matters — a test that
   * continued while the port was still bound would be asserting against a
   * server that had not gone yet.
   */
  async stopProcess(name: string, opts: { confirmDownUrl?: string } = {}): Promise<void> {
    const entry = this.processes.find(p => p.name === name);
    if (!entry) throw new Error(`No managed process named "${name}"`);
    const { proc } = entry;
    console.error(`[E2E] Stopping ${name} (pid ${proc.pid})...`);

    // Stop the process GROUP, not just the process we spawned: Next can fork a
    // worker, and signalling only the leader could leave it serving — a test
    // that believed the service was down would quietly assert nothing (it did,
    // on CI). stopTracked waits until the whole group is gone and SIGKILLs
    // what is left.
    await stopTracked(proc);

    // The authoritative check: the process table is a proxy, the port is the
    // thing under test. Poll until the service actually stops answering.
    if (opts.confirmDownUrl) {
      const deadline = Date.now() + 20_000;
      for (;;) {
        try {
          await fetch(opts.confirmDownUrl, { signal: AbortSignal.timeout(1_000) });
        } catch {
          break; // refused/timed out — genuinely down
        }
        if (Date.now() > deadline) {
          throw new Error(
            `${name} still answering ${opts.confirmDownUrl} after kill — a test that continued ` +
            'here would assert against a service that never went away.',
          );
        }
        await sleep(250);
      }
    }

    console.error(`[E2E] ${name} is down.`);
    this.processes = this.processes.filter(p => p !== entry);
  }

  /**
   * Kill all managed processes and clean up temp dir.
   */
  async killAll(): Promise<void> {
    // Take the list first: killAll can be called twice at once (the suite's
    // afterAll and the setup file's), and the second call must find it empty.
    const entries = this.processes;
    this.processes = [];
    for (const { name, proc } of entries) {
      console.error(`[E2E] Stopping ${name} (pid ${proc.pid})...`);
      await stopTracked(proc, 3_000);
    }

    if (this.dataDir) {
      try {
        rmSync(this.dataDir, { recursive: true, force: true });
      } catch {
        // best-effort
      }
      this.dataDir = null;
    }

    await this.dropAsStorage();
  }

  private pipeOutput(proc: ChildProcess, tag: string, entry?: ManagedProcess): void {
    const onData = (chunk: Buffer) => {
      for (const line of chunk.toString().split('\n').filter(Boolean)) {
        console.error(`[${tag}] ${line}`);
        if (entry) {
          entry.tail.push(line);
          if (entry.tail.length > 15) entry.tail.shift();
        }
      }
    };
    proc.stdout?.on('data', onData);
    proc.stderr?.on('data', onData);
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** A port nothing listens on right now, assigned by the OS. */
function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address() as { port: number };
      srv.close(() => resolve(port));
    });
  });
}

/** Polls the Authority Server until the account behind `apiKey` has a reader key (GET /api/users/me/pubkey → 200). */
export async function waitForReaderKey(asUrl: string, apiKey: string, deadlineMs = 20_000): Promise<void> {
  const end = Date.now() + deadlineMs;
  let last = 'no answer';
  while (Date.now() < end) {
    try {
      const r = await fetch(`${asUrl.replace(/\/$/, '')}/api/users/me/pubkey`, { headers: { 'x-api-key': apiKey }, signal: AbortSignal.timeout(5_000) });
      if (r.status === 200) return;
      last = `HTTP ${r.status}`;
    } catch (e) {
      last = e instanceof Error ? e.message : String(e);
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`The gateway signed in, but its reader key was not registered on the Authority Server within ${deadlineMs / 1000}s (last: ${last}).`);
}

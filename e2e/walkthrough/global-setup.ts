/**
 * Global setup of the owner's release walkthrough (playwright.walkthrough.config.ts), Part 0 before the first click:
 *
 *   - the two packages: the RELEASED previous version from npm (`npm pack @suveren/gateway@<previous>`) and the candidate, built
 *     from the gateway checkout under test the way publish-npm.yml builds it (ci/walkthrough/build-candidate.sh), unless
 *     HAP_E2E_WALK_PREVIOUS_TGZ / HAP_E2E_WALK_CANDIDATE_TGZ name tarballs already made;
 *   - the previous version installed with `npm install -g --prefix <work>/prefix`, as a person installs it;
 *   - the Authority Server (`next start`, its own throwaway database, device keys on) with its REAL SMTP transport, delivering to a
 *     local SMTP receiver (src/helpers/smtp-sink.ts); every mail is written to <work>/mail so the specs read it as sent;
 *   - two test people in one team, "Sales: above 100 EUR per quote, Ben approves" and Setup enabled (the kit's accounts.mjs);
 *   - each person's gateway started with the installed CLI, `suveren-gateway start --detach` (bundle/server.js with the shipped
 *     node flags), its own data folder (mode 755, as a folder made by hand), its own HOME;
 *   - Anna as she used Suveren before device keys: signed in with her account key, the ERP connector on a company file with
 *     one customer, and the mandate "Quotes (a colleague approves above 100 EUR)" given through the account key (no touch, no
 *     device chain) — the state e2e/phone/give-again-before-device-keys.spec.ts starts from.
 *
 * Touch ID: the unlock helper's DEBUG build (HAP_E2E_HELPER_APP, software keys, no finger) behind a wrapper that logs the
 * window texts. Runs on an Apple silicon Mac only; elsewhere the walkthrough skips with that reason (strict: fails).
 */
import { execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AS_DIR } from '../../src/helpers/as-dir';
import { ProcessManager } from '../../src/helpers/process-manager';
import { GW_DIR, PROFILES_DIR } from '../../src/helpers/gateway-stack';
import { COMPANY } from '../../src/helpers/erp-local-stack';
import { startSmtpSink } from '../../src/helpers/smtp-sink';
import { e2ePort } from '../../src/helpers/ports';
import { STATE_ENV, cli, health, installedVersion, until, wrapDebugHelper, type WalkPerson, type WalkState } from '../../src/helpers/walkthrough';

const HERE = dirname(fileURLToPath(import.meta.url));
const SUITE = join(HERE, '..', '..');
const PREVIOUS = process.env.HAP_E2E_WALK_PREVIOUS ?? '0.58.0';
// Ports: outside the machine's lanes and the rest of the suite. HAP_E2E_WALK_AS_PORT / HAP_E2E_WALK_GW_PORT move them.
const AS_PORT = Number(process.env.HAP_E2E_WALK_AS_PORT ?? e2ePort(16900));
const SMTP_PORT = Number(process.env.HAP_E2E_WALK_SMTP_PORT ?? AS_PORT + 1);
const GW_PORT = Number(process.env.HAP_E2E_WALK_GW_PORT ?? e2ePort(16910));

async function api(base: string, method: string, path: string, body?: unknown, apiKey?: string): Promise<{ status: number; json: any }> {
  const r = await fetch(`${base}${path}`, {
    method, headers: { 'content-type': 'application/json', origin: base, ...(apiKey ? { 'x-api-key': apiKey } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(180_000),
  });
  const t = await r.text();
  let json: any; try { json = t ? JSON.parse(t) : null; } catch { json = { raw: t.slice(0, 600) }; }
  return { status: r.status, json };
}
const must = (r: { status: number; json: any }, what: string, ok: number[] = [200, 201]) => {
  if (!ok.includes(r.status)) throw new Error(`${what}: ${r.status} ${JSON.stringify(r.json).slice(0, 800)}`);
  return r.json;
};

function profileIds(area: string): string[] {
  const index = JSON.parse(readFileSync(join(PROFILES_DIR, 'index.json'), 'utf8')) as { profiles: Record<string, string> };
  return Object.keys(index.profiles).filter((p) => p.split('/').pop()!.startsWith(`${area}@`))
    .sort((a, b) => a.split('@')[1].localeCompare(b.split('@')[1], undefined, { numeric: true }));
}

function stampFor(candidate: string): string | undefined {
  const [a, b, c] = PREVIOUS.split('.').map(Number);
  const [x, y, z] = candidate.split(/[.-]/).map(Number);
  const older = x < a || (x === a && (y < b || (y === b && z <= c)));
  if (!older) return undefined;
  const sha = execFileSync('git', ['rev-parse', '--short=8', 'HEAD'], { cwd: GW_DIR, encoding: 'utf8' }).trim();
  return `${a}.${b}.${c + 1}-walk.${sha}`;
}

export default async function globalSetup(): Promise<() => Promise<void>> {
  const unavailable = (reason: string): (() => Promise<void>) => {
    if (process.env.HAP_E2E_WALK_STRICT === '1') throw new Error(`walkthrough cannot run: ${reason}`);
    process.env.HAP_E2E_WALK_UNAVAILABLE = reason;
    console.error(`[WALK] skipped: ${reason}`);
    return async () => undefined;
  };
  if (process.platform !== 'darwin' || process.arch !== 'arm64') return unavailable('the walkthrough is the Touch ID walk: it runs on an Apple silicon Mac (the macOS job); the mode × cap matrix covers the rest on Linux');
  if (!process.env.SUVEREN_DB_URL) return unavailable('SUVEREN_DB_URL is not set (the Authority Server needs a Postgres)');
  if (process.env.HAP_E2E_HELPER_APP && !existsSync(process.env.HAP_E2E_HELPER_APP)) return unavailable(`HAP_E2E_HELPER_APP names no helper: ${process.env.HAP_E2E_HELPER_APP}`);

  const work = process.env.HAP_E2E_WALK_WORK ?? mkdtempSync(join(tmpdir(), 'hap-e2e-walk-'));
  mkdirSync(work, { recursive: true });
  // The unlock helper's DEBUG build (software keys, any caller; never shipped) for the touches: HAP_E2E_HELPER_APP, or built here.
  let debugHelper = process.env.HAP_E2E_HELPER_APP;
  if (!debugHelper) {
    const out = join(work, 'helper-debug');
    console.error('[WALK] building the unlock helper (DEBUG, software backend)...');
    execFileSync('./build-app.sh', [out], { cwd: join(GW_DIR, 'packages', 'unlock-helper', 'macos'), env: { ...process.env, CONFIG: 'debug' }, stdio: ['ignore', 'ignore', 'inherit'], timeout: 600_000 });
    debugHelper = join(out, 'Suveren.app');
  }
  const pkgs = join(work, 'pkgs');
  mkdirSync(pkgs, { recursive: true });
  const t0 = Date.now();
  const log = (s: string) => console.error(`[WALK +${Math.round((Date.now() - t0) / 1000)}s] ${s}`);

  // 1. The two packages.
  let previousTgz = process.env.HAP_E2E_WALK_PREVIOUS_TGZ;
  if (!previousTgz) {
    const out = join(pkgs, 'previous'); mkdirSync(out, { recursive: true });
    const name = execFileSync('npm', ['pack', `@suveren/gateway@${PREVIOUS}`, '--silent'], { cwd: out, encoding: 'utf8', timeout: 300_000 }).trim().split('\n').pop()!;
    previousTgz = join(out, name);
  }
  let candidateTgz = process.env.HAP_E2E_WALK_CANDIDATE_TGZ;
  if (!candidateTgz) {
    const version = (JSON.parse(readFileSync(join(GW_DIR, 'package.json'), 'utf8')) as { version: string }).version;
    log(`building the candidate from ${GW_DIR} (package.json ${version})`);
    candidateTgz = execFileSync(join(SUITE, 'ci', 'walkthrough', 'build-candidate.sh'), [GW_DIR, PROFILES_DIR, join(pkgs, 'candidate'), stampFor(version) ?? ''], {
      encoding: 'utf8', timeout: 1_200_000, stdio: ['ignore', 'pipe', 'inherit'],
    }).trim().split('\n').pop()!;
  }
  const candidateVersion = (JSON.parse(execFileSync('tar', ['-xzOf', candidateTgz, 'package/package.json'], { encoding: 'utf8' })) as { version: string }).version;
  log(`previous ${previousTgz}, candidate ${candidateTgz} (${candidateVersion})`);
  if (candidateVersion === PREVIOUS) throw new Error(`the candidate says ${candidateVersion}, the same as the previous version: the update could not be told apart`);

  // 2. The previous version, installed.
  const prefix = join(work, 'prefix');
  rmSync(prefix, { recursive: true, force: true });
  execFileSync('npm', ['install', '-g', '--prefix', prefix, '--no-audit', '--no-fund', previousTgz], { stdio: 'pipe', timeout: 600_000 });

  // 3. Email, the Authority Server.
  const mailDir = join(work, 'mail'); rmSync(mailDir, { recursive: true, force: true }); mkdirSync(mailDir);
  const sink = await startSmtpSink(SMTP_PORT);
  let written = 0;
  const mailTimer = setInterval(() => {
    for (; written < sink.mails.length; written++) {
      const m = sink.mails[written];
      writeFileSync(join(mailDir, `${String(written).padStart(5, '0')}.json`), JSON.stringify({ to: m.to, subject: m.subject, html: m.html, text: m.text, at: Date.now() }));
    }
  }, 200);
  const pm = new ProcessManager();
  if (process.env.HAP_E2E_SKIP_BUILD !== '1') {
    log('building the Authority Server');
    execFileSync('npm', ['run', 'build'], { cwd: AS_DIR, stdio: 'pipe', timeout: 600_000 });
  }
  const asUrl = `http://localhost:${AS_PORT}`;
  // suveren.ai's settings plus the dashboard address of a test server (the seam test's "test-server": Connect works in Chromium).
  await pm.startSP(AS_PORT, {
    name: 'as-walk',
    env: {
      SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DASHBOARD_ORIGIN: asUrl, SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS: '1',
      EMAIL_TRANSPORT: 'smtp', SMTP_URL: `smtp://127.0.0.1:${SMTP_PORT}`, EMAIL_FROM: 'Suveren <no-reply@walk.test>',
    },
  });

  // 4. Anna and Ben in one team; the team's rule; Setup enabled.
  const tag = Math.random().toString(36).slice(2, 8);
  const reg = async (name: string) => {
    const email = `${name.toLowerCase()}-${tag}@walk.test`;
    const r = must(await api(asUrl, 'POST', '/api/auth/register', { name, email }), `register ${name}`);
    return { name, email, userId: r.user.id as string, apiKey: r.apiKey as string };
  };
  const anna = await reg('Anna');
  const ben = await reg('Ben');
  const teamName = 'Muster GmbH';
  const g = must(await api(asUrl, 'POST', '/api/groups', { name: teamName }, anna.apiKey), 'create the team');
  const teamId = g.group.id as string;
  const joined = await api(asUrl, 'POST', '/api/groups/join', { inviteCode: g.group.inviteCode ?? g.inviteCode }, ben.apiKey);
  must(joined, 'Ben joins', [200, 202]);
  if (joined.status !== 200) must(await api(asUrl, 'POST', `/api/groups/${teamId}/requests/${ben.userId}`, { action: 'confirm' }, anna.apiKey), 'Anna confirms Ben');
  const sales = profileIds('sales');
  for (const pid of sales) {
    must(await api(asUrl, 'PUT', `/api/groups/${teamId}/profile-config/${encodeURIComponent(pid)}`,
      { grantors: [anna.userId], approvers: [ben.userId], approvals: 1, caps: { value_max: { value: 100, kind: 'approval' } } }, anna.apiKey), `team rule ${pid}`);
  }
  const delegation = profileIds('delegation').pop()!;
  must(await api(asUrl, 'PUT', `/api/groups/${teamId}/profile-config/${encodeURIComponent(delegation)}`, { grantors: [anna.userId], approvers: [] }, anna.apiKey), `Setup in the team (${delegation})`);
  log(`team ${teamId}: Sales above 100 EUR → Ben; ${delegation.split('/').pop()} enabled`);

  // 5. The helper wrappers, the people's folders, their gateways on the previous version.
  const person = (p: typeof anna, i: number, password: string): WalkPerson => {
    const home = join(work, `home-${p.name.toLowerCase()}`);
    const dataDir = join(work, `data-${p.name.toLowerCase()}`);
    for (const d of [home, dataDir]) { rmSync(d, { recursive: true, force: true }); mkdirSync(d, { recursive: true }); }
    chmodSync(dataDir, 0o755); // a folder made by hand: the update makes it the person's alone (step 4)
    const windowLog = join(work, `window-texts-${p.name.toLowerCase()}.log`);
    writeFileSync(windowLog, '');
    const helperApp = wrapDebugHelper(debugHelper, join(work, `helper-${p.name.toLowerCase()}`), windowLog);
    return { ...p, password, dataDir, home, cp: GW_PORT + 2 * i, mcp: GW_PORT + 2 * i + 1, browserDir: join(work, `browser-${p.name.toLowerCase()}`), windowLog, helperApp };
  };
  const people = { anna: person(anna, 0, 'anna-walk-password-1'), ben: person(ben, 1, 'ben-walk-password-1') };
  const releaseHome = join(work, 'home-release-helper');
  const releaseData = join(work, 'data-release-helper');
  for (const d of [releaseHome, releaseData]) { rmSync(d, { recursive: true, force: true }); mkdirSync(d, { recursive: true, mode: 0o700 }); }
  const state: WalkState = {
    work, prefix, previousVersion: PREVIOUS, previousTgz, candidateVersion, candidateTgz, asUrl, dbUrl: pm.asDatabaseUrl() ?? '', mailDir, teamId, teamName,
    profiles: { sales, delegation },
    oldMandate: { authorizationId: '', title: 'Quotes (a colleague approves above 100 EUR)', intent: 'Write quotes for Muster GmbH customers from the ERP\'s items and prices. Above 100 EUR a colleague approves first.' },
    people,
    releaseHelper: { cp: GW_PORT + 4, mcp: GW_PORT + 5, dataDir: releaseData, home: releaseHome },
  };
  const stateFile = join(work, 'state.json');
  const save = () => writeFileSync(stateFile, JSON.stringify(state, null, 2), { mode: 0o600 });
  save();
  process.env[STATE_ENV] = stateFile;

  const stopAll = async () => {
    for (const p of Object.values(people)) await cli(state, p, ['stop'], {}, 60_000).catch(() => undefined);
    await cli(state, state.releaseHelper, ['stop'], {}, 60_000).catch(() => undefined);
    // Anything left that runs from this walk's folder (connectors the gateways started, a helper), and nothing else.
    const ps = execFileSync('ps', ['-axo', 'pid=,command='], { encoding: 'utf8' });
    for (const line of ps.split('\n')) {
      const m = /^\s*(\d+)\s+(.*)$/.exec(line);
      if (m && m[2].includes(`${work}/`) && Number(m[1]) !== process.pid) { try { process.kill(Number(m[1])); } catch { /* gone */ } }
    }
  };
  try {
    for (const p of Object.values(people)) {
      const out = await cli(state, p, ['start', '--detach']);
      await until(`${p.name}'s gateway ${PREVIOUS} answers`, async () => (await health(p.cp))?.version === PREVIOUS || undefined, 90_000);
      log(`${p.name}'s gateway ${installedVersion(state)} on ${p.cp}: ${out.trim().split('\n').pop()}`);
    }

    // 6. Anna before device keys: account key, the ERP on one customer, the old mandate.
    const gw = `http://localhost:${people.anna.cp}`;
    must(await api(gw, 'POST', '/auth/login', {}, anna.apiKey), 'Anna signs her gateway in with the account key');
    const companyFile = join(people.anna.home, 'company.json');
    writeFileSync(companyFile, JSON.stringify({ ...COMPANY, name: 'Muster Maschinenteile GmbH' }, null, 2));
    must(await api(gw, 'PUT', '/vault/credentials/erp', { mode: 'live', liveAdapter: 'local', companyFile }, anna.apiKey), 'ERP settings');
    must(await api(gw, 'POST', '/mcp/integrations/erp/activate', undefined, anna.apiKey), 'ERP on');
    await until('the ERP connector runs', async () => {
      const r = await api(gw, 'GET', '/mcp/integrations', undefined, anna.apiKey);
      return (r.json?.integrations as Array<{ id: string; running?: boolean }> | undefined)?.find((x) => x.id === 'erp')?.running || undefined;
    }, 300_000, 1_000);
    const integ = join(people.anna.dataDir, 'integrations');
    const tree = existsSync(join(integ, 'current-tree.json')) ? (JSON.parse(readFileSync(join(integ, 'current-tree.json'), 'utf8')) as { name: string }).name : null;
    const erpBin = tree ? join(integ, 'trees', tree, 'node_modules', '.bin', 'erp-mcp') : join(integ, 'node_modules', '.bin', 'erp-mcp');
    const customers = join(people.anna.home, 'customers.json');
    writeFileSync(customers, JSON.stringify([{ id: 'cust-bergbauer', name: 'Bergbauer Landtechnik GmbH', address_lines: ['Hauptplatz 7', '4020 Linz'], country: 'AT', uid: 'ATU87654321', email: 'einkauf@bergbauer-landtechnik.example' }], null, 2));
    execFileSync(erpBin, ['customers', 'import', customers], {
      env: { PATH: process.env.PATH, HOME: people.anna.home, HAP_DATA_DIR: people.anna.dataDir, ERP_MODE: 'live', ERP_LIVE_ADAPTER: 'local', ERP_LIVE_COMPANY_FILE: companyFile }, stdio: 'pipe',
    });
    const given = must(await api(gw, 'POST', '/api/mandate/sign', {
      profile: 'sales', team: teamId, mode: 'automatic', ttlSeconds: 30 * 86_400, title: state.oldMandate.title, intent: state.oldMandate.intent,
      limits: { read_access: 'unlimited', value_max: 500, quote_daily_max: 10, discount_max: 0, order_value_daily_max: 0, send_daily_max: 0, order_daily_max: 0, setup_daily_max: 0 },
      scope: { currency: 'EUR' },
    }, anna.apiKey), 'the old mandate through the account key');
    state.oldMandate.authorizationId = given.authorizationId;
    save();
    log(`Anna seeded on ${PREVIOUS}: ERP, old mandate ${given.authorizationId}`);
  } catch (e) {
    await stopAll().catch(() => undefined);
    clearInterval(mailTimer); await sink.close(); await pm.killAll();
    throw e;
  }

  return async () => {
    await stopAll().catch((e) => console.error(`[WALK] stop: ${String(e)}`));
    clearInterval(mailTimer);
    await sink.close();
    await pm.killAll();
    if (process.env.HAP_E2E_WALK_KEEP === '1' || process.env.HAP_E2E_WALK_WORK) console.error(`[WALK] kept ${work}`);
    else rmSync(work, { recursive: true, force: true });
  };
}

/**
 * The owner's release walkthrough (temp/touchid-0.59/OWNER.md, Parts 0–5, steps 1–11), as a test. Runs before every gateway
 * release and on demand in CI (walkthrough.yml). The owner's decision (2026-12-30): "I don't want to test manually what can be
 * tested automatically." What is left for a person is listed at the end of README "The release walkthrough".
 *
 * Real: the RELEASED previous gateway from npm, installed with `npm install -g`; the candidate tarball built like publish-npm.yml;
 * the update as a person makes it (`npm install -g <tarball>`, `suveren-gateway restart`); each gateway started by the installed
 * CLI (bundle/server.js, the shipped node flags); the Authority Server with its SMTP transport; the emails as delivered; the
 * gateway page in Chromium; `suveren-gateway open` run for real; the AI as an MCP client; the ERP connector the gateway installs
 * from npm; Anna's and Ben's device chains, member list and identity codes.
 *
 * Seams, said plainly:
 *   - the finger: the unlock helper's DEBUG build (software keys) behind a wrapper that logs each window's text
 *     (02-release-helper.spec.ts runs the RELEASE helper up to the finger);
 *   - Anna's second device: written into her chain with her master code (as tools/second-device.mjs and the team specs);
 *   - the mail app: the code is read from the delivered email;
 *   - the browser launch of `suveren-gateway open`: only `osascript` is a stand-in on PATH; it hands exactly the address it
 *     was given to the person's Chromium;
 *   - Anna before device keys: seeded through her account key (as e2e/phone/give-again-before-device-keys.spec.ts);
 *   - a private window: a fresh browser that keeps nothing.
 *
 * The tests run in order on one walk. A failed one does not stop the next: each reads the walk's state from disk, so one
 * finding does not hide the rest.
 */
import { test, expect, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import pg from 'pg';
import { buildEntry, entryHash, rootKeyFromRecoveryCode, signEntry, verifyChain, type ChainEntry } from '@humanagencyp/hap-core/device-keys';
import { assertion, newPhone } from '../../src/helpers/phone-passkey';
import { waitForPanelStill } from '../../src/helpers/gateway-ui';
import { todayVienna } from '../../src/helpers/erp-local-stack';
import { PROFILES_DIR } from '../../src/helpers/gateway-stack';
import {
  TOUCH_UNLOCK, assertSignedIsShown, browserOf, cli, codeFromMail, go, health, helperOps, installedVersion, mailAfter, mailCount,
  openUnlocked, pageText, privateWindow, readSignPage, unlockWithPassword, until, urlOf, walkState, windowTexts, withAi,
  type WalkPerson, type WalkState,
} from '../../src/helpers/walkthrough';

const unavailable = process.env.HAP_E2E_WALK_UNAVAILABLE;
test.skip(!!unavailable, `walkthrough: ${unavailable}`);

const digits = (s: string | null | undefined): string => (s ?? '').replace(/\D/g, '');
const masterFile = (s: WalkState) => join(s.work, 'anna-master-code');
const profileJson = (id: string) => {
  const index = JSON.parse(readFileSync(join(PROFILES_DIR, 'index.json'), 'utf8')) as { profiles: Record<string, string> };
  return JSON.parse(readFileSync(join(PROFILES_DIR, index.profiles[id]), 'utf8'));
};
const newest = (ids: string[]) => ids[ids.length - 1];

async function shot(page: Page, name: string): Promise<void> {
  const info = test.info();
  const path = info.outputPath(`${name}.png`);
  await page.screenshot({ path, fullPage: true });
  await info.attach(name, { path, contentType: 'image/png' });
}

/** Connect this computer to the account: the Authority Server's page in the tab the gateway opened, the code from the email. */
async function connectByEmailCode(s: WalkState, p: WalkPerson, page: Page, click: () => Promise<void>): Promise<void> {
  const popP = page.context().waitForEvent('page');
  await click();
  const pop = await popP;
  await pop.waitForLoadState('domcontentloaded');
  await expect(pop.getByLabel('Email address')).toBeVisible({ timeout: 30_000 });
  await shot(pop, `${p.name}-as-connect`);
  const before = mailCount(s);
  await pop.getByLabel('Email address').fill(p.email);
  await pop.getByRole('button', { name: 'Send the link' }).click();
  await expect(pop.getByLabel('Code from the email')).toBeVisible({ timeout: 30_000 });
  const mail = await mailAfter(s, before, p.email, /connect a computer/i);
  await pop.getByLabel('Code from the email').fill(codeFromMail(mail.html));
  await pop.getByRole('button', { name: 'Continue' }).click();
  await expect(pop.getByText('Connect this computer to your account?')).toBeVisible({ timeout: 30_000 });
  await shot(pop, `${p.name}-as-ask`);
  await pop.getByRole('button', { name: 'Connect', exact: true }).click();
  await pop.waitForURL((u) => u.hostname === '127.0.0.1' || u.hostname === 'localhost', { timeout: 30_000 }).catch(() => undefined);
  await pop.close().catch(() => undefined);
}

async function masterCodeAndOn(page: Page, p: WalkPerson): Promise<string> {
  await expect(page.getByRole('heading', { name: 'Your master code' })).toBeVisible({ timeout: 90_000 });
  await shot(page, `${p.name}-master-code`);
  const code = /(\bSV1(?:-[A-Z0-9]+){4,})/.exec(await page.locator('body').innerText())?.[1];
  expect(code, 'the master code is shown').toBeTruthy();
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Continue', exact: true }).click();
  await expect(page.getByText(/Connected as .* You are signed in\./)).toBeVisible({ timeout: 60_000 });
  await page.getByRole('button', { name: /^Continue|^Go on|^Open/ }).first().click();
  await expect(page.locator('.page-title').first()).toBeVisible({ timeout: 30_000 });
  return code!;
}

// ═══ Part 0: on the released previous version ═══════════════════════════════════════════════════════════════════════════

test('step 1–2 (previous version): Anna moves to device keys — account key, unlock password, Connect by the email code, master code', async () => {
  const s = walkState();
  const anna = s.people.anna;
  expect((await health(anna.cp))?.version, 'Anna runs the released previous version').toBe(s.previousVersion);
  const { ctx, page } = await browserOf(anna);
  try {
    await page.goto(urlOf(anna));
    await expect(page.locator('input[type=password]').first()).toBeVisible({ timeout: 30_000 });
    await expect(page.getByText(`v${s.previousVersion}`).first(), 'the page shows the previous version').toBeVisible();
    await shot(page, 'p0-anna-01-sign-in');
    await page.locator('input[type=password]').first().fill(anna.apiKey);
    await page.getByRole('button', { name: 'Sign In', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Set an unlock password' })).toBeVisible({ timeout: 30_000 });
    await page.getByLabel('Password', { exact: true }).fill(anna.password);
    await page.getByLabel('Password again').fill(anna.password);
    await page.getByRole('button', { name: 'Set password' }).click();
    await expect(page.getByRole('heading', { name: 'Connect this computer to your Suveren account' })).toBeVisible({ timeout: 90_000 });
    expect(windowTexts(anna), 'the touch window names the device set-up').toContainEqual(expect.stringMatching(/^set up the device ".+" with its own key$/));
    await shot(page, 'p0-anna-02-connect');
    await connectByEmailCode(s, anna, page, () => page.getByRole('button', { name: 'Connect', exact: true }).click());
    const code = await masterCodeAndOn(page, anna);
    writeFileSync(masterFile(s), code, { mode: 0o600 });
    await shot(page, 'p0-anna-03-dashboard');
  } finally { await ctx.close(); }
});

test('step 2 (previous version): Ben connects by the email code and sets his unlock password', async () => {
  const s = walkState();
  const ben = s.people.ben;
  const { ctx, page } = await browserOf(ben);
  try {
    const claim = readFileSync(join(ben.dataDir, 'first-start-claim'), 'utf8').trim();
    await page.goto(`${urlOf(ben)}/login#claim=${claim}`);
    await expect(page.getByRole('heading', { name: 'Connect to your Suveren account' })).toBeVisible({ timeout: 30_000 });
    await shot(page, 'p0-ben-01-start');
    await connectByEmailCode(s, ben, page, () => page.getByRole('button', { name: 'Connect', exact: true }).click());
    await expect(page.getByRole('heading', { name: 'Set an unlock password' })).toBeVisible({ timeout: 60_000 });
    await page.getByLabel('Password', { exact: true }).fill(ben.password);
    await page.getByLabel('Password again').fill(ben.password);
    await page.getByRole('button', { name: 'Set password' }).click();
    await masterCodeAndOn(page, ben);
    expect(windowTexts(ben)).toContainEqual(expect.stringMatching(/^set up the device ".+" with its own key$/));
    await shot(page, 'p0-ben-02-dashboard');
  } finally { await ctx.close(); }
});

test('step 3 (previous version): second device, the signed member list, identity codes compared on both sides', async () => {
  const s = walkState();
  const { anna, ben } = s.people;
  // Anna's second device (the seam): admitted to her chain by an `add` her master code's root signs.
  const db = new pg.Client({ connectionString: s.dbUrl });
  await db.connect();
  try {
    const root = await rootKeyFromRecoveryCode(readFileSync(masterFile(s), 'utf8').trim());
    const entries = (await db.query('select entry from device_chain_entries where user_id = $1 order by seq', [anna.userId])).rows.map((x: { entry: ChainEntry }) => x.entry);
    const st = await verifyChain({ expectedRootDid: root.did, entries });
    const phone = await newPhone('https://approve.walk.invalid', "Anna's second device (test)");
    const e = buildEntry({ root_did: root.did, seq: st.head.seq + 1, prev: st.head.hash, op: 'add', created_at: Math.floor(Date.now() / 1000), signer: 'root', device: phone.record });
    const h = await entryHash(e);
    e.sigs = [await signEntry(e, 'root', root.privateSeed), await signEntry(e, phone.record.key_id, phone.seed)];
    e.checks = [{ by: phone.record.key_id, check: await assertion(phone, h) }];
    await verifyChain({ expectedRootDid: root.did, entries: [...entries, e] });
    const d = e.device!;
    await db.query('insert into device_chain_entries (user_id, seq, entry_hash, entry, stored_at) values ($1, $2, $3, $4::jsonb, $5)', [anna.userId, e.seq, h, JSON.stringify(e), Math.floor(Date.now() / 1000)]);
    await db.query('insert into devices (key_id, user_id, sign_pub, read_pub, kind, label, "check", added_seq, removed_seq) values ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, null)',
      [d.key_id, anna.userId, d.sign_pub, d.read_pub, d.kind, d.label, d.check ? JSON.stringify(d.check) : null, e.seq]);
  } finally { await db.end(); }

  const A = await browserOf(anna);
  const B = await browserOf(ben);
  try {
    await openUnlocked(A.page, anna);
    await openUnlocked(B.page, ben);
    await go(A.page, '/team');
    await expect(A.page.getByTestId('list-start')).toBeVisible({ timeout: 30_000 });
    await A.page.getByTestId('list-start-sign').click();
    await expect(A.page.getByTestId('list-start-result')).toBeVisible({ timeout: 60_000 });
    expect(windowTexts(anna)).toContain('start the member list of your team');
    await shot(A.page, 'p0-team-01-anna-list-started');

    await go(B.page, '/team');
    const member = B.page.getByTestId('list-member');
    await until('Ben sees "Compare identity codes with Anna"', async () => {
      if (await member.isVisible()) return true;
      await go(B.page, '/'); await B.page.waitForTimeout(500); await go(B.page, '/team'); await B.page.waitForTimeout(3_000);
      return member.isVisible();
    }, 90_000, 500);
    const bensCode = digits(await member.getByTestId('join-code-own').first().textContent());
    await expect(A.page.getByTestId('list-existing-title')).toBeVisible({ timeout: 60_000 });
    await A.page.getByTestId('join-existing').filter({ hasText: 'Ben' }).getByTestId('join-open').click();
    const row = A.page.getByTestId('join-compare').filter({ hasText: 'Ben' });
    const annasCode = digits(await row.getByTestId('join-code-own').first().textContent());
    expect(annasCode.length, 'Anna\'s identity code').toBeGreaterThanOrEqual(6);
    expect(bensCode.length, 'Ben\'s identity code').toBeGreaterThanOrEqual(6);

    // Ben types Anna's code, trusts her with a touch.
    await member.getByTestId('join-typed').fill(annasCode);
    await member.getByTestId('join-check').click();
    await expect(member.getByTestId('join-matched')).toBeVisible({ timeout: 30_000 });
    await member.getByTestId('join-sign').click();
    await expect(member.getByTestId('join-result')).toBeVisible({ timeout: 60_000 });
    expect(windowTexts(ben)).toContain("confirm your team's admin");
    await shot(B.page, 'p0-team-02-ben-trusts-anna');

    // Anna types Ben's code, adds him with a touch.
    await row.getByTestId('join-typed').fill(bensCode);
    await row.getByTestId('join-check').click();
    await expect(row.getByTestId('join-matched')).toBeVisible({ timeout: 30_000 });
    await expect(row.getByTestId('join-sign')).toBeEnabled({ timeout: 30_000 });
    await row.getByTestId('join-sign').click();
    await expect(A.page.getByTestId('join-result').first()).toBeVisible({ timeout: 60_000 });
    expect(windowTexts(anna)).toContainEqual(expect.stringMatching(/^add "Ben" to your team \(code .+\)$/));
    await shot(A.page, 'p0-team-03-anna-adds-ben');

    // The old mandate on the previous version (the dead end the update fixes): no way to give it from this page.
    await go(A.page, '/mandates');
    await A.page.waitForTimeout(3_000);
    await shot(A.page, 'p0-mandates-old-on-previous');
    expect(await pageText(A.page)).toContain(s.oldMandate.title);
  } finally { await A.ctx.close(); await B.ctx.close(); }
});

// ═══ Part 1: the update ══════════════════════════════════════════════════════════════════════════════════════════════════

test('step 4: the update as a person makes it — npm install -g <candidate>, suveren-gateway restart; folder 700, loopback only', async () => {
  const s = walkState();
  execFileSync('npm', ['install', '-g', '--prefix', s.prefix, '--no-audit', '--no-fund', s.candidateTgz], { stdio: 'pipe', timeout: 600_000 });
  expect(installedVersion(s), 'npm installed the candidate over the previous version').toBe(s.candidateVersion);
  for (const p of Object.values(s.people)) {
    const out = await cli(s, p, ['restart']);
    test.info().annotations.push({ type: `restart ${p.name}`, description: out.trim() });
    await until(`${p.name}'s gateway ${s.candidateVersion} answers`, async () => (await health(p.cp))?.version === s.candidateVersion || undefined, 120_000);
    expect(out, `${p.name}: the restart says it made the data folder the person's alone`).toContain('it is now yours alone (700)');
    expect((statSync(p.dataDir).mode & 0o777).toString(8), `${p.name}'s data folder`).toBe('700');
    const lsof = execFileSync('lsof', ['-nP', `-iTCP:${p.cp}`, '-sTCP:LISTEN'], { encoding: 'utf8' });
    expect(lsof, 'listens on 127.0.0.1').toContain(`127.0.0.1:${p.cp}`);
    expect(lsof, 'and on ::1').toContain(`[::1]:${p.cp}`);
    expect(lsof, 'never on every address').not.toMatch(new RegExp(`\\*:${p.cp}\\b`));
    expect((await health(p.cp))?.vaultUnlocked, 'locked after the restart').toBe(false);
  }
});

// ═══ Part 2: the first sign-in after the update ══════════════════════════════════════════════════════════════════════════

test('step 5: a browser the gateway does not know sees the password only; the password makes it known', async () => {
  const s = walkState();
  const anna = s.people.anna;
  const w = await privateWindow();
  try {
    const page = w.page;
    await page.goto(urlOf(anna));
    await expect(page.locator('#unlock-password')).toBeVisible({ timeout: 30_000 });
    // The restart's sentence, not the Logout's ("The gateway is locked."); before and after the text round of gateway #447.
    await expect(page.getByText(/restarted, so (the gateway|it) is locked\. Your AI cannot work until you unlock it\./)).toBeVisible();
    await page.waitForTimeout(1_500);
    await expect(page.getByRole('button', { name: TOUCH_UNLOCK }), 'no Touch ID for an unknown browser').toHaveCount(0);
    await shot(page, 'p2-05a-unknown-browser');
    await unlockWithPassword(page, anna);
    await expect(page.getByText(`v${s.candidateVersion}`).first(), 'the page shows the candidate').toBeVisible();
    await page.getByRole('button', { name: 'Logout' }).click();
    await expect(page.getByRole('button', { name: TOUCH_UNLOCK }), 'after the password: Touch ID is offered').toBeVisible({ timeout: 30_000 });
    await page.reload();
    await expect(page.getByRole('button', { name: TOUCH_UNLOCK }), 'also after a reload').toBeVisible({ timeout: 30_000 });
    await shot(page, 'p2-05b-known-after-password');
  } finally { await w.close(); }
});

test('step 6: the opener — the REAL `suveren-gateway open`, only osascript stood in, hands its address to the browser; one touch', async () => {
  const s = walkState();
  const anna = s.people.anna;
  const { ctx, page } = await browserOf(anna);
  try {
    await page.goto(urlOf(anna));
    await expect(page.locator('#unlock-password')).toBeVisible({ timeout: 30_000 });
    await page.waitForTimeout(1_500);
    await expect(page.getByRole('button', { name: TOUCH_UNLOCK }), 'Anna\'s own browser is not known yet after the update').toHaveCount(0);

    // The last OS call only: an `osascript` first on PATH that keeps what it is given instead of handing it to the default browser.
    const shim = join(s.work, 'osascript-shim'); mkdirSync(shim, { recursive: true });
    const got = join(shim, 'stdin.txt'); const argv = join(shim, 'argv.txt');
    writeFileSync(join(shim, 'osascript'), `#!/bin/sh\nprintf '%s' "$*" > ${JSON.stringify(argv)}\ncat > ${JSON.stringify(got)}\n`, { mode: 0o755 });
    // and an `open` that fails loudly: the fallback to the real /usr/bin/open must never open a tab in the developer's browser.
    writeFileSync(join(shim, 'open'), `#!/bin/sh\necho "open was called: $*" >> ${JSON.stringify(join(shim, 'open-called.txt'))}\nexit 1\n`, { mode: 0o755 });
    writeFileSync(got, ''); writeFileSync(argv, '');
    const out = await cli(s, anna, ['open'], { PATH: `${shim}:${join(s.prefix, 'bin')}:${process.env.PATH}` });
    expect(out).toContain(`Opening http://localhost:${anna.cp}`);
    const script = await until('`open` hands the address to osascript', async () => readFileSync(got, 'utf8').trim() || undefined, 20_000);
    expect(readFileSync(argv, 'utf8'), 'nothing but "-" on the command line: the opener never goes on argv').toBe('-');
    expect(existsSync(join(shim, 'open-called.txt')), 'the fallback `open` was not used').toBe(false);
    const m = /^open location ("[^\n]*")$/.exec(script);
    expect(m, `osascript gets one "open location": ${script.replace(/#open=\S+/, '#open=…')}`).toBeTruthy();
    const address = JSON.parse(m![1]) as string;
    expect(address).toMatch(new RegExp(`^http://localhost:${anna.cp}/#open=[A-Za-z0-9_-]{16,64}$`));

    const before = helperOps(anna).length;
    await page.goto(address);
    await expect(page.getByRole('button', { name: TOUCH_UNLOCK }), 'the address from `open` offers Touch ID').toBeVisible({ timeout: 30_000 });
    await shot(page, 'p2-06a-from-open');
    await page.getByRole('button', { name: TOUCH_UNLOCK }).click();
    await expect(page.locator('.page-title').first(), 'one touch opens the page').toBeVisible({ timeout: 60_000 });
    expect(helperOps(anna).slice(before), 'the touch is the helper\'s unwrap').toContain('unwrap');
    await page.getByRole('button', { name: 'Logout' }).click();
    await page.reload();
    await expect(page.getByRole('button', { name: TOUCH_UNLOCK }), 'this browser is known now').toBeVisible({ timeout: 30_000 });
    await shot(page, 'p2-06b-known');
  } finally { await ctx.close(); }
});

test('step 7: Ben types his password once in his browser and unlocks', async () => {
  const s = walkState();
  const ben = s.people.ben;
  const { ctx, page } = await browserOf(ben);
  try {
    await page.goto(urlOf(ben));
    await expect(page.locator('#unlock-password')).toBeVisible({ timeout: 30_000 });
    await page.waitForTimeout(1_500);
    await expect(page.getByRole('button', { name: TOUCH_UNLOCK })).toHaveCount(0);
    await unlockWithPassword(page, ben);
    await shot(page, 'p2-07-ben-unlocked');
  } finally { await ctx.close(); }
});

// ═══ Part 3: the old mandate ═════════════════════════════════════════════════════════════════════════════════════════════

test('step 8: Give again keeps the old limits, title and duration; Automatic, one touch; what was signed is what applies', async () => {
  const s = walkState();
  const anna = s.people.anna;
  const { ctx, page } = await browserOf(anna);
  try {
    await openUnlocked(page, anna);
    await go(page, '/mandates');
    // By its state, not its sentence: on hold because no device of hers signed it.
    const held = page.locator('[data-testid="held-card"][data-reason="touch_missing"]');
    await expect(held, 'the one old mandate is on hold').toHaveCount(1, { timeout: 30_000 });
    await expect(held).toBeVisible();
    await expect(held.getByTestId('held-reason')).not.toBeEmpty();
    await shot(page, 'p3-08a-on-hold');
    await held.getByTestId('held-give-again').click();
    const carried = { value_max: '500', discount_max: '0', order_value_daily_max: '0', quote_daily_max: '10', send_daily_max: '0', order_daily_max: '0' };
    for (const [k, v] of Object.entries(carried)) await expect(page.locator(`#bounds-field-${k}`), `Give again carries ${k}`).toHaveValue(v, { timeout: 30_000 });
    await expect(page.getByText(/Every EUR above 100 goes to Ben/)).toBeVisible();
    await shot(page, 'p3-08b-prefilled');
    await page.getByRole('button', { name: /^Next/ }).click();
    await expect(page.locator('textarea').first(), 'the old text is kept').toHaveValue(s.oldMandate.intent, { timeout: 30_000 });
    await page.getByRole('button', { name: 'Continue to Review' }).click();
    await expect(page.getByRole('heading', { name: 'Review & Commit' })).toBeVisible({ timeout: 30_000 });
    await expect(page.getByPlaceholder(/^e\.g\./), 'the old title').toHaveValue(s.oldMandate.title);
    await expect(page.getByText('Longest possible: 30 days.')).toBeVisible();
    await expect(page.getByText(/^30 days \(until /)).toBeVisible();
    const reviewBtn = page.getByRole('button', { name: /^Review Each Action/ });
    expect(await reviewBtn.evaluate((b) => getComputedStyle(b).borderTopWidth), '"Review Each Action" is preselected (given without a touch)').toBe('2px');
    await page.getByRole('button', { name: /^Automatic/ }).click();
    await expect(page.getByTestId('give-touch-note')).toHaveText(/Your device asks for your touch\. It names only the area \(Sales\)\./);
    const shown = await readSignPage(page, 'automatic');
    // What the page says happens above the cap, for the check after step 9 (who really approved).
    // The note directly under the give button (the element right after the button's card), and every text on the page that
    // would say the owner approves above the cap too.
    const note = page.locator('div.av3-card:has([data-testid="give-touch"]) + div');
    const noteText = (await note.count()) === 1 && (await note.isVisible()) ? (await note.innerText()).trim() : null;
    const wrong = (await pageText(page)).match(/[^.\n]*(?:you and|regardless of your mode)[^.\n]*/g) ?? [];
    writeFileSync(join(s.work, 'step8-over-cap.json'), JSON.stringify({ mode: 'automatic', noteText, wrong, approversRow: /Up to €100 your AI acts alone\. Above €100, 1 of these people must approve first: Ben/.test(await pageText(page)) }));
    await shot(page, 'p3-08c-review-chosen');
    // The give button names the duration that will be signed (suveren-gateway #435).
    const give = page.getByTestId('give-touch-button');
    await expect(give, 'the give button names the 30 days that are signed').toHaveText('Give for 30 days with Touch ID');
    await give.click();
    await expect(page.getByText('Signed', { exact: true })).toBeVisible({ timeout: 90_000 });
    expect(windowTexts(anna)).toContain('grant the mandate for "Sales"');
    await page.getByRole('button', { name: 'Close' }).click();
    await go(page, '/mandates');
    await expect(page.getByText(/Revoked \(1\)/)).toBeVisible({ timeout: 30_000 });
    await shot(page, 'p3-08d-mandates-after');
    const ai = await withAi(anna, async (call) => until('the AI sees Sales active', async () => {
      const r = await call('list-authorizations', { domain: 'sales' });
      return /min remaining/.test(r.text) ? r.text : undefined;
    }, 60_000, 2_000));
    test.info().annotations.push({ type: 'AI: sales', description: ai.slice(0, 1500) });
    assertSignedIsShown(shown, ai, profileJson(newest(s.profiles.sales)), 'Give again');
  } finally { await ctx.close(); }
});

// ═══ Part 4: Ben approves ════════════════════════════════════════════════════════════════════════════════════════════════

test('step 9: a 150 EUR quote — Ben approves above the team cap with a touch; the quote runs; Anna\'s Tickets show it', async () => {
  const s = walkState();
  const { anna, ben } = s.people;
  const asked = await withAi(anna, (call) => call('erp__create_quote', {
    customer_id: 'cust-bergbauer', number: 'Q-T-1', document_date: todayVienna(), currency: 'EUR', value: 150, discount_pct: 0,
    lines: [{ description: 'Keilriemen SPB 2000', qty: 4, unit_price: 37.5, vat_rate: 20 }],
  }));
  expect(asked.text, 'the AI is told a colleague approves').toContain('Action exceeds team cap. Approval required from 1 reviewer(s).');
  const proposalId = /Proposal ID: (\S+?)\./.exec(asked.text)?.[1];
  expect(proposalId, asked.text).toBeTruthy();

  const B = await browserOf(ben);
  try {
    await openUnlocked(B.page, ben);
    const card = B.page.locator(`[data-testid="approval-card"][data-proposal-id="${proposalId}"]`).filter({ visible: true });
    const approve = card.getByRole('button', { name: 'Approve with Touch ID' });
    await expect(approve, 'the card opens by itself on Ben\'s page').toBeVisible({ timeout: 90_000 });
    await waitForPanelStill(B.page);
    const t = (await card.innerText()).replace(/\s+/g, ' ');
    for (const want of ['Quote of 150.00 EUR net', 'Needs 1 approval from: Ben', '(you)', 'Above the team limit: Max value per quote or order 150 (limit 100)', 'Requested by Anna', 'Keilriemen SPB 2000', 'No request linked.', 'Not available on this computer.']) {
      expect.soft(t, `Ben's card says "${want}"`).toContain(want);
    }
    // The AI's own values never stand in the headline: below it, on a line that says whose they are (gateway #456).
    expect.soft(t, 'the AI\'s words, labelled, below the headline').toMatch(/Quote of 150\.00 EUR net to … — 0 % discount WRITTEN BY THE AI ?: ?Q-T-1 · cust-bergbauer/i);
    await shot(B.page, 'p4-09a-ben-card');
    await approve.click();
    let stamp = '';
    await expect(async () => {
      stamp = ((await B.page.getByTestId('decision-stamp').textContent({ timeout: 1_000 }).catch(() => '')) ?? '')
        + ((await B.page.getByTestId('decision-waiting').textContent({ timeout: 1_000 }).catch(() => '')) ?? '');
      expect(stamp).toContain('Approved');
    }, 'Ben\'s card says Approved').toPass({ timeout: 60_000 });
    test.info().annotations.push({ type: 'Ben\'s stamp', description: stamp });
    expect.soft(stamp, 'the stamp names Anna\'s gateway, never a ticket').toMatch(/Anna's gateway (got the ticket|runs it now|will run it once it gets the ticket)/);
    expect(windowTexts(ben)).toContain('approve one "quote" action in "Sales"');
    await shot(B.page, 'p4-09b-ben-approved');
  } finally { await B.ctx.close(); }

  const ran = await withAi(anna, (call) => until('the AI sees the quote executed', async () => {
    const r = await call('check-pending-commitments', { proposal_id: proposalId });
    return /was approved and executed/.test(r.text) ? r.text : undefined;
  }, 120_000, 3_000));
  expect(ran).toContain(`Proposal ${proposalId} was approved and executed.`);

  const A = await browserOf(anna);
  try {
    await openUnlocked(A.page, anna);
    await go(A.page, '/tickets');
    await expect(A.page.getByText('Approved').first()).toBeVisible({ timeout: 30_000 });
    await expect(A.page.getByText('Signature verified on this device').first()).toBeVisible({ timeout: 30_000 });
    expect(await pageText(A.page)).toMatch(/quote/i);
    await shot(A.page, 'p4-09c-anna-tickets');
  } finally { await A.ctx.close(); }
});

/**
 * Found by this walk (2026-12-30): with "Automatic" chosen in a team with a cap, the give page says "Over-cap actions will be
 * reviewed by you and Ben" (and "will require approval from you and Ben, regardless of your mode"). Signed is
 * review_above_cap: above the cap Ben alone approves, the owner never counts (Group roles rule 4), and step 9 shows exactly
 * that. Only under "Review Each Action" do both approve (rule 7). Fixed by suveren-gateway #436 with the owner's sentence (b),
 * 2026-12-31: "Above €100, <Ben> must approve each action before it runs." directly under the give button, nothing after it.
 */
test('step 8 (the over-cap sentence): under Automatic the give page names who really approves above the cap', async () => {
  const s = walkState();
  const seen = JSON.parse(readFileSync(join(s.work, 'step8-over-cap.json'), 'utf8')) as { mode: string; noteText: string | null; wrong: string[]; approversRow: boolean };
  test.info().annotations.push({ type: 'the note under the give button', description: String(seen.noteText) });
  expect(seen.mode).toBe('automatic');
  // The owner's sentence (b), 2026-12-31: under Automatic only Ben approves above the cap, the owner does not; nothing after it.
  // One statement per page (gateway AgentReviewPage showBottomNote, 2027-01-01): the Approvers row says it, and then no note
  // stands under the button as well.
  expect(seen.approversRow, 'the Approvers row: alone up to the cap, above it Ben').toBe(true);
  expect(seen.noteText, 'no second statement under the give button').toBeNull();
  expect(seen.wrong, 'under Automatic no text on the give page says "you and" or "regardless of your mode"').toEqual([]);
});

// ═══ Part 5: Setup for 1 year ════════════════════════════════════════════════════════════════════════════════════════════

async function setupSignPage(page: Page, s: WalkState, changeText: boolean): Promise<void> {
  await openUnlocked(page, s.people.anna);
  await go(page, '/mandates');
  await page.getByRole('button', { name: '+ New mandate' }).click();
  const card = page.locator('div').filter({ has: page.getByText('Your AI proposes mandates and its agent brief', { exact: false }) }).filter({ has: page.getByRole('button', { name: 'Give a mandate' }) }).last();
  await card.getByRole('button', { name: 'Give a mandate' }).click();
  await page.getByRole('button', { name: /^Next/ }).click();
  // The starter text is in the field from the start, as text to edit (owner decision 2026-12-30, gateway 25ce18a1; before: a
  // placeholder with a "Start from this text" button).
  const ta = page.getByRole('textbox', { name: 'Intent' });
  await expect(ta, 'the starter text is in the field from the start').not.toHaveValue('');
  const starter = await ta.inputValue();
  if (changeText) {
    await expect(page.getByRole('button', { name: 'Continue to Review' }), 'unchanged, Continue stays off').toBeDisabled();
    await expect(page.getByTestId('intent-starter-unchanged')).toHaveText('Change the text so it says what you want. It is signed as your words.');
    await shot(page, 'p5-10a-starter-text');
  }
  // Typed, not filled: the first key used to clear the whole starter text.
  await ta.click();
  await page.keyboard.press('Meta+ArrowDown');
  await page.keyboard.type(' Office work only.');
  await expect(ta, 'typing adds to the starter text').toHaveValue(`${starter} Office work only.`);
  await expect(page.getByTestId('intent-starter-unchanged')).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Continue to Review' })).toBeEnabled();
  await page.getByRole('button', { name: 'Continue to Review' }).click();
  await expect(page.getByRole('heading', { name: 'Review & Commit' })).toBeVisible({ timeout: 30_000 });
}

test('step 10–11: Setup from the example text; 400 days refused out loud; 1 year signed; the AI sees 1 year; what was signed is what applies', async () => {
  const s = walkState();
  // "1 year" needs a Setup profile that allows it: delegation@0.7 (hap-profiles #34). Older ones stop at 30 days.
  const [area, ver] = s.profiles.delegation.split('/').pop()!.split('@');
  const ttlMax = (JSON.parse(readFileSync(join(PROFILES_DIR, area, `${ver}.profile.json`), 'utf8')) as { ttl?: { max?: number } }).ttl?.max ?? 0;
  test.info().annotations.push({ type: 'Setup profile', description: `${s.profiles.delegation}: longest ${ttlMax / 86400} days` });
  const anna = s.people.anna;
  const { ctx, page } = await browserOf(anna);
  try {
    await setupSignPage(page, s, true);
    const year = page.getByRole('button', { name: '1 year', exact: true });
    if (ttlMax < 365 * 86400) {
      // The page is right for this profile: it names the profile's own maximum and offers no year.
      await expect(page.getByTestId('duration-longest')).toContainText(`${ttlMax / 86400} days`);
      await expect(year).toHaveCount(0);
      // Known red: this one line, at once. Everything above must pass, and nothing after it is hidden behind the marker.
      test.fail(true, `known red: ${s.profiles.delegation} allows ${ttlMax / 86400} days; 1 year comes with delegation@0.7 (hap-profiles #34, not merged). Run with profiles_ref=profile/delegation-0.7`);
      expect(ttlMax / 86400, 'Setup can be given for 1 year').toBeGreaterThanOrEqual(365);
    }
    await expect(page.getByTestId('duration-longest')).toHaveText('Longest possible: 1 year.');
    await expect(year).toBeVisible();
    const sign = page.getByTestId('give-touch-button');
    // The unit is two buttons, hours | days (suveren-gateway #435).
    await page.getByTestId('duration-unit-days').click();
    await expect(page.getByTestId('duration-unit-days')).toHaveAttribute('aria-pressed', 'true');
    await page.getByPlaceholder('Custom').fill('400');
    await expect(page.getByTestId('duration-too-long')).toHaveText('400 days is too long. This mandate can last at most 1 year. Choose 1 year or less.');
    await expect(sign, '400 days: nothing can be given').toBeDisabled();
    await shot(page, 'p5-11a-400-days');
    await year.click();
    await expect(page.getByText(/^365 days \(until /)).toBeVisible();
    await expect(sign).toBeEnabled();
    await expect(sign, 'the give button names the year that is signed').toHaveText('Give for 1 year with Touch ID');
    const shown = await readSignPage(page, 'review');
    expect(shown.days).toBe(365);
    await shot(page, 'p5-11b-1-year');
    await sign.click();
    await expect(page.getByText('Signed', { exact: true })).toBeVisible({ timeout: 90_000 });
    expect(windowTexts(anna)).toContain('grant the mandate for "Delegation"');
    await page.getByRole('button', { name: 'Close' }).click();
    await go(page, '/mandates');
    await expect(page.getByText('Setup').first()).toBeVisible({ timeout: 30_000 });
    await shot(page, 'p5-11c-mandates');
    const ai = await withAi(anna, async (call) => until('the AI sees Setup active', async () => {
      const r = await call('list-authorizations', { domain: 'delegation' });
      return /min remaining/.test(r.text) ? r.text : undefined;
    }, 60_000, 2_000));
    test.info().annotations.push({ type: 'AI: delegation', description: ai.slice(0, 1500) });
    const minutes = Number(/(\d+) min remaining/.exec(ai)![1]);
    expect(minutes, `the AI sees ${minutes} min (${(minutes / 1440).toFixed(1)} days)`).toBeGreaterThanOrEqual(525_500);
    assertSignedIsShown(shown, ai, profileJson(s.profiles.delegation), 'Setup');
  } finally { await ctx.close(); }
});

/**
 * The owner's live case (2026-12-30): 400 typed, "372 days is too long", 294 days signed. The Custom field was a number field:
 * the arrow keys, pressed to scroll while it had the focus, stepped it a day per press. Fixed by suveren-gateway #435 (a text field).
 */
test('step 11 (the 294-day cut): the arrow keys in the Custom field change no duration', async () => {
  const s = walkState();
  const { ctx, page } = await browserOf(s.people.anna);
  try {
    await setupSignPage(page, s, false);
    const custom = page.getByPlaceholder('Custom');
    await page.getByTestId('duration-unit-days').click();
    await custom.fill('400');
    await custom.focus();
    for (let i = 0; i < 28; i++) await page.keyboard.press('ArrowDown');
    const after = await custom.inputValue();
    test.info().annotations.push({ type: 'after 28 × ArrowDown', description: `the Custom field reads "${after}" (typed 400)` });
    expect(after, 'the arrow keys do not step the duration').toBe('400');
    await expect(page.getByTestId('duration-unit-days'), 'the arrow keys do not change the unit').toHaveAttribute('aria-pressed', 'true');
    // The refusal stays (its maximum depends on the profile: 1 year with delegation@0.7).
    await expect(page.getByTestId('duration-too-long')).toHaveText(/^400 days is too long\. This mandate can last at most .+\. Choose .+ or less\.$/);
  } finally { await ctx.close(); }
});

#!/usr/bin/env node
/**
 * Makes `npm run test:offline` work from a fresh clone of this repo.
 *
 * The offline suites read three public repositories from the folder that
 * holds this repo (the sibling layout in README.md): the specification
 * (vectors and ledger), the published profiles, and the gateway (the MUST map
 * cites its test files). Without them nine tests failed and the rest proved
 * less than they claimed.
 *
 * For each one: if it is already there, it is used as it is (never changed,
 * never updated). If it is missing, it is fetched at the commit pinned below,
 * shallow, into the sibling folder. A failed fetch leaves nothing behind and
 * stops the run with one message that names what to clone.
 *
 * HAP_E2E_OFFLINE_FETCH=0 turns fetching off: a missing sibling then stops the
 * run with that same message.
 *
 * The pins: the offline CI job runs this script on a runner with no siblings,
 * so it proves exactly what a fresh clone gets. When the MUST map starts citing
 * a newer spec ledger entry, profile or gateway test file, move the pin to a
 * commit that has it, in the same change.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, renameSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const E2E_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const WORKSPACE = resolve(E2E_ROOT, '..');

const SIBLINGS = [
  {
    name: 'hap-protocol',
    repo: 'https://github.com/humanagencyprotocol/hap-protocol.git',
    sha: 'a92dbd42ce2adaff5dc8c563f4cb3d5b3d4935be',
    // The spec checkout can also BE the parent folder (this repo checked out
    // inside it); the suites look in both places.
    present: () => existsSync(join(WORKSPACE, 'hap-protocol')) || existsSync(join(WORKSPACE, 'content')),
  },
  {
    name: 'hap-profiles',
    repo: 'https://github.com/humanagencyprotocol/hap-profiles.git',
    sha: 'c21095b4a0ec2e45df068e0f09e099c84e65b683',
    present: () => existsSync(join(WORKSPACE, 'hap-profiles')),
  },
  {
    name: 'suveren-gateway',
    repo: 'https://github.com/suverenai/suveren-gateway.git',
    sha: '6047eece1c0fe32ecd5d12fae8d98b732ece5c70',
    present: () => existsSync(join(WORKSPACE, 'suveren-gateway')),
  },
];

const fetchOn = process.env.HAP_E2E_OFFLINE_FETCH !== '0';
const missing = [];

for (const s of SIBLINGS) {
  if (s.present()) {
    console.log(`offline-siblings: using the existing ${s.name} checkout`);
    continue;
  }
  if (!fetchOn) { missing.push(s); continue; }

  const target = join(WORKSPACE, s.name);
  // Fetched into a temporary folder first and renamed when complete, so a
  // failed fetch never leaves a half-filled sibling that later counts as present.
  const partial = join(WORKSPACE, `.${s.name}.partial-${process.pid}`);
  console.log(`offline-siblings: fetching ${s.name} at ${s.sha.slice(0, 8)} into ${target}`);
  try {
    const git = (...args) => execFileSync('git', args, { stdio: ['ignore', 'ignore', 'inherit'] });
    git('init', '-q', partial);
    git('-C', partial, 'remote', 'add', 'origin', s.repo);
    git('-C', partial, 'fetch', '-q', '--depth', '1', 'origin', s.sha);
    git('-C', partial, 'checkout', '-q', '--detach', 'FETCH_HEAD');
    renameSync(partial, target);
  } catch (err) {
    console.error(`offline-siblings: fetching ${s.name} failed: ${err instanceof Error ? err.message : err}`);
    rmSync(partial, { recursive: true, force: true });
    missing.push(s);
  }
}

if (missing.length) {
  console.error(
    `\nThe offline suite needs ${missing.map((s) => s.name).join(', ')} next to this repo, in ${WORKSPACE}.\n` +
      'Clone them there, then run it again:\n' +
      missing.map((s) => `  git clone ${s.repo} ${join(WORKSPACE, s.name)}`).join('\n') +
      '\nThe commits this suite was last checked against are pinned in scripts/offline-siblings.mjs.\n',
  );
  process.exit(1);
}

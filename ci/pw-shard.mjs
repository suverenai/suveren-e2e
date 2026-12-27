#!/usr/bin/env node
// Run one shard of a Playwright config: this shard's spec files, chosen by measured time.
//
//   node ci/pw-shard.mjs <config> <command...>
//   e.g. E2E_SHARD=2/6 node ci/pw-shard.mjs playwright.phone.config.ts npx playwright test -c playwright.phone.config.ts
//
// E2E_SHARD unset or "1/1": runs ci/selected.sh <runner> <command...>, exactly as before sharding (the runner name comes
// from the config: playwright, simulation or phone).
// E2E_SHARD=<i>/<n>: asks Playwright itself for the config's spec files (`--list`, which runs no global setup, so the
// list is the runner's own: testMatch, testIgnore and projects applied), gives every file to exactly one of the n shards
// and runs <command> with this shard's files appended. A shard with no file runs nothing and says so.
//
// Why not `playwright test --shard`: it cuts the ordered list of tests into n equal COUNTS. The phone suite's 1-test
// files take minutes and its 33-test file seconds per test, and the WebKit project (mostly skipped) sorts after Chromium,
// so equal counts gave one shard most of the time.
//
// Every shard computes the same assignment: the same checkout, the same list, a fixed order. A file keeps all its tests
// and projects, so a file's serial describe blocks and beforeAll hooks stay together. Within a shard the files run in
// Playwright's own order (alphabetical), so zz-* files still run after the others of their shard.
//
// ci/shard-weights.json holds measured seconds per file (from a CI run's list reporter). It only balances the shards: a
// file missing from it gets 8 s per test, and is still run exactly once.
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const RUNNERS = {
  'playwright.config.ts': 'playwright',
  'playwright.simulation.config.ts': 'simulation',
  'playwright.phone.config.ts': 'phone',
};
const SECONDS_PER_UNKNOWN_TEST = 8;

const [config, ...command] = process.argv.slice(2);
if (!config || command.length === 0) {
  console.error('usage: node ci/pw-shard.mjs <config> <command...>');
  process.exit(2);
}
const runner = RUNNERS[config];
if (!runner) {
  console.error(`ci/pw-shard.mjs: unknown config ${config} (known: ${Object.keys(RUNNERS).join(', ')})`);
  process.exit(2);
}

function run(cmd, args) {
  const r = spawnSync(cmd, args, { stdio: 'inherit', cwd: REPO });
  if (r.error) throw r.error;
  process.exit(r.status ?? 1);
}

const shard = process.env.E2E_SHARD ?? '';
const m = /^(\d+)\/(\d+)$/.exec(shard);
if (shard && !m) {
  console.error(`ci/pw-shard.mjs: E2E_SHARD=${shard} is not <i>/<n>`);
  process.exit(2);
}
const [index, total] = m ? [Number(m[1]), Number(m[2])] : [1, 1];
if (index < 1 || index > total) {
  console.error(`ci/pw-shard.mjs: E2E_SHARD=${shard} is out of range`);
  process.exit(2);
}
if (total === 1) run(join(REPO, 'ci', 'selected.sh'), [runner, ...command]);
if (process.env.E2E_SELECTION) {
  console.error('ci/pw-shard.mjs: E2E_SELECTION and E2E_SHARD together are not supported; a selection runs on one shard');
  process.exit(2);
}

// The runner's own list. Each top-level suite of the JSON report is one spec file (all projects merged), its path
// relative to the config's rootDir (the testDir).
const listed = JSON.parse(
  execFileSync('npx', ['playwright', 'test', '-c', config, '--list', '--reporter=json'], {
    cwd: REPO,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'inherit'],
  }),
);
if (listed.errors?.length) {
  console.error('ci/pw-shard.mjs: Playwright could not list the specs:', JSON.stringify(listed.errors, null, 2));
  process.exit(1);
}
const countTests = (s) =>
  (s.specs ?? []).reduce((n, sp) => n + sp.tests.length, 0) + (s.suites ?? []).reduce((n, x) => n + countTests(x), 0);
const files = listed.suites.map((s) => {
  const abs = resolve(listed.config.rootDir, s.file);
  if (!existsSync(abs)) {
    console.error(`ci/pw-shard.mjs: listed file ${abs} does not exist`);
    process.exit(1);
  }
  return { path: relative(REPO, abs), abs, tests: countTests(s) };
});
if (new Set(files.map((f) => f.path)).size !== files.length) {
  console.error('ci/pw-shard.mjs: a file is listed twice');
  process.exit(1);
}

const weights = JSON.parse(readFileSync(join(REPO, 'ci', 'shard-weights.json'), 'utf8')).playwright ?? {};
for (const f of files) f.weight = weights[f.path] ?? f.tests * SECONDS_PER_UNKNOWN_TEST;

// Longest first, each to the least-loaded shard (lowest number on a tie). Ties between files by path: deterministic.
const load = Array(total).fill(0);
const mine = [];
for (const f of [...files].sort((a, b) => b.weight - a.weight || (a.path < b.path ? -1 : 1))) {
  let k = 0;
  for (let j = 1; j < total; j++) if (load[j] < load[k]) k = j;
  load[k] += f.weight;
  if (k === index - 1) mine.push(f);
}
mine.sort((a, b) => (a.path < b.path ? -1 : 1));

const tests = mine.reduce((n, f) => n + f.tests, 0);
console.log(
  `[shard ${index}/${total}] ${runner}: ${mine.length} of ${files.length} files, ${tests} of ` +
    `${files.reduce((n, f) => n + f.tests, 0)} listed tests, ~${Math.round(load[index - 1])} s ` +
    `(shards ~${load.map((x) => Math.round(x)).join('/')} s)`,
);
for (const f of mine) console.log(`  ${f.path} (${f.tests} tests, ~${Math.round(f.weight)} s)`);
if (mine.length === 0) {
  console.log(`[shard ${index}/${total}] ${runner}: no file in this shard, nothing runs`);
  process.exit(0);
}
// Playwright reads each argument as an unanchored regular expression over the file's absolute path, so a bare
// "touch-id.spec.ts" would also select "computer-touch-id.spec.ts". "/^<absolute path>$/" selects that one file.
const exactly = (abs) => `/^${abs.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')}$/`;
const [cmd, ...args] = command;
run(cmd, [...args, ...mine.map((f) => exactly(f.abs))]);

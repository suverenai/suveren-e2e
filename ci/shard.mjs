#!/usr/bin/env node
// Run this shard's part of one test runner.
//
//   node ci/shard.mjs <runner> <command...>      runner: vitest | playwright | simulation | phone
//   node ci/shard.mjs <runner> --check           exit 0 when this shard runs something of <runner>, 10 when not
//   e.g. E2E_SHARD=2/6 node ci/shard.mjs phone npx playwright test -c playwright.phone.config.ts
//
// E2E_SHARD unset or "1/1": runs ci/selected.sh <runner> <command...>, exactly as before sharding.
//
// E2E_SHARD=<i>/<n>, what runs where:
//   - vitest: the first E2E_VITEST_SHARDS shards (default: all n) run <command> --shard=<i>/<E2E_VITEST_SHARDS>.
//     Vitest's own split: files ordered by a hash of their path, cut into equal counts. Every file runs in exactly one
//     shard, and vitest decides which. A shard after those runs no vitest.
//   - each Playwright config (playwright, simulation, phone) runs WHOLE on ONE shard, exactly as unsharded. Their
//     specs build on each other's state, so splitting them changes what they test:
//       run 52166808437: production-paused.spec.ts failed in a shard without the specs before it (the dashboard it
//       checks needs earlier specs' mandates);
//       run 52181880137 (same refs as the green unsharded 52173389774): phone/team-approval-leaving.spec.ts:416 failed
//       when it ran without the phone specs before it (3 of 3 tries).
//   Configs go to shards longest first, each to the shard with the least estimated time; the estimate of a shard starts
//   with the time of the vitest files vitest will give it (same hash, same cut). ci/shard-weights.json holds measured
//   seconds; it only balances. Every shard computes the same plan from the same checkout, so no two shards run the same
//   config. The phone suite is planned only when SUVEREN_DEVICE_KEYS=on (it runs on that leg only); that leg has one
//   shard more, without vitest, which the phone suite (the longest unit) gets.
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const CONFIGS = {
  playwright: 'playwright.config.ts',
  simulation: 'playwright.simulation.config.ts',
  phone: 'playwright.phone.config.ts',
};
const WHOLE = new Set(['playwright', 'simulation', 'phone']);
const SECONDS_PER_UNKNOWN_TEST = 8;
const SECONDS_PER_UNKNOWN_VITEST_FILE = 15;

const [runner, ...command] = process.argv.slice(2);
if (!runner || command.length === 0 || !(runner === 'vitest' || runner in CONFIGS)) {
  console.error('usage: node ci/shard.mjs <vitest|playwright|simulation|phone> <command...>');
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
  console.error(`ci/shard.mjs: E2E_SHARD=${shard} is not <i>/<n>`);
  process.exit(2);
}
const [index, total] = m ? [Number(m[1]), Number(m[2])] : [1, 1];
if (index < 1 || index > total) {
  console.error(`ci/shard.mjs: E2E_SHARD=${shard} is out of range`);
  process.exit(2);
}
const check = command[0] === '--check';
if (total === 1) {
  if (check) process.exit(0);
  run(join(REPO, 'ci', 'selected.sh'), [runner, ...command]);
}
if (process.env.E2E_SELECTION) {
  console.error('ci/shard.mjs: E2E_SELECTION and E2E_SHARD together are not supported; a selection runs on one shard');
  process.exit(2);
}
const vitestShards = Number(process.env.E2E_VITEST_SHARDS || total);
if (!Number.isInteger(vitestShards) || vitestShards < 1 || vitestShards > total) {
  console.error(`ci/shard.mjs: E2E_VITEST_SHARDS=${process.env.E2E_VITEST_SHARDS} must be 1..${total}`);
  process.exit(2);
}
if (runner === 'vitest') {
  if (index > vitestShards) {
    console.log(`[shard ${index}/${total}] vitest: runs on shards 1–${vitestShards}, not on this one`);
    process.exit(check ? 10 : 0);
  }
  if (check) process.exit(0);
  console.log(`[shard ${index}/${total}] vitest: vitest's own --shard=${index}/${vitestShards}`);
  run(command[0], [...command.slice(1), `--shard=${index}/${vitestShards}`]);
}

const weights = JSON.parse(readFileSync(join(REPO, 'ci', 'shard-weights.json'), 'utf8'));

// The vitest files, only to estimate each shard's vitest time: vitest.config.ts includes every *.test/*.spec file except
// e2e/** and node_modules/**. Vitest's sharder (BaseSequencer.shard in vitest 1.6) sorts by sha1 of "/<path from root>"
// and cuts ceil(count/n) per shard. If this estimate is off, only the balance suffers, never what runs.
function vitestFiles(dir = REPO, out = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    const rel = relative(REPO, p).split(sep).join('/');
    if (e.isDirectory()) {
      if (rel === 'node_modules' || rel === 'e2e' || e.name.startsWith('.')) continue;
      vitestFiles(p, out);
    } else if (/\.(test|spec)\.[cm]?[jt]sx?$/.test(e.name)) out.push(rel);
  }
  return out;
}
const vfiles = vitestFiles()
  .map((f) => ({ f, h: createHash('sha1').update('/' + f).digest('hex') }))
  .sort((a, b) => (a.h < b.h ? -1 : a.h > b.h ? 1 : 0));
const size = Math.ceil(vfiles.length / vitestShards);
const load = Array.from({ length: total }, (_, k) =>
  k >= vitestShards ? 0 : vfiles.slice(k * size, (k + 1) * size).reduce((s, { f }) => s + (weights.vitest?.[f] ?? SECONDS_PER_UNKNOWN_VITEST_FILE), 0),
);
const vitestLoad = [...load];

// Playwright's own list of a config's spec files: one top-level suite per file, path relative to the config's rootDir.
function listSpecs(config) {
  const listed = JSON.parse(
    execFileSync('npx', ['playwright', 'test', '-c', config, '--list', '--reporter=json'], {
      cwd: REPO,
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'inherit'],
    }),
  );
  if (listed.errors?.length) {
    console.error(`ci/shard.mjs: Playwright could not list ${config}:`, JSON.stringify(listed.errors, null, 2));
    process.exit(1);
  }
  const countTests = (s) =>
    (s.specs ?? []).reduce((n, sp) => n + sp.tests.length, 0) + (s.suites ?? []).reduce((n, x) => n + countTests(x), 0);
  const files = listed.suites.map((s) => {
    const abs = resolve(listed.config.rootDir, s.file);
    if (!existsSync(abs)) {
      console.error(`ci/shard.mjs: listed file ${abs} does not exist`);
      process.exit(1);
    }
    const path = relative(REPO, abs).split(sep).join('/');
    return { path, abs, tests: countTests(s), weight: weights.playwright?.[path] ?? countTests(s) * SECONDS_PER_UNKNOWN_TEST };
  });
  if (new Set(files.map((f) => f.path)).size !== files.length) {
    console.error(`ci/shard.mjs: a file of ${config} is listed twice`);
    process.exit(1);
  }
  return files;
}

const planned = Object.keys(CONFIGS).filter((r) => r !== 'phone' || process.env.SUVEREN_DEVICE_KEYS === 'on');
if (!planned.includes(runner)) {
  console.error(`ci/shard.mjs: ${runner} is not planned on this leg (the phone suite needs SUVEREN_DEVICE_KEYS=on)`);
  process.exit(2);
}
const units = [];
const lists = {};
for (const r of planned) {
  const files = (lists[r] = listSpecs(CONFIGS[r]));
  if (WHOLE.has(r)) {
    const weight = weights.configs?.[CONFIGS[r]] ?? files.reduce((s, f) => s + f.weight, 0);
    units.push({ runner: r, name: `${r} (whole config)`, files, weight });
  } else {
    for (const f of files) units.push({ runner: r, name: f.path, files: [f], weight: f.weight });
  }
}
// Longest first, each to the least-loaded shard (lowest number on a tie); ties between units by name: deterministic.
units.sort((a, b) => b.weight - a.weight || (a.name < b.name ? -1 : 1));
for (const u of units) {
  let k = 0;
  for (let j = 1; j < total; j++) if (load[j] < load[k]) k = j;
  load[k] += u.weight;
  u.shard = k + 1;
}

console.log(`[shard ${index}/${total}] plan (estimated seconds; vitest + Playwright units):`);
for (let k = 0; k < total; k++) {
  const mineK = units.filter((u) => u.shard === k + 1).map((u) => u.name);
  console.log(`  shard ${k + 1}: ~${Math.round(load[k])} s = vitest ~${Math.round(vitestLoad[k])} s + ${mineK.join(', ') || 'no Playwright unit'}`);
}
const files = units
  .filter((u) => u.runner === runner && u.shard === index)
  .flatMap((u) => u.files)
  .sort((a, b) => (a.path < b.path ? -1 : 1));
const tests = files.reduce((n, f) => n + f.tests, 0);
const all = lists[runner];
console.log(
  `[shard ${index}/${total}] ${runner}: ${files.length} of ${all.length} files, ${tests} of ${all.reduce((n, f) => n + f.tests, 0)} listed tests`,
);
if (files.length === 0) {
  console.log(`[shard ${index}/${total}] ${runner}: nothing of it in this shard, nothing runs`);
  process.exit(check ? 10 : 0);
}
if (check) process.exit(0);
if (WHOLE.has(runner)) run(command[0], command.slice(1)); // the whole config, exactly as unsharded
for (const f of files) console.log(`  ${f.path} (${f.tests} tests, ~${Math.round(f.weight)} s)`);
// Playwright reads each argument as an unanchored regular expression over the file's absolute path, so a bare
// "touch-id.spec.ts" would also select "computer-touch-id.spec.ts". "/^<absolute path>$/" selects that one file.
const exactly = (abs) => `/^${abs.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')}$/`;
run(command[0], [...command.slice(1), ...files.map((f) => exactly(f.abs))]);

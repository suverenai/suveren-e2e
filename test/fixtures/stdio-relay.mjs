#!/usr/bin/env node
// A pipe between the gateway and a REAL connector process: it starts the connector and passes every line both ways unchanged.
//
//   node stdio-relay.mjs <control folder> <connector script> [args...]
//
// It can hold back ONE `tools/call` message, so a test can stop the gateway at a known point of a call:
//   <control folder>/hold-request   the request is not passed on: the connector never sees it
//   <control folder>/hold-answer    the connector ran the call; its answer is not passed back
// The file holds a text; only a call whose message contains that text is held. When it is held, <control folder>/held is written
// (with the connector's answer for hold-answer). Nothing is answered in the connector's place.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

const [control, script, ...args] = process.argv.slice(2);
const connector = spawn(process.execPath, [script, ...args], { stdio: ['pipe', 'pipe', 'inherit'] });
const held = (text) => { // written aside and renamed, so a reader never sees half of it
  writeFileSync(join(control, 'held.tmp'), text);
  renameSync(join(control, 'held.tmp'), join(control, 'held'));
};
const holds = (name, line) => existsSync(join(control, name)) && line.includes(readFileSync(join(control, name), 'utf8'));

let heldId; // the id of the call whose answer is held
createInterface({ input: process.stdin }).on('line', (line) => {
  if (line.includes('"tools/call"')) {
    if (holds('hold-request', line)) return held('');
    if (holds('hold-answer', line)) heldId = JSON.parse(line).id;
  }
  connector.stdin.write(line + '\n');
}).on('close', () => connector.stdin.end());

createInterface({ input: connector.stdout }).on('line', (line) => {
  if (heldId !== undefined && JSON.parse(line).id === heldId) return held(line);
  process.stdout.write(line + '\n');
});
connector.on('exit', (code) => process.exit(code ?? 1));
for (const s of ['SIGTERM', 'SIGINT']) process.on(s, () => connector.kill(s));

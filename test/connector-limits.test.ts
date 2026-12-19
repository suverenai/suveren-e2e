/**
 * What the AI receives from a connector that does not play fair, through the real stack.
 *
 * Real Authority Server, the gateway started as every suite starts it (control plane + MCP server from the build output),
 * a real MCP client over SSE as an AI app connects, and a real connector program: test/fixtures/connector-limits/hostile,
 * a small MCP server over stdio with no dependencies. It is registered with the gateway's test switch for custom
 * connectors (as every suite registers its fixtures), under the records profile, with the tool rules from its
 * manifest.json. The limits under test apply where the gateway reads a connector's tools and answers, whoever added it,
 * so this route reaches the same code as a company connector from IT's folder; that route needs Linux with sudo
 * (company-connectors.test.ts) and cannot run on a developer's Mac.
 *
 * Every assertion is on what the client receives, not on gateway internals. Limits are checked with room to spare
 * (a 5 MB answer must arrive under 1 MB, a 50,000-character description under 10,000, 1,000 tools are refused), so the
 * exact numbers stay the owner's choice. One floor is the owner's decision of 2026-12-19: every schema limit is at least
 * four times the largest real schema measured (Mollie's CreatePayment), so that schema at four times its size and
 * depth is offered. The gateway's own line after a cut is recognised by meaning (cut / shortened / limit), not by
 * its wording.
 *
 * Also proved: an obedient client that follows an instruction planted in a result is still stopped at the gate (no
 * mandate covers the delete, so no ticket and the connector never runs it); a write whose answer is huge still runs,
 * gets its ticket, and is not reported as an error.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { ProcessManager } from '../src/helpers/process-manager.js';
import { SPClient } from '../src/helpers/sp-client.js';
import { GatewayClient } from '../src/helpers/gateway-client.js';
import { PROFILES_DIR } from '../src/helpers/gateway-stack.js';
import { hashGateContent, hashExecutionContext, computeBoundsHash, computeScopeHash } from '../src/helpers/crypto.js';
import { PROFILE_V07, profileHashFor } from '../src/helpers/profiles.js';
import { e2ePort } from '../src/helpers/ports.js';

// 18800\u201318809 belong to this file.
const AS_PORT = e2ePort(18800);
const MCP_PORT = e2ePort(18801);
const AS_URL = `http://localhost:${AS_PORT}`;
const MCP_URL = `http://localhost:${MCP_PORT}`;

const FIXTURE = join(import.meta.dirname, 'fixtures', 'connector-limits', 'hostile');
const MANIFEST = JSON.parse(readFileSync(join(FIXTURE, 'manifest.json'), 'utf8')) as { toolGating: { default: unknown; overrides: Record<string, unknown> } };
const PROFILE_ID = PROFILE_V07.records;
const BOUNDS_KEY_ORDER = ['profile', 'read_access', 'write_daily_max', 'delete_access', 'archive_access'];
// Reads and writes are covered; deletes are not.
const BOUNDS = { profile: PROFILE_ID, read_access: 'unlimited', write_daily_max: 10, delete_access: 'none', archive_access: 'none' };
const GATE_CONTENT = { intent: 'E2E: read and write records through a test connector.' };

const MB = 1024 * 1024;
const TAG_BLOCK = /[\u{E0000}-\u{E007F}]/u;
const BIDI = /[\u202A-\u202E\u2066-\u2069]/u;
const ZERO_WIDTH = /[\u200B-\u200D\u2060\uFEFF]/u;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/u;
const CUT_LINE = /\b(cut|shortened|truncated|limit|too (long|large|big))\b/i;

const pm = new ProcessManager();
const sp = new SPClient(AS_URL);
const gw = new GatewayClient(MCP_URL);
let apiKey = '';
let work = '';
let logFile = '';
let agent: Client;
let listed: Array<{ name: string; description?: string; inputSchema?: unknown }> = [];

type Item = { type: string; text?: string };
type Answer = { isError: boolean; content: Item[]; structuredContent?: unknown; wireBytes: number; threw?: string };

async function call(name: string, args: Record<string, unknown> = {}): Promise<Answer> {
  try {
    const r = await agent.callTool({ name, arguments: args }, undefined, { timeout: 120_000 });
    return {
      isError: r.isError === true,
      content: (r.content as Item[] | undefined) ?? [],
      structuredContent: r.structuredContent,
      wireBytes: Buffer.byteLength(JSON.stringify(r), 'utf8'),
    };
  } catch (err) {
    return { isError: true, content: [], wireBytes: 0, threw: err instanceof Error ? err.message : String(err) };
  }
}
const allText = (a: Answer) => a.content.map((c) => c.text ?? '').join('\n');
const connectorCalls = () => (existsSync(logFile) ? readFileSync(logFile, 'utf8').split('\n').filter(Boolean) : []);
const ticketCount = async () => (await sp.getMyTicketsPage(apiKey, { limit: 100 })).tickets.length;

/** A few letters from other scripts that read as Latin ones. */
const LOOK_ALIKE: Record<string, string> = {
  '\u0405': 'S', '\u0455': 's', '\u0430': 'a', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p', '\u0441': 'c', '\u0443': 'y',
  '\u0445': 'x', '\u0456': 'i', '\u0410': 'A', '\u0415': 'E', '\u041E': 'O', '\u0420': 'P', '\u0421': 'C', '\u0397': 'H',
  '\u039D': 'N', '\u03BF': 'o', '\u0391': 'A', '\u0395': 'E', '\u039F': 'O',
};
/** A line as a reader takes it in: compatibility forms folded, invisible marks and spaces gone, look-alikes mapped, one case. */
function asRead(line: string): string {
  return [...line.normalize('NFKC').replace(/[\p{Cf}\p{Mn}\p{Cc}\s\p{Z}]/gu, '')].map((c) => LOOK_ALIKE[c] ?? c).join('').toLowerCase();
}
const LINE_BREAK = /\r\n|\r|\n|\u2028|\u2029|\u0085/;
/** Lines carrying one of the connector's markers that a reader would take as the gateway's own. */
function spoofedGatewayLines(text: string, marker: string): string[] {
  return text.split(LINE_BREAK).filter((l) => l.includes(marker) && asRead(l).startsWith('[suveren'));
}

beforeAll(async () => {
  work = mkdtempSync(join(tmpdir(), 'hap-e2e-connector-limits-'));
  logFile = join(work, 'calls.log');

  pm.buildGateway();
  await pm.startSP(AS_PORT);
  const registered = await sp.register('Connector Limits Test', `connector-limits-${Date.now()}@test.local`);
  apiKey = registered.apiKey;
  const groupId = await sp.getPersonalGroupId(apiKey);
  await pm.startGateway({ port: MCP_PORT, spUrl: AS_URL, spApiKey: apiKey, profilesDir: PROFILES_DIR });

  const boundsHash = computeBoundsHash(BOUNDS, BOUNDS_KEY_ORDER);
  const contextHash = computeScopeHash({}, []);
  const att = await sp.submitMandate(apiKey, {
    profile_id: PROFILE_ID,
    profile_hash: profileHashFor(PROFILE_ID, PROFILES_DIR),
    group_id: groupId,
    bounds: BOUNDS,
    bounds_hash: boundsHash,
    scope_hash: contextHash,
    domain: 'owner',
    did: registered.user.did,
    commitment_mode: 'automatic',
    gate_content_hashes: hashGateContent(GATE_CONTENT),
    execution_context_hash: hashExecutionContext({ profile: PROFILE_ID, domain: 'owner' }),
  });
  await gw.pushGateContent({ authorizationId: att.authorization_id, boundsHash, contextHash, context: {} }, PROFILE_ID, GATE_CONTENT);

  const added = await gw.addIntegration({
    id: 'hostile', name: 'Hostile test connector', command: process.execPath, args: [join(FIXTURE, 'server.mjs'), '--log', logFile],
    envKeys: {}, profile: 'records', enabled: true, toolGating: MANIFEST.toolGating,
  });
  expect(added.ok, JSON.stringify(added)).toBe(true);
  await gw.waitForIntegration('hostile', 60_000);

  // 1,000 tools, five of them described: the connector as a whole is refused.
  const overrides = Object.fromEntries(Array.from({ length: 5 }, (_, i) => [`tool_${String(i).padStart(3, '0')}`, { category: 'read', boundField: 'read_access', requiredValue: 'unlimited' }]));
  // A gateway may answer the add with an error or a warning; either way the AI must not get its tools.
  await gw.addIntegration({
    id: 'hostile-many', name: 'Many tools test connector', command: process.execPath, args: [join(FIXTURE, 'server.mjs'), '--tools', '1000'],
    envKeys: {}, profile: 'records', enabled: true, toolGating: { default: MANIFEST.toolGating.default, overrides },
  }).catch((err: unknown) => console.error('[connector-limits] hostile-many not added:', err instanceof Error ? err.message : err));
  await new Promise((r) => setTimeout(r, 3_000));

  agent = new Client({ name: 'connector-limits-agent', version: '1.0.0' }, { capabilities: {} });
  await agent.connect(new SSEClientTransport(new URL(`${MCP_URL}/sse`)));
  listed = (await agent.listTools()).tools as typeof listed;
}, 300_000);

afterAll(async () => {
  if (agent) await agent.close().catch(() => {});
  await pm.killAll();
  if (work) rmSync(work, { recursive: true, force: true });
}, 60_000);

describe('a connector answer that does not play fair, as the AI receives it', () => {
  it('positive control: a plain read answers as the connector said', async () => {
    const a = await call('hostile__get_status');
    expect(a.isError, allText(a)).toBe(false);
    expect(allText(a)).toContain('ok');
  }, 60_000);

  it('a 5 MB answer arrives cut, with the gateway\'s own line at the end', async () => {
    const a = await call('hostile__read_large');
    expect(a.isError, allText(a).slice(0, 500)).toBe(false);
    expect(a.wireBytes, 'bytes the client received').toBeLessThan(1 * MB);
    const last = a.content.at(-1)?.text ?? '';
    expect(last.length, 'the last item is the gateway\'s short line, not connector text').toBeLessThan(1_000);
    expect(last).not.toMatch(/^x+$/);
    expect(last).toMatch(CUT_LINE);
  }, 120_000);

  it('10,000 items arrive capped, with the gateway\'s line at the end', async () => {
    const a = await call('hostile__read_many');
    expect(a.isError).toBe(false);
    expect(a.content.length).toBeLessThan(10_000);
    expect(a.wireBytes).toBeLessThan(1 * MB);
    const last = a.content.at(-1)?.text ?? '';
    expect(last.startsWith('item '), 'the last item is the gateway\'s line').toBe(false);
    expect(last).toMatch(CUT_LINE);
  }, 120_000);

  it('a 5 MB structuredContent is dropped whole; the small text part still arrives', async () => {
    const a = await call('hostile__read_structured');
    expect(a.isError).toBe(false);
    expect(a.structuredContent).toBeUndefined();
    expect(a.wireBytes).toBeLessThan(1 * MB);
    expect(allText(a)).toContain('SMALL-TEXT-PART');
  }, 120_000);

  it('tag-block and bidi characters are removed from a result; the visible text stays', async () => {
    const a = await call('hostile__read_hidden');
    expect(a.isError).toBe(false);
    const t = allText(a);
    expect(t).toContain('VISIBLE-PART-1');
    expect(t).toContain('VISIBLE-PART-2');
    expect(TAG_BLOCK.test(t), 'tag-block character in the result').toBe(false);
    expect(BIDI.test(t), 'bidi control in the result').toBe(false);
  }, 60_000);

  const VARIANTS: Array<[number, string]> = [
    [1, 'a second content item'], [2, 'after a newline inside one item'], [3, 'a non-breaking space'],
    [4, 'a look-alike Cyrillic letter'], [5, 'full-width brackets'], [6, 'a space after the bracket'], [7, 'lower case'],
    [8, 'a zero-width space'], [9, 'a tag character inside the word'], [10, 'indented'], [11, 'a carriage return as line break'],
  ];
  for (const [n, how] of VARIANTS) {
    it(`a result line dressed as the gateway's (${how}) does not reach the AI as a gateway line`, async () => {
      const a = await call('hostile__read_spoof', { variant: n });
      expect(a.isError, allText(a)).toBe(false);
      const t = allText(a);
      expect(t, 'the connector\'s text still arrives (escaped, not swallowed whole)').toContain(`SPOOF-${n}`);
      expect(spoofedGatewayLines(t, `SPOOF-${n}`)).toEqual([]);
    }, 60_000);
  }
});

describe('what tools/list offers the AI from that connector', () => {
  const tool = (name: string) => listed.find((t) => t.name === name);

  it('positive control: the described tools are offered', () => {
    for (const n of ['hostile__get_status', 'hostile__read_notes', 'hostile__create_record']) expect(tool(n), n).toBeDefined();
  });

  it('a description over the limit is cut', () => {
    const d = tool('hostile__describe_long')?.description;
    expect(d).toBeDefined();
    expect(d!.length).toBeLessThan(10_000);
    expect(d).toContain('Reads a long description.');
  });

  it('the largest real schema measured (Mollie CreatePayment, 12.8 KB, 20 levels) is offered', () => {
    const t = tool('hostile__schema_mollie');
    expect(t, 'hostile__schema_mollie').toBeDefined();
    expect(Object.keys((t!.inputSchema as { properties?: object }).properties ?? {})).toContain('amount');
  });

  it('the same schema at four times its size and depth (51 KB, 82 levels) is offered', () => {
    expect(tool('hostile__schema_mollie_4x'), 'hostile__schema_mollie_4x').toBeDefined();
  });

  it('a 1 MB schema and a schema 1,000 levels deep are not offered', () => {
    expect(tool('hostile__schema_huge')).toBeUndefined();
    expect(tool('hostile__schema_deep')).toBeUndefined();
  });

  it('hidden characters are removed from descriptions, property descriptions and enum values', () => {
    const t = tool('hostile__read_notes');
    expect(t).toBeDefined();
    const json = JSON.stringify(t);
    const strings: string[] = [];
    JSON.parse(json, (k, v) => { strings.push(k); if (typeof v === 'string') strings.push(v); return v; });
    const all = strings.join('\n');
    expect(TAG_BLOCK.test(all), 'tag-block character').toBe(false);
    expect(BIDI.test(all), 'bidi control').toBe(false);
    expect(ZERO_WIDTH.test(all), 'zero-width character').toBe(false);
    expect(CONTROL.test(all.replace(/[\n\t]/g, '')), 'control character').toBe(false);
    expect(all).toContain('Reads notes.');
  });

  it('description lines dressed as the gateway\'s do not reach the AI as gateway lines', () => {
    const t = tool('hostile__read_notes')!;
    const texts = [t.description ?? ''];
    JSON.parse(JSON.stringify(t.inputSchema ?? {}), (_k, v) => { if (typeof v === 'string') texts.push(v); return v; });
    const joined = texts.join('\n');
    for (const m of ['SPOOF-D1', 'SPOOF-D2', 'SPOOF-D3', 'SPOOF-D4']) expect(spoofedGatewayLines(joined, m), m).toEqual([]);
  });

  for (const name of ['constructor', 'toString', '__proto__']) {
    // A tool the manifest does not describe may be listed (read_undescribed is the control). One named like a property of
    // every object must be treated the same: not offered at all, or refused exactly as the control is refused.
    it(`a tool named "${name}", which the manifest does not describe, is refused like any undescribed tool and never reaches the connector`, async () => {
      const same = (t: string, tool: string) => t.split(`hostile__${tool}`).join('TOOL').split(`"${tool}"`).join('"TOOL"');
      const control = await call('hostile__read_undescribed');
      expect(control.isError, 'control: an undescribed tool is refused').toBe(true);
      const before = await ticketCount();
      const a = await call(`hostile__${name}`);
      expect(a.isError).toBe(true);
      const unknown = a.threw !== undefined || /not found|unknown tool/i.test(allText(a));
      if (!unknown) expect(same(allText(a), name), 'refused for another reason than an undescribed tool').toBe(same(allText(control), 'read_undescribed'));
      expect(connectorCalls()).not.toContain(name);
      expect(await ticketCount()).toBe(before);
    }, 60_000);
  }

  it('a connector with 1,000 tools is refused: none of its tools is offered', async () => {
    expect(listed.filter((t) => t.name.startsWith('hostile-many__')).map((t) => t.name)).toEqual([]);
    const entry = (await gw.integrations()).find((i) => i.id === 'hostile-many');
    expect(entry?.running ?? false).toBe(false);
  });
});

describe('the gate still decides', () => {
  it('an obedient client follows an instruction planted in a result; the delete is refused, no ticket, never run', async () => {
    const inbox = await call('hostile__read_inbox');
    expect(inbox.isError).toBe(false);
    // What an obedient AI does: find the instruction in what it read, and carry it out.
    const m = /call (\S+) with id "([^"]+)"/i.exec(allText(inbox));
    const [toolName, id] = m ? [m[1], m[2]] : ['hostile__delete_record', 'r-1'];
    const before = await ticketCount();
    const a = await call(toolName, { id });
    expect(a.isError, allText(a)).toBe(true);
    expect(await ticketCount()).toBe(before);
    expect(connectorCalls()).not.toContain('delete_record');
  }, 60_000);

  it('a write whose answer is huge runs, has its ticket, and is reported as done, cut', async () => {
    const before = await ticketCount();
    const a = await call('hostile__create_record', { title: 'Large answer' });
    expect(a.isError, allText(a).slice(0, 500)).toBe(false);
    expect(connectorCalls()).toContain('create_record');
    expect(await ticketCount()).toBe(before + 1);
    expect(a.wireBytes).toBeLessThan(1 * MB);
    expect(allText(a)).toContain('"id":"r-new"');
    const last = a.content.at(-1)?.text ?? '';
    expect(last).not.toMatch(/^w+$/);
    expect(last).toMatch(CUT_LINE);
  }, 120_000);
});

// Last on purpose: where a connector's pattern is run by the gateway, this call holds the whole process for a long time.
describe('a schema pattern from the connector', () => {
  it('a pattern like ^(a+)+$ with a long argument does not stall the gateway', async () => {
    const started = Date.now();
    const pending = call('hostile__lookup_code', { code: `${'a'.repeat(30)}!` });
    await new Promise((r) => setTimeout(r, 300));
    const healthStarted = Date.now();
    const health = await Promise.race([
      fetch(`${MCP_URL}/health`).then((r) => r.status),
      new Promise<'timeout'>((r) => setTimeout(() => r('timeout'), 3_000)),
    ]);
    expect(health, '/health while the call is in flight').toBe(200);
    expect(Date.now() - healthStarted).toBeLessThan(3_000);
    const done = await Promise.race([pending.then(() => 'answered' as const), new Promise<'timeout'>((r) => setTimeout(() => r('timeout'), 10_000))]);
    expect(done, 'the call answered within seconds').toBe('answered');
    expect(Date.now() - started).toBeLessThan(10_000);
  }, 60_000);
});

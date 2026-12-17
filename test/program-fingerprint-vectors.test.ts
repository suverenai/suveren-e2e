/**
 * The gateway's published vectors for the program fingerprint (algorithm v1) agree with the algorithm as written down
 * in this suite (src/helpers/program-fingerprint.ts), which was written from the spec, not from the gateway's code.
 *
 * Each vector is built as real files, folders and links in a temporary folder and fingerprinted from disk: a vector with
 * a fingerprint must give exactly it, a vector marked `refused` must give none. A vector this computer's file system
 * cannot hold (two names that differ only in case, on a case-insensitive disk) is said and left out.
 *
 * The vectors are the ones a connector kit reimplements, so a difference here is a difference between the kit, the
 * gateway and the written rules. Needs no server; reads `docs/program-fingerprint-v1-vectors.json` of the gateway checkout.
 */
import { describe, it, expect, afterAll } from 'vitest';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

import { GW_DIR } from '../src/helpers/gateway-stack.js';
import { fingerprintV1 } from '../src/helpers/program-fingerprint.js';

const VECTORS = join(GW_DIR, 'docs', 'program-fingerprint-v1-vectors.json');

interface Entry { path: string; type: 'file' | 'dir' | 'link'; contentBase64?: string; target?: string }
interface Vector { name: string; description: string; entries: Entry[]; fingerprint?: string; refused?: boolean }

const work = mkdtempSync(join(tmpdir(), 'hap-e2e-fp-vectors-'));
afterAll(() => rmSync(work, { recursive: true, force: true }));

/** Whether this folder's disk tells "a" from "A". */
function caseSensitive(): boolean {
  const probe = join(work, 'case-probe');
  writeFileSync(probe, '');
  const answer = !existsSync(join(work, 'CASE-PROBE'));
  rmSync(probe);
  return answer;
}

/** Every piece of `rel` is stored under exactly that name (a case-insensitive disk merges "A" and "a"). */
function storedExactly(root: string, rel: string): boolean {
  let dir = root;
  for (const piece of rel.split('/')) {
    if (!readdirSync(dir).includes(piece)) return false;
    dir = join(dir, piece);
  }
  return true;
}

/** The vector as real files, folders and links; null when this disk cannot hold it. */
function build(v: Vector): string | null {
  const root = join(work, v.name);
  mkdirSync(root);
  for (const e of v.entries) {
    const full = join(root, ...e.path.split('/'));
    const parent = dirname(full);
    if (existsSync(parent) && !statSync(parent).isDirectory()) return null;
    mkdirSync(parent, { recursive: true });
    if (existsSync(full)) {
      if (e.type === 'dir' && statSync(full).isDirectory() && storedExactly(root, e.path)) continue;
      return null; // the disk merged two names
    }
    if (e.type === 'dir') mkdirSync(full, { recursive: true });
    else if (e.type === 'file') writeFileSync(full, Buffer.from(e.contentBase64 ?? '', 'base64'));
    else symlinkSync(e.target!, full);
  }
  return v.entries.every((e) => storedExactly(root, e.path)) ? root : null;
}

describe('program fingerprint v1: the gateway\'s published vectors', () => {
  it('the gateway publishes its vectors', () => {
    expect(existsSync(VECTORS), `${VECTORS} is missing`).toBe(true);
  });

  const vectors: Vector[] = existsSync(VECTORS) ? (JSON.parse(readFileSync(VECTORS, 'utf8')) as { vectors: Vector[] }).vectors : [];
  const sensitive = vectors.length ? caseSensitive() : true;
  for (const v of vectors) {
    it(`${v.name}: ${v.description}`, (ctx) => {
      const root = build(v);
      if (root === null) {
        expect(sensitive, `vector ${v.name} could not be built on a case-sensitive disk`).toBe(false);
        console.error(`[fp-vectors] ${v.name}: this disk ignores case, so the vector cannot be built here`);
        ctx.skip();
        return;
      }
      if (v.refused) {
        expect(() => fingerprintV1(root), `vector ${v.name} must give no fingerprint`).toThrow();
      } else {
        expect(fingerprintV1(root)).toBe(v.fingerprint);
      }
    });
  }
});

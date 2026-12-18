/**
 * The gateway's published vectors for the program fingerprint (algorithm v1) agree with the algorithm as written down
 * in this suite (src/helpers/program-fingerprint.ts), which was written from the spec, not from the gateway's code.
 *
 * Each vector is built as real files, folders and links in a temporary folder and fingerprinted from disk: a vector with
 * a fingerprint must give exactly it, a vector marked `refused` must give none. A vector this computer's file system
 * cannot hold (two names that differ only in case, on a case-insensitive disk; a name that is not valid UTF-8, which macOS
 * refuses to store) is said and left out. A name given as bytes (`pathBase64`) is created with exactly those bytes.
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

/** `path` as text, or `pathBase64`: the bytes of a name in the folder itself (for a name that is not valid UTF-8). */
interface Entry { path?: string; pathBase64?: string; type: 'file' | 'dir' | 'link'; contentBase64?: string; target?: string }
interface Vector { name: string; description: string; entries: Entry[]; fingerprint?: string; refused?: boolean; posixOnly?: boolean }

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

/** A name given as bytes, created with exactly those bytes; false when this file system refuses to store such a name. */
function buildByBytes(root: string, e: Entry): boolean {
  const bytes = Buffer.from(e.pathBase64!, 'base64');
  if (bytes.includes(0x2f)) throw new Error('a pathBase64 entry must be a single name in the folder');
  const full = Buffer.concat([Buffer.from(`${root}/`, 'utf8'), bytes]);
  try {
    if (e.type === 'dir') mkdirSync(full);
    else if (e.type === 'file') writeFileSync(full, Buffer.from(e.contentBase64 ?? '', 'base64'));
    else symlinkSync(e.target!, full);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EILSEQ' || (err as NodeJS.ErrnoException).code === 'EINVAL') return false;
    throw err;
  }
  return readdirSync(root, { encoding: 'buffer' }).some((n) => n.equals(bytes));
}

type Built = { root: string } | { cannot: 'case' | 'bytes' };

/** The vector as real files, folders and links, or why this disk cannot hold it. */
function build(v: Vector): Built {
  const root = join(work, v.name);
  mkdirSync(root);
  for (const e of v.entries) {
    if (e.pathBase64 !== undefined) {
      if (!buildByBytes(root, e)) return { cannot: 'bytes' };
      continue;
    }
    const full = join(root, ...e.path!.split('/'));
    const parent = dirname(full);
    if (existsSync(parent) && !statSync(parent).isDirectory()) return { cannot: 'case' };
    mkdirSync(parent, { recursive: true });
    if (existsSync(full)) {
      if (e.type === 'dir' && statSync(full).isDirectory() && storedExactly(root, e.path!)) continue;
      return { cannot: 'case' }; // the disk merged two names
    }
    if (e.type === 'dir') mkdirSync(full, { recursive: true });
    else if (e.type === 'file') writeFileSync(full, Buffer.from(e.contentBase64 ?? '', 'base64'));
    else symlinkSync(e.target!, full);
  }
  return v.entries.every((e) => e.path === undefined || storedExactly(root, e.path)) ? { root } : { cannot: 'case' };
}

describe('program fingerprint v1: the gateway\'s published vectors', () => {
  it('the gateway publishes its vectors', () => {
    expect(existsSync(VECTORS), `${VECTORS} is missing`).toBe(true);
  });

  const vectors: Vector[] = existsSync(VECTORS) ? (JSON.parse(readFileSync(VECTORS, 'utf8')) as { vectors: Vector[] }).vectors : [];
  const sensitive = vectors.length ? caseSensitive() : true;
  for (const v of vectors) {
    it(`${v.name}: ${v.description}`, (ctx) => {
      if (v.posixOnly && process.platform === 'win32') {
        console.error(`[fp-vectors] ${v.name}: the vector is for macOS and Linux only (posixOnly)`);
        ctx.skip();
        return;
      }
      const built = build(v);
      if ('cannot' in built) {
        if (built.cannot === 'bytes') {
          // Linux file systems store any bytes; only a file system that checks names (macOS APFS) may refuse.
          expect(process.platform, `vector ${v.name}: this ${process.platform} file system refused a name given as bytes`).toBe('darwin');
          console.error(`[fp-vectors] ${v.name}: this file system refuses a name that is not valid UTF-8, so the vector cannot be built here`);
        } else {
          expect(sensitive, `vector ${v.name} could not be built on a case-sensitive disk`).toBe(false);
          console.error(`[fp-vectors] ${v.name}: this disk ignores case, so the vector cannot be built here`);
        }
        ctx.skip();
        return;
      }
      const { root } = built;
      if (v.refused) {
        expect(() => fingerprintV1(root), `vector ${v.name} must give no fingerprint`).toThrow();
      } else {
        expect(fingerprintV1(root)).toBe(v.fingerprint);
      }
    });
  }
});

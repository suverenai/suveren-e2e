/**
 * The program fingerprint of a company connector's folder, computed by the test itself from the written algorithm, so a
 * test can tell whether the gateway and `check-manifest` compute the same value as anyone who reimplements it (the kit).
 *
 * Algorithm v1, as this file reads it (gateway spec G1, corrected by the review of 2026-12-17):
 *  - walk the connector folder, never following a link;
 *  - one line per file:  `F <sha256 hex of its bytes> <path>\n`
 *  - one line per link:  `L <sha256 hex of the link target as stored, its bytes> <path>\n`
 *    (the target is hashed, so a space in the target or the path cannot make two trees give one line);
 *  - folders give no line (packaging tools drop empty folders);
 *  - `<path>` is relative to the connector folder, with '/' separators; a path containing a line break is refused;
 *  - the lines are sorted by the UTF-8 bytes of the path, and joined as they are (each ends with '\n');
 *  - the fingerprint is `v1:sha256:<lower-case hex of sha256 over the joined lines>`;
 *  - file modes and owners are left out; the manifest is a file like any other and is included;
 *  - left out, at any depth: files named exactly `.DS_Store`, `Thumbs.db`, `desktop.ini` (what a Mac or Windows Explorer
 *    adds). Nothing else is left out: an entry named exactly `__MACOSX` (a folder, a file or a link, at any depth) refuses
 *    the whole folder, because a program that loads what it finds in a folder would load it, and the fingerprint would
 *    not cover it;
 *  - the folder is refused (no fingerprint) when any name: is not valid UTF-8; contains a line feed or carriage return; is
 *    not in Unicode normal form C; ends in a space or a dot; is a Windows device name (CON, PRN, AUX, NUL, COM1-9, LPT1-9,
 *    with or without an extension, any case); or equals another name in the same folder when case is ignored;
 *  - the folder is refused when a link's target is absolute (starts with '/' or '\\', or a drive letter and ':') or has a
 *    backslash anywhere: such a target is not the same on another computer (the gateway's rule 5 and its vectors
 *    refused-link-absolute-target, refused-link-backslash-target, refused-name-not-utf8);
 *  - anything that is not a file, a folder or a link (a socket, a pipe, a device) is refused.
 *
 * The policy value (`ConnectorFingerprints`) is `<id>=<fingerprint>` per connector folder, joined by "; ".
 */
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, readdirSync, readlinkSync } from 'node:fs';
import { join } from 'node:path';

const sha256 = (data: Buffer | string): string => createHash('sha256').update(data).digest('hex');

const IGNORED_FILES = new Set(['.DS_Store', 'Thumbs.db', 'desktop.ini']);
const DEVICE = /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$/i;

/** Why this name refuses the folder, or null. */
export function nameRefusal(name: string): string | null {
  if (/[\r\n]/.test(name)) return 'contains a line break';
  if (name.normalize('NFC') !== name) return 'is not in Unicode normal form C';
  if (/[ .]$/.test(name)) return 'ends in a space or a dot';
  if (DEVICE.test(name)) return 'is a Windows device name';
  return null;
}

/** Why a link target refuses the folder, or null: an absolute target or one with a backslash means another thing elsewhere. */
export function linkTargetRefusal(target: string): string | null {
  if (/^([\\/]|[A-Za-z]:)/.test(target)) return 'points to an absolute path';
  if (target.includes('\\')) return 'has a backslash in its target';
  return null;
}

export function fingerprintV1(folder: string): string {
  const lines: Array<{ path: string; line: string }> = [];
  const walk = (dir: string, rel: string): void => {
    const seen = new Map<string, string>();
    for (const raw of readdirSync(dir, { encoding: 'buffer' })) {
      const name = raw.toString('utf8');
      if (!Buffer.from(name, 'utf8').equals(raw)) throw new Error(`a name in ${JSON.stringify(rel || '.')} is not valid UTF-8`);
      const full = join(dir, name);
      const path = rel ? `${rel}/${name}` : name;
      const st = lstatSync(full);
      if (st.isFile() && IGNORED_FILES.has(name)) continue;
      if (name === '__MACOSX') throw new Error(`the name ${JSON.stringify(path)} is named __MACOSX, which a zip tool adds when it unpacks; remove it`);
      const bad = nameRefusal(name);
      if (bad) throw new Error(`the name ${JSON.stringify(path)} ${bad}`);
      const folded = name.toLowerCase();
      if (seen.has(folded)) throw new Error(`${JSON.stringify(path)} and ${JSON.stringify(seen.get(folded))} differ only in case`);
      seen.set(folded, path);
      if (st.isSymbolicLink()) {
        const target = readlinkSync(full, { encoding: 'buffer' });
        const badTarget = linkTargetRefusal(target.toString('utf8'));
        if (badTarget) throw new Error(`the link ${JSON.stringify(path)} ${badTarget}`);
        lines.push({ path, line: `L ${sha256(target)} ${path}\n` });
      }
      else if (st.isDirectory()) walk(full, path);
      else if (st.isFile()) lines.push({ path, line: `F ${sha256(readFileSync(full))} ${path}\n` });
      else throw new Error(`not a file, folder or link: ${path}`);
    }
  };
  walk(folder, '');
  lines.sort((a, b) => Buffer.compare(Buffer.from(a.path, 'utf8'), Buffer.from(b.path, 'utf8')));
  return `v1:sha256:${sha256(lines.map((l) => l.line).join(''))}`;
}

/** Every connector folder of `connectorsDir` (sub-folders not starting with '.'), sorted by id. */
export function fingerprintsOf(connectorsDir: string, only?: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const name of readdirSync(connectorsDir).filter((n) => !n.startsWith('.')).sort()) {
    if (only && !only.includes(name)) continue;
    const full = join(connectorsDir, name);
    if (lstatSync(full).isDirectory()) out[name] = fingerprintV1(full);
  }
  return out;
}

/** The `ConnectorFingerprints` policy value for these fingerprints. */
export const policyValue = (fps: Record<string, string>): string =>
  Object.entries(fps).map(([id, fp]) => `${id}=${fp}`).join('; ');

/** Every `<id>=v1:sha256:<hex>` pair in a text (what `check-manifest --fingerprints` prints), by id. */
export function pairsIn(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of text.matchAll(/([A-Za-z0-9][A-Za-z0-9_.-]*)=(v1:sha256:[0-9a-f]{64})/g)) out[m[1]] = m[2];
  return out;
}

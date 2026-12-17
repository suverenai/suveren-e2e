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
 *  - anything that is not a file, a folder or a link (a socket, a pipe, a device) is refused.
 *
 * The policy value (`ConnectorFingerprints`) is `<id>=<fingerprint>` per connector folder, joined by "; ".
 */
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, readdirSync, readlinkSync } from 'node:fs';
import { join } from 'node:path';

const sha256 = (data: Buffer | string): string => createHash('sha256').update(data).digest('hex');

export function fingerprintV1(folder: string): string {
  const lines: Array<{ path: string; line: string }> = [];
  const walk = (dir: string, rel: string): void => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      const path = rel ? `${rel}/${name}` : name;
      if (/[\r\n]/.test(path)) throw new Error(`a path contains a line break: ${JSON.stringify(path)}`);
      const st = lstatSync(full);
      if (st.isSymbolicLink()) lines.push({ path, line: `L ${sha256(readlinkSync(full, { encoding: 'buffer' }))} ${path}\n` });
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

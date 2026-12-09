/**
 * `resolveAsRepoDir` picks the Authority Server checkout (the sibling
 * `suveren-authority-server/`, or HAP_E2E_AS_REPO_DIR); `resolveAsDir` picks
 * the app inside it: `apps/as/` (npm-workspaces monorepo) or the checkout root
 * (a standalone app). Exercised against a real temporary directory tree — no
 * mocks, no dependency on any checkout actually existing in this run.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { resolveAsDir, resolveAsRepoDir } from '../src/helpers/as-dir';

const dirs: string[] = [];

function tempRoot(): string {
  const d = mkdtempSync(join(tmpdir(), 'hap-e2e-as-dir-'));
  dirs.push(d);
  return d;
}

afterEach(() => {
  while (dirs.length) {
    const d = dirs.pop()!;
    rmSync(d, { recursive: true, force: true });
  }
});

describe('resolveAsRepoDir', () => {
  it('defaults to the sibling suveren-authority-server checkout', () => {
    const root = tempRoot();
    expect(resolveAsRepoDir(root, undefined)).toBe(join(root, 'suveren-authority-server'));
  });

  it('an empty override counts as unset', () => {
    const root = tempRoot();
    expect(resolveAsRepoDir(root, '')).toBe(join(root, 'suveren-authority-server'));
  });

  it('HAP_E2E_AS_REPO_DIR wins, absolute or relative to the current directory', () => {
    const root = tempRoot();
    const elsewhere = tempRoot();
    expect(resolveAsRepoDir(root, elsewhere)).toBe(elsewhere);
    expect(resolveAsRepoDir(root, 'some/checkout')).toBe(resolve('some/checkout'));
  });

  it('never falls back to the old suveren-as checkout', () => {
    const root = tempRoot();
    mkdirSync(join(root, 'suveren-as', 'apps', 'as'), { recursive: true });
    writeFileSync(join(root, 'suveren-as', 'apps', 'as', 'package.json'), '{}');
    expect(resolveAsRepoDir(root, undefined)).toBe(join(root, 'suveren-authority-server'));
  });
});

describe('resolveAsDir', () => {
  it('standalone layout: package.json at the checkout root', () => {
    const repo = join(tempRoot(), 'suveren-authority-server');
    mkdirSync(repo, { recursive: true });
    writeFileSync(join(repo, 'package.json'), JSON.stringify({ name: 'as' }));

    expect(resolveAsDir(repo)).toBe(repo);
  });

  it('monorepo layout: apps/as/package.json, no root package.json', () => {
    const repo = join(tempRoot(), 'suveren-authority-server');
    const nested = join(repo, 'apps', 'as');
    mkdirSync(nested, { recursive: true });
    writeFileSync(join(nested, 'package.json'), JSON.stringify({ name: '@suveren/as' }));

    expect(resolveAsDir(repo)).toBe(nested);
  });

  it('prefers the nested app when BOTH a root and a nested package.json exist', () => {
    // A monorepo root commonly still has its own package.json (workspaces
    // declaration, shared devDependencies) — that must not be mistaken for
    // the app itself.
    const repo = join(tempRoot(), 'suveren-authority-server');
    const nested = join(repo, 'apps', 'as');
    mkdirSync(nested, { recursive: true });
    writeFileSync(join(repo, 'package.json'), JSON.stringify({ name: 'suveren-as-workspace', workspaces: ['apps/as'] }));
    writeFileSync(join(nested, 'package.json'), JSON.stringify({ name: '@suveren/as' }));

    expect(resolveAsDir(repo)).toBe(nested);
  });

  it('neither layout present: falls back to the checkout root (still fails loudly downstream)', () => {
    const repo = join(tempRoot(), 'suveren-authority-server');
    expect(resolveAsDir(repo)).toBe(repo);
  });
});

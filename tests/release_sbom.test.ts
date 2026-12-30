import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it } from 'vitest';

it('checks the installed dependencies against the lockfile before a manual release', () => {
  const cwd = mkdtempSync(join(tmpdir(), 'release-test-'));
  try {
    const { scripts } = JSON.parse(readFileSync('package.json', 'utf8'));
    const root = { name: 'sample', version: '1.0.0', dependencies: { widget: '^1.0.0' } };
    const installed = 'node_modules/widget';
    mkdirSync(join(cwd, installed), { recursive: true });
    mkdirSync(join(cwd, 'scripts'));
    copyFileSync('scripts/release-sbom.mjs', join(cwd, 'scripts/release-sbom.mjs'));
    writeFileSync(join(cwd, 'package.json'), JSON.stringify({
      ...root, scripts: { build: 'node --version', sbom: scripts.sbom, prepublishOnly: scripts.prepublishOnly },
    }));
    writeFileSync(join(cwd, 'package-lock.json'), JSON.stringify({
      lockfileVersion: 3, packages: { '': root, [installed]: { version: '1.0.0' } },
    }));

    // Run only the hook, never publish. Both versions satisfy the manifest.
    const run = (version: string, ...args: string[]) => {
      writeFileSync(join(cwd, installed, 'package.json'), JSON.stringify({ name: 'widget', version }));
      return spawnSync('npm', ['run', 'prepublishOnly', ...args], { cwd, encoding: 'utf8' });
    };
    const matched = run('1.0.0', '--dry-run');
    expect(matched.status, matched.stderr).toBe(0);
    const stale = run('1.0.1');
    expect(stale.status).toBe(1);
    expect(stale.stderr).toContain('Runtime dependencies missing from the list');
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
}, 30_000);

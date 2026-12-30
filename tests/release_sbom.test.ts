import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it, onTestFinished } from 'vitest';

function fixture(name = 'widget') {
  const cwd = mkdtempSync(join(tmpdir(), 'release-test-'));
  onTestFinished(() => rmSync(cwd, { recursive: true, force: true }));
  const { scripts } = JSON.parse(readFileSync('package.json', 'utf8'));
  const widget = name === 'widget' ? '^1.0.0' : `npm:${name}@^1.0.0`;
  const root = { name: 'sample', version: '1.0.0', dependencies: { widget } };
  const installed = 'node_modules/widget';
  mkdirSync(join(cwd, installed), { recursive: true });
  mkdirSync(join(cwd, 'scripts'));
  copyFileSync('scripts/release-sbom.mjs', join(cwd, 'scripts/release-sbom.mjs'));
  writeFileSync(join(cwd, 'package.json'), JSON.stringify({
    ...root, scripts: { build: 'node --version', sbom: scripts.sbom, prepublishOnly: scripts.prepublishOnly },
  }));
  const locked = name === 'widget' ? { version: '1.0.0' } : { name, version: '1.0.0' };
  writeFileSync(join(cwd, 'package-lock.json'), JSON.stringify({
    lockfileVersion: 3, packages: { '': root, [installed]: locked },
  }));

  // Both versions satisfy the manifest. Run only local scripts, never publish.
  const run = (version: string, ...args: string[]) => {
    writeFileSync(join(cwd, installed, 'package.json'), JSON.stringify({ name, version }));
    return spawnSync('npm', ['run', ...args], { cwd, encoding: 'utf8' });
  };
  return { cwd, run, output: join(cwd, 'sbom.cdx.json') };
}

it('checks installed dependencies before a manual release and removes stale output', () => {
  const { run, output } = fixture();
  const matched = run('1.0.0', 'prepublishOnly', '--dry-run');
  expect(matched.status, matched.stderr).toBe(0);
  expect(existsSync(output)).toBe(true);
  const stale = run('1.0.1', 'prepublishOnly');
  expect(stale.status).toBe(1);
  expect(stale.stderr).toContain('Runtime dependencies missing from the list');
  expect(existsSync(output)).toBe(false);
}, 30_000);

it('checks dependencies even without --check', () => {
  const { run, output } = fixture();
  const stale = run('1.0.1', 'sbom');
  expect(stale.status).toBe(1);
  expect(stale.stderr).toContain('Runtime dependencies missing from the list');
  expect(existsSync(output)).toBe(false);
}, 30_000);

it('removes the list when npm leaves it out of the archive', () => {
  const { cwd, run, output } = fixture();
  writeFileSync(join(cwd, '.npmignore'), 'sbom.cdx.json\n');
  const result = run('1.0.0', 'sbom', '--', '--check');
  expect(result.status).toBe(1);
  expect(result.stderr).toContain('package/sbom.cdx.json');
  expect(existsSync(output)).toBe(false);
}, 30_000);

it('matches an alias by the real package name in the lockfile', () => {
  const { run, output } = fixture('sample-widget');
  const result = run('1.0.0', 'sbom', '--', '--check');
  expect(result.status, result.stderr).toBe(0);
  expect(JSON.parse(readFileSync(output, 'utf8')).components[0].purl).toBe('pkg:npm/sample-widget@1.0.0');
}, 30_000);

it('checks the installed version even with package-lock-only enabled', () => {
  const { cwd, run, output } = fixture();
  writeFileSync(join(cwd, '.npmrc'), 'package-lock-only=true\n');
  const stale = run('1.0.1', 'sbom', '--', '--check');
  expect(stale.status).toBe(1);
  expect(stale.stderr).toContain('Runtime dependencies missing from the list');
  expect(existsSync(output)).toBe(false);
}, 30_000);

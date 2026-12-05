import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, symlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const mac = { target: 'Darwin arm64', id: 'zipviz-signer-darwin-arm64',
  path: '/Library/Application Support/ZipViz/ZipVizSigner.app/Contents/MacOS/zipviz-signer',
  sha256: 'a'.repeat(64) };
function generate(catalog: unknown) {
  const folder = mkdtempSync(join(tmpdir(), 'zipviz-catalog-test-'));
  try {
    mkdirSync(join(folder, 'scripts'));
    mkdirSync(join(folder, 'integrations/buzz'), { recursive: true });
    writeFileSync(join(folder, 'scripts/build-buzz-plugin.mjs'), readFileSync('scripts/build-buzz-plugin.mjs'));
    writeFileSync(join(folder, 'integrations/buzz/signer-artifacts.json'), JSON.stringify(catalog));
    writeFileSync(join(folder, 'integrations/buzz/plugin-source.ts'), 'export const inject=[]; export function apply(){}');
    symlinkSync(resolve('node_modules'), join(folder, 'node_modules'), 'dir');
    try {
      execFileSync(process.execPath, ['scripts/build-buzz-plugin.mjs'], { cwd: folder, stdio: 'pipe' });
      return { manifest: JSON.parse(readFileSync(join(folder, 'integrations/buzz/manifest.json'), 'utf8')) };
    } catch { return { error: true }; }
  } finally { rmSync(folder, { recursive: true, force: true }); }
}
describe('Buzz reviewed artifact catalog generator', () => {
  it('does not manufacture a process grant for an empty catalog', () => {
    const result = generate([]);
    expect(result.manifest.host).not.toHaveProperty('processes');
    expect(result.manifest.host.commands).toEqual([{ id: 'zipviz-platform', program: 'uname', args: ['-sm'], maxOutputBytes: 128 }]);
  });
  it('pairs each exact target with a literal pin without conditional manifest fields', () => {
    const result = generate([mac]);
    expect(result.manifest.host.processes).toEqual([{
      id: mac.id, program: 'zipviz-signer', artifact: { path: mac.path, sha256: mac.sha256 },
    }]);
    expect(result.manifest.host.processes[0]).not.toHaveProperty('platform');
  });
  it.each([
    {},
    [{ ...mac, target: 'Darwin mystery' }],
    [{ ...mac, id: 'another-helper' }],
    [{ ...mac, path: '/Library/PrivilegedHelperTools/ZipVizSigner' }],
    [{ ...mac, path: '~/ZipVizSigner' }],
    [{ ...mac, path: '/Applications/ZipVizSigner.app/Contents/MacOS/zipviz-signer' }],
    [{ ...mac, sha256: 'A'.repeat(64) }],
    [{ ...mac, sha256: 'not-a-hash' }],
    [{ ...mac, extra: true }],
    [mac, mac],
    Array.from({ length: 17 }, () => mac),
    [{ ...mac, siblings: [{ name: '../resource', sha256: 'b'.repeat(64) }] }],
    [{ ...mac, siblings: [{ name: 'Resources/file', sha256: 'b'.repeat(64) }] }],
    [{ ...mac, siblings: [{ name: 'file', sha256: 'b'.repeat(64) }, { name: 'file', sha256: 'b'.repeat(64) }] }],
    [{ ...mac, siblings: Array.from({ length: 17 }, (_, i) => ({ name: 'file' + i, sha256: 'b'.repeat(64) })) }],
  ])('rejects unsupported or unsafe artifact metadata %#', catalog => {
    expect(generate(catalog)).toEqual({ error: true });
  });
});

import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, symlinkSync, rmSync, cpSync, appendFileSync } from 'node:fs';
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
    mkdirSync(join(folder, 'contracts'));
    cpSync('contracts/owner-setup.json', join(folder, 'contracts/owner-setup.json'));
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
    expect(result.manifest.host.commands.map((command: any) => command.id)).toEqual(['zipviz-platform', 'zipviz-signer-installed', 'zipviz-signer-runnable', 'zipviz-signer-signature']);
    expect(result.manifest.host.commands[0]).toEqual({ id: 'zipviz-platform', program: 'uname', args: ['-sm'], maxOutputBytes: 128 });
    expect(result.manifest.host.commands.slice(1).map((command: any) => command.program)).toEqual(['test', 'test', 'codesign']);
    expect(result.manifest.host.commands.every((command: any) => command.maxOutputBytes === 128)).toBe(true);
    expect(result.manifest.host.commands[3].args).toContain('-R=anchor apple generic and identifier \"ai.zipviz.signer\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"WGUXMG2GU6\"');
  });
  it('pairs each exact target with a literal pin without conditional manifest fields', () => {
    const result = generate([mac]);
    expect(result.manifest.host.processes).toEqual([{
      id: mac.id, program: 'zipviz-signer', artifact: { path: mac.path, sha256: mac.sha256 },
    }]);
    expect(result.manifest.host.processes[0]).not.toHaveProperty('platform');
  });
  it.each(['current', 'latest', 'CURRENT', 'Latest', 'CuRrEnT'])('rejects mutable Linux release aliases %s', release => {
    expect(generate([{ ...mac, target: 'Linux x86_64', id: 'zipviz-signer-linux-x64',
      path: '/opt/zipviz/signer/' + release + '/zipviz-signer' }])).toEqual({ error: true });
  });

  it('retains literal Linux release paths with version identifiers', () => {
    const result = generate([{ ...mac, target: 'Linux x86_64', id: 'zipviz-signer-linux-x64',
      path: '/opt/zipviz/signer/1.2.3/zipviz-signer' }]);
    expect(result.manifest.host.processes[0].artifact.path).toBe('/opt/zipviz/signer/1.2.3/zipviz-signer');
  });

  it('rejects an unexpected transitive browser-safe input before freshness comparison', () => {
    const folder = mkdtempSync(join(tmpdir(), 'zipviz-input-allowlist-test-'));
    try {
      mkdirSync(join(folder, 'scripts'));
    mkdirSync(join(folder, 'contracts'));
    cpSync('contracts/owner-setup.json', join(folder, 'contracts/owner-setup.json'));
      mkdirSync(join(folder, 'integrations/buzz'), { recursive: true });
      writeFileSync(join(folder, 'scripts/build-buzz-plugin.mjs'), readFileSync('scripts/build-buzz-plugin.mjs'));
      cpSync('src', join(folder, 'src'), { recursive: true });
      cpSync('integrations/buzz/plugin-source.ts', join(folder, 'integrations/buzz/plugin-source.ts'));
      writeFileSync(join(folder, 'integrations/buzz/signer-artifacts.json'), '[]');
      symlinkSync(resolve('node_modules'), join(folder, 'node_modules'), 'dir');
      execFileSync(process.execPath, ['scripts/build-buzz-plugin.mjs'], { cwd: folder, stdio: 'pipe' });
      const baseline = readFileSync(join(folder, 'integrations/buzz/plugin.js'), 'utf8');
      // This unused export is tree-shaken, so it cannot be caught by checking
      // runtime imports, Node-specific strings or generated-file freshness.
      appendFileSync(join(folder, 'src/core/index.ts'), '\nexport { harmlessCanary } from "./unexpected-browser-safe.js";\n');
      writeFileSync(join(folder, 'src/core/unexpected-browser-safe.ts'), 'export const harmlessCanary = "fixture.example.viz";\n');
      let failure: { stderr?: Buffer } | undefined;
      try {
        execFileSync(process.execPath, ['scripts/build-buzz-plugin.mjs', '--check'], { cwd: folder, stdio: 'pipe' });
      } catch (error) { failure = error as { stderr?: Buffer }; }
      expect(failure).toBeDefined();
      expect(failure?.stderr?.toString()).toContain('Unexpected Buzz bundle input: src/core/unexpected-browser-safe.ts');
      expect(readFileSync(join(folder, 'integrations/buzz/plugin.js'), 'utf8')).toBe(baseline);
    } finally { rmSync(folder, { recursive: true, force: true }); }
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

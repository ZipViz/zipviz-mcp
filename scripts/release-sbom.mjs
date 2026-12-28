// Writes sbom.cdx.json, the list of runtime dependencies shipped in the npm package.
// With --check it also packs the package and checks that the list is inside, because
// npm leaves a missing file out without a word.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(import.meta.url), '../..');
const run = (command, args) => execFileSync(command, args, {
  cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'], maxBuffer: 16 * 1024 * 1024,
});
const { name, version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));

const sbom = JSON.parse(run('npm', ['sbom', '--sbom-format', 'cyclonedx', '--sbom-type', 'library', '--omit', 'dev']));
// npm before 12 writes the name of the folder here, not of the package.
sbom.metadata.component.name = name;
const text = `${JSON.stringify(sbom, null, 2)}\n`;
writeFileSync(join(root, 'sbom.cdx.json'), text);

if (process.argv.includes('--check')) {
  const scratch = mkdtempSync(join(tmpdir(), 'zipviz-sbom-'));
  try {
    run('npm', ['pack', '--ignore-scripts', '--pack-destination', scratch]);
    const packed = run('tar', ['-xOzf', join(scratch, readdirSync(scratch)[0]), 'package/sbom.cdx.json']);
    assert.equal(packed, text, 'The packed dependency list is not the one just written.');
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
  assert.equal(sbom.bomFormat, 'CycloneDX');
  assert.equal(sbom.metadata.component.purl, `pkg:npm/${name}@${version}`);
  const listed = new Set(sbom.components.map((component) => component.purl));
  const lock = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8'));
  const locked = Object.entries(lock.packages).filter(([path, entry]) => path && !entry.dev && !entry.optional && !entry.devOptional);
  const missing = locked.map(([path, entry]) => `pkg:npm/${path.split('node_modules/').pop().replace('@', '%40')}@${entry.version}`)
    .filter((purl) => !listed.has(purl));
  assert.deepEqual(missing, [], 'Runtime dependencies missing from the list.');
  console.log(`The package carries its dependency list: ${sbom.components.length} packages.`);
}

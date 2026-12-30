// Writes sbom.cdx.json, the list of runtime dependencies shipped in the npm package.
// Always check the archive because npm silently skips missing files.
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
const output = join(root, 'sbom.cdx.json');
// A failed run must not leave an earlier list available to npm pack.
rmSync(output, { force: true });
const { name, version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));

const sbom = JSON.parse(run('npm', ['sbom', '--no-package-lock-only', '--sbom-format', 'cyclonedx', '--sbom-type', 'library', '--omit', 'dev']));
// npm before 12 writes the name of the folder here, not of the package.
sbom.metadata.component.name = name;
// npm 10 repeats a package that is installed in two places. The format wants each one once.
const once = (items, key) => [...new Map(items.map((item) => [item[key], item])).values()];
sbom.components = once(sbom.components, 'bom-ref');
sbom.dependencies = once(sbom.dependencies, 'ref');

assert.equal(sbom.bomFormat, 'CycloneDX');
assert.equal(sbom.metadata.component.name, name);
assert.equal(sbom.metadata.component.purl, `pkg:npm/${name}@${version}`);
const lock = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8'));
const purls = (keep) => new Set(Object.entries(lock.packages).filter(([path, entry]) => path && keep(entry))
  .map(([path, entry]) => `pkg:npm/${(entry.name ?? path.split('node_modules/').pop()).replace('@', '%40')}@${entry.version}`));
const listed = sbom.components.map((component) => component.purl);
const missing = [...purls((entry) => !entry.dev && !entry.optional && !entry.devOptional)].filter((purl) => !listed.includes(purl));
assert.deepEqual(missing, [], 'Runtime dependencies missing from the list.');
const shipped = purls((entry) => !entry.dev);
assert.deepEqual(listed.filter((purl) => !shipped.has(purl)), [], 'The list names packages that are not runtime dependencies.');
assert.equal(new Set(listed).size, listed.length, 'A package is listed twice.');

const text = `${JSON.stringify(sbom, null, 2)}\n`;
const scratch = mkdtempSync(join(tmpdir(), 'zipviz-sbom-'));
try {
  writeFileSync(output, text);
  // Even a dry run needs a temporary archive to inspect. This only packs locally.
  run('npm', ['pack', '--no-dry-run', '--ignore-scripts', '--pack-destination', scratch]);
  const packed = run('tar', ['-xOzf', join(scratch, readdirSync(scratch)[0]), 'package/sbom.cdx.json']);
  assert.equal(packed, text, 'The packed dependency list is not the one just written.');
} catch (error) {
  rmSync(output, { force: true });
  throw error;
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
console.log(`The package carries its dependency list: ${sbom.components.length} packages.`);

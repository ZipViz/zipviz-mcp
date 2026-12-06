// Build and inspect a truly unsigned, non-distributable fixture on macOS.
// This never executes the fixture, signs code, submits to Apple or reads a keychain.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

if (process.platform !== 'darwin') throw new Error('Unsigned native packaging smoke requires macOS.');
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const arch = process.arch === 'arm64' ? 'arm64' : process.arch === 'x64' ? 'x86_64' : undefined;
assert.ok(arch, 'Unsupported smoke-test architecture.');
const scratch = mkdtempSync(join(realpathSync(tmpdir()), 'zipviz-unsigned-packaging-'));
chmodSync(scratch, 0o700);
const env = { ...process.env, CLANG_MODULE_CACHE_PATH: join(scratch, 'clang-cache'), SWIFTPM_MODULECACHE_OVERRIDE: join(scratch, 'swift-cache') };
const run = (command, args, input) => execFileSync(command, args, {
  cwd: root, env, input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'],
  timeout: 180000, maxBuffer: 4 * 1024 * 1024,
});
try {
  const executable = join(scratch, 'packaging-fixture');
  run('/usr/bin/xcrun', ['swiftc', join(root, 'tests/fixtures/macos-packaging.swift'),
    '-module-cache-path', join(scratch, 'swift-cache'), '-Xlinker', '-no_adhoc_codesign', '-o', executable]);
  const bundle = join(scratch, 'ZipVizSignerFixture.app');
  const cli = join(root, 'scripts/macos-signer/package.mjs');
  const built = JSON.parse(run(process.execPath, [cli, 'build', '--executable', executable,
    '--output', bundle, '--version', '0.0.0', '--team-id', 'ABCDE12345', '--arch', arch, '--fixture']));
  const verified = JSON.parse(run(process.execPath, [cli, 'verify', '--bundle', bundle, '--fixture']));
  for (const result of [built, verified]) {
    assert.equal(result.mode, 'unsigned');
    assert.equal(result.fixture, true);
    assert.equal(result.bundleIdentifier, 'ai.zipviz.signer.fixture');
    assert.equal(result.signaturePresent, false);
    assert.deepEqual(result.architectures, [arch]);
  }
  run('/usr/bin/plutil', ['-lint', join(bundle, 'Contents/Info.plist')]);
  assert.equal(run('/usr/bin/xcrun', ['lipo', '-archs', join(bundle, 'Contents/MacOS/zipviz-signer')]).trim(), arch);
  const loadCommands = run('/usr/bin/xcrun', ['otool', '-l', join(bundle, 'Contents/MacOS/zipviz-signer')]);
  assert.doesNotMatch(loadCommands, /\bLC_CODE_SIGNATURE\b/);
  const info = readFileSync(join(bundle, 'Contents/Info.plist'), 'utf8');
  assert.match(info, /ai\.zipviz\.signer\.fixture/);

  // Exercise actual plistlib date/data handling, without a real profile or certificate.
  const xml = run('/usr/bin/python3', ['-c', 'import datetime,plistlib,sys; sys.stdout.buffer.write(plistlib.dumps({"ExpirationDate":datetime.datetime(2040,1,1),"DeveloperCertificates":[b"public-certificate-fixture"]}))']);
  const decoded = JSON.parse(run('/usr/bin/python3', [join(root, 'scripts/macos-signer/decode-plist.py')], xml));
  assert.match(JSON.stringify(decoded.ExpirationDate), /2040-01-01/);
  assert.ok(JSON.stringify(decoded.DeveloperCertificates).includes(Buffer.from('public-certificate-fixture').toString('base64')));

  console.log(JSON.stringify({ result: 'passed', mode: 'unsigned', fixture: true, architectures: [arch],
    signaturePresent: false, plistDateDataDecoded: true, productionSignerHostTested: false,
    signingPerformed: false, notarizationPerformed: false, keychainAccessPerformed: false }));
} finally {
  rmSync(scratch, { recursive: true, force: true });
}

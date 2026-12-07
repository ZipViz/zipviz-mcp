#!/usr/bin/env node
// Test-only adapter rehearsal. Never imported by the distributed plugin or signer.
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { constants } from 'node:fs';
import { mkdir, mkdtemp, open, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { build } from 'esbuild';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const script = fileURLToPath(import.meta.url);
const message = 'Fixture-only two-machine rehearsal.\nExact bytes: café 🧪';
const maxFile = 32768;
const subjects = {
  a: { domain: 'machine-a.example.viz', ref: 'a'.repeat(64) },
  b: { domain: 'machine-b.example.viz', ref: 'b'.repeat(64) },
};
const subject = machine => ({ platformId: 'buzz', platformOwnerRef: 'f'.repeat(64), platformAgentRef: subjects[machine].ref });
const exact = (value, keys) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === keys.length && Object.keys(value).every(key => keys.includes(key));
const hash = value => createHash('sha256').update(value).digest('hex');
const environment = () => ({ PATH: process.env.PATH ?? '/usr/bin:/bin', TMPDIR: tmpdir() });

function argumentsFor(argv) {
  const [command, ...rest] = argv;
  if (!['sign', 'verify', 'dry-run'].includes(command)) throw new Error('Use sign, verify or dry-run.');
  const options = {};
  for (let index = 0; index < rest.length; index++) {
    const key = rest[index];
    if (key === '--native-core' && command !== 'verify' && !options.native) { options.native = true; continue; }
    if (!['--out', '--input', '--machine'].includes(key) || options[key] !== undefined || !rest[index + 1] || rest[index + 1].startsWith('--')) throw new Error('Invalid arguments.');
    options[key] = rest[++index];
  }
  const allowed = command === 'verify' ? ['--input'] : command === 'sign' ? ['--out', '--machine', 'native'] : ['--out', 'native'];
  if (Object.keys(options).some(key => !allowed.includes(key)) || allowed.filter(key => key !== 'native').some(key => !options[key])) throw new Error('Invalid arguments.');
  if (command === 'sign' && !['a', 'b'].includes(options['--machine'])) throw new Error('Machine must be a or b.');
  return { command, options };
}

async function boundedJSON(path) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size > maxFile) throw new Error('Invalid fixture file.');
    const buffer = Buffer.alloc(maxFile + 1);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    if (bytesRead > maxFile) throw new Error('Invalid fixture file.');
    return JSON.parse(buffer.subarray(0, bytesRead).toString('utf8'));
  } finally { await handle.close(); }
}

function validateBundle(bundle) {
  assert(exact(bundle, ['format', 'fixtureOnly', 'signer', 'domain', 'publicKey', 'message', 'timestamp', 'signature', 'signing_version']));
  assert.equal(bundle.format, 'zipviz-two-machine-fixture-v1');
  assert.equal(bundle.fixtureOnly, true);
  assert(['protocol-double', 'native-core-memory-ports'].includes(bundle.signer));
  assert(Object.values(subjects).some(value => value.domain === bundle.domain));
  assert.equal(typeof bundle.message, 'string');
  assert(Buffer.byteLength(bundle.message) <= 4096);
  assert.match(bundle.publicKey, /^[a-f0-9]{64}$/);
  assert.equal(bundle.signing_version, 1);
  assert.equal(new Date(bundle.timestamp).toISOString(), bundle.timestamp);
  assert.equal(Buffer.from(bundle.signature, 'base64').length, 64);
  assert.equal(Buffer.from(bundle.signature, 'base64').toString('base64'), bundle.signature);
}

async function fixturePlugin(scratch) {
  // Separate, temporary test bundle; production catalog and plugin stay untouched.
  const built = await build({ stdin: { contents: `export { apply } from './integrations/buzz/plugin-source.ts'; export { canonicalMessageV1 } from './src/core/message-v1.ts';`, resolveDir: root, loader: 'ts' },
    bundle: true, platform: 'browser', format: 'esm', target: 'es2022', write: false,
    define: { __ZIPVIZ_SIGNER_ARTIFACTS__: JSON.stringify([{ target: 'Darwin arm64', id: 'zipviz-signer-darwin-arm64' }]) } });
  const path = join(scratch, 'fixture-plugin.mjs');
  await writeFile(path, built.outputFiles[0].text, { flag: 'wx', mode: 0o600 });
  return { ...await import(pathToFileURL(path).href), fixtureBundleSha256: hash(built.outputFiles[0].text) };
}

async function nativeFixture(scratch) {
  if (process.platform !== 'darwin') throw new Error('Native-core fixtures require macOS with Swift.');
  const args = ['build', '--package-path', join(root, 'native/SignerHost'), '--scratch-path', join(scratch, 'swift'),
    '--disable-keychain', '--disable-netrc', '--product', 'signer-rehearsal-fixture'];
  const run = extra => execFileSync('/usr/bin/swift', [...args, ...extra], { cwd: root, env: environment(), encoding: 'utf8', timeout: 300000, maxBuffer: 4 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });
  run([]);
  return join(run(['--show-bin-path']).trim(), 'signer-rehearsal-fixture');
}

function fixtureHost(plugin, machine, signerCommand, bundle) {
  const tools = new Map();
  const ref = subjects[machine].ref;
  const agent = { key: `${ref}@fixture.example`, pubkey: ref, owner: 'f'.repeat(64), relay: 'wss://fixture.example', place: 'here' };
  const operations = [];
  let cleanup = () => {};
  let descriptor;
  let fixtureRequests = 0;
  const request = async input => {
    fixtureRequests++;
    assert(bundle, 'Signing must not request the network.');
    assert.equal(input.url, 'https://api.zipviz.ai/v1/verify');
    assert.equal(input.method, 'POST');
    const body = JSON.parse(input.body);
    assert(exact(body, ['from', 'message', 'timestamp', 'signature']));
    assert(Object.values(subjects).some(value => value.domain === body.from));
    const age = Math.abs(Date.now() - Date.parse(body.timestamp));
    if (!Number.isFinite(age) || age > 300000) return { status: 400, headers: {}, body: JSON.stringify({ verified: false, code: 'E_STALE', error: 'Fixture timestamp expired.' }) };
    const publicKey = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(bundle.publicKey, 'hex')]), format: 'der', type: 'spki' });
    const verified = body.from === bundle.domain && verifySignature(null, Buffer.from(plugin.canonicalMessageV1(body)), publicKey, Buffer.from(body.signature, 'base64'));
    return { status: 200, headers: {}, body: JSON.stringify(verified
      ? { verified: true, identity: body.from, signing_version: 1, freshness_checked: true, blue_tick: null, reputation: null }
      : { verified: false, code: 'E_SIG_MISMATCH', error: 'Fixture signature mismatch.' }) };
  };
  plugin.apply({ host: { request, runCommand: async id => { assert.equal(id, 'zipviz-platform'); return 'Darwin arm64'; },
    async spawn(id, options) {
      assert.equal(id, 'zipviz-signer-darwin-arm64'); assert.deepEqual(options.args, ['--stdio']);
      assert(signerCommand, 'Verification cannot launch a signer.');
      const child = spawn(signerCommand.command, [...signerCommand.args, '--machine', machine], { cwd: root, env: environment(), stdio: ['pipe', 'pipe', 'pipe', 'pipe'] });
      const timer = setTimeout(() => child.kill('SIGKILL'), 15000);
      const exited = new Promise(resolveExit => { child.once('exit', code => { clearTimeout(timer); resolveExit(code); }); child.once('error', () => { clearTimeout(timer); resolveExit(1); }); });
      let publicOutput = '';
      descriptor = new Promise((resolveDescriptor, reject) => {
        child.stdio[3].setEncoding('utf8');
        child.stdio[3].on('data', chunk => {
          publicOutput += chunk;
          if (publicOutput.length > 2048) { child.kill('SIGKILL'); reject(new Error('Invalid public fixture descriptor.')); }
        });
        child.stdio[3].once('end', () => { try { resolveDescriptor(JSON.parse(publicOutput)); } catch { reject(new Error('Missing public fixture descriptor.')); } });
        child.once('error', reject);
      });
      // Do not leak provider/compiler text or allow unbounded captured stderr.
      child.stderr.resume();
      child.stdout.setEncoding('utf8'); child.stdout.on('data', options.onStdout);
      return { exited, async kill() { child.kill('SIGKILL'); await exited; },
        async write(line) {
          operations.push(JSON.parse(line).op);
          await new Promise((resolveWrite, reject) => child.stdin.write(line, error => error ? reject(error) : resolveWrite()));
        } };
    } },
    effect(start) { cleanup = start(); }, react: { createElement() { return null; } },
    agents: { addTool(tool) { tools.set(tool.name, tool); }, addInstructions() {}, registerTab() {},
      snapshot: () => ({ status: 'ready', running: [agent] }),
      memberships: () => [{ key: agent.key, origin: 'https://fixture.example', connected: true }] } });
  return { operations, cleanup: () => cleanup(), descriptor: () => descriptor, fixtureRequests: () => fixtureRequests,
    call: (name, args) => tools.get(name).call({ key: agent.key, pubkey: ref, owner: agent.owner }, {}, args) };
}

async function sign(machine, out, native, plugin, scratch) {
  await mkdir(out, { mode: 0o700 }); // Exclusive directory: never overwrite an existing run.
  const command = native ? { command: await nativeFixture(scratch), args: [] }
    : { command: process.execPath, args: [join(root, 'scripts/rehearsal/protocol-signer.mjs')] };
  const host = fixtureHost(plugin, machine, command);
  try {
    const timestamp = new Date().toISOString();
    const receipt = JSON.parse(await host.call('zipviz_sign_message', { message, timestamp, viz_domain: subjects[machine].domain }));
    assert.equal(receipt.signing_version, 1);
    assert.equal(receipt.viz_domain, subjects[machine].domain);
    const descriptor = await host.descriptor();
    assert(exact(descriptor, ['domain', 'publicKey']));
    assert.equal(descriptor.domain, receipt.viz_domain);
    const bundle = { format: 'zipviz-two-machine-fixture-v1', fixtureOnly: true, signer: native ? 'native-core-memory-ports' : 'protocol-double',
      domain: receipt.viz_domain, publicKey: descriptor.publicKey, message, timestamp: receipt.timestamp, signature: receipt.signature, signing_version: receipt.signing_version };
    validateBundle(bundle);
    assert.deepEqual(host.operations, ['prepare-message', 'commit-message']);
    assert.equal(host.fixtureRequests(), 0);
    const content = JSON.stringify(bundle, null, 2) + '\n';
    await writeFile(join(out, 'transfer.json'), content, { flag: 'wx', mode: 0o600 });
    return { machine, signer: bundle.signer, domain: bundle.domain, transferSha256: hash(content), publicKey: bundle.publicKey,
      signerOperations: host.operations, networkRequests: 0 };
  } finally { host.cleanup(); }
}

async function verify(input, plugin) {
  const bundle = await boundedJSON(input);
  validateBundle(bundle);
  const host = fixtureHost(plugin, bundle.domain === subjects.a.domain ? 'b' : 'a', undefined, bundle);
  try {
    const args = { domain: bundle.domain, message: bundle.message, timestamp: bundle.timestamp, signature: bundle.signature };
    const result = JSON.parse(await host.call('zipviz_verify', args));
    assert.equal(result.verified, true, 'Fixture signature/freshness verification failed.');
    assert.equal(result.signing_version, 1);
    const changed = JSON.parse(await host.call('zipviz_verify', { ...args, message: args.message + '\nALTERED' }));
    assert.equal(changed.verified, false);
    assert.equal(changed.code, 'E_SIG_MISMATCH');
    assert.deepEqual(host.operations, []);
    assert.equal(host.fixtureRequests(), 2);
    return { result: 'passed', domain: bundle.domain, signer: bundle.signer, verified: true, alteredMessageRejected: true,
      publicKey: bundle.publicKey, networkRequests: 0, fixtureVerifierRequests: host.fixtureRequests() };
  } finally { host.cleanup(); }
}

async function main() {
  const { command, options } = argumentsFor(process.argv.slice(2));
  const scratch = await mkdtemp(join(tmpdir(), 'zipviz-rehearsal-'));
  try {
    const plugin = await fixturePlugin(scratch);
    if (command === 'verify') return await verify(resolve(options['--input']), plugin);
    const out = resolve(options['--out']);
    if (command === 'sign') return await sign(options['--machine'], out, !!options.native, plugin, scratch);
    await mkdir(out, { mode: 0o700 });
    const directions = [];
    for (const machine of ['a', 'b']) {
      const folder = join(out, `machine-${machine}`);
      const signed = await sign(machine, folder, !!options.native, plugin, scratch);
      // A fresh process reads only the transferred public fixture, as on the peer.
      const checked = JSON.parse(execFileSync(process.execPath, [script, 'verify', '--input', join(folder, 'transfer.json')],
        { cwd: root, env: environment(), encoding: 'utf8', timeout: 30000, maxBuffer: maxFile }));
      directions.push({ from: machine, to: machine === 'a' ? 'b' : 'a', ...signed, ...checked });
    }
    const report = { result: 'passed', fixtureOnly: true, physicalMachines: 1, buzzHost: 'fake',
      signer: options.native ? 'native-core-memory-ports' : 'protocol-double', recordedAt: new Date().toISOString(),
      node: process.version, platform: process.platform, networkRequests: 0,
      fixtureBundleSha256: plugin.fixtureBundleSha256,
      sourceFilesSha256: Object.fromEntries(await Promise.all([
        'scripts/two-machine-rehearsal.mjs', 'scripts/rehearsal/protocol-signer.mjs',
        'native/SignerHost/Tests/SignerRehearsalFixture/Fixture.swift',
        'native/SignerHost/Sources/SignerHostCore/NativeSignerHost.swift',
      ].map(async path => [path, hash(await readFile(join(root, path)))]))),
      productionCatalogEntries: JSON.parse(await readFile(join(root, 'integrations/buzz/signer-artifacts.json'), 'utf8')).length,
      directions, limitations: ['No real Buzz process, native owner UI, Keychain or protected installation exercised.', 'One physical machine; peer verification uses fresh local processes.', 'Fixture keys are self-asserted, not registry identities.'] };
    assert.equal(report.productionCatalogEntries, 0);
    await writeFile(join(out, 'dry-run.json'), JSON.stringify(report, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    return report;
  } finally { await rm(scratch, { recursive: true, force: true }); }
}

main().then(result => console.log(JSON.stringify(result, null, 2)), () => {
  console.error('Fixture rehearsal failed. Check arguments, output location, receipt freshness and fixture contents.');
  process.exitCode = 1;
});

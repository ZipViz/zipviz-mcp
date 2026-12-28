#!/usr/bin/env node
// Sign-up rehearsal on test identities. Test-only: never imported by the package or
// the signer, and not in the published files.
//
// Every route runs against a fake registry inside the rehearsal. There is no live
// mode and no option to name a registry: a run against the live registry, or any
// new test-name registration, needs the CTO's explicit OK first and is a separate
// change. See docs/signup-rehearsal.md.
//
//   node scripts/signup-rehearsal.mjs list
//   node scripts/signup-rehearsal.mjs dry-run --out <new folder> [--route <id>]
//   node scripts/signup-rehearsal.mjs verify --input <transfer.json>
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { constants } from 'node:fs';
import { mkdir, mkdtemp, open, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { build } from 'esbuild';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const script = fileURLToPath(import.meta.url);
const maxFile = 32768;
const OWNER_EMAIL = 'owner@rehearsal.example';
const NAMES = 'Synthetic rh-<base>-<random>.z.viz names on the loopback fake registry. Never registered.';

/** Unproven on every route, whatever this run shows. */
const UNPROVEN = [
  'The real Mac Keychain and Touch ID: the Mac app route used a stand-in in its own process.',
  'A signed, notarized and installed Mac app.',
  'The real server signer: it is private until the security scan and the patent check, so the server route used a stand-in.',
  'A real Linux keyring and Windows Credential Manager: the OS password store route used a fake keyring.',
  'The live registry, real owner approval on zipviz.ai and real names: the registry was a loopback fake on this machine.',
  'Two physical machines: "verify on the other machine" ran in a fresh local process.',
];

const ROUTES = [
  { id: 'server-signer-mcp', status: 'scripted', title: 'Server route, plain MCP host',
    unproven: ['The real server signer process, its install and its admin-only key file.'] },
  { id: 'mac-signer', status: 'scripted', title: 'Mac route (reports mac-app), through the MCP tools',
    unproven: ['The native Mac core, the Keychain, Touch ID and the Buzz plugin: see mac-native-core.'] },
  { id: 'os-store-linux', status: 'scripted', title: 'OS password store on Linux, fake keyring',
    unproven: ['A real Linux desktop keyring.'] },
  { id: 'fresh-start', status: 'scripted', title: 'Fresh start for a key that may have leaked',
    unproven: ['Retiring the leaked name on the registry is not part of this run.'] },
  { id: 'no-signer', status: 'scripted', title: 'No signer means no sign-up',
    unproven: [] },
  { id: 'server-signer-real', status: 'private', title: 'Server route with the real server signer', result: 'passed', privateRef: 'f56f19ba',
    reason: 'Rehearsed privately: the real server signer is private until the security scan. Same steps against a loopback fake registry, with no network; the record stays private. This public run keeps the stand-in.' },
  { id: 'mac-native-core', status: 'pending', title: 'Mac route with the Buzz plugin and the native core',
    reason: 'Needs macOS with Swift: an unsigned local build of the native sign-up core with memory-only ports. Runs on a Mac in step 2.' },
  { id: 'server-band-langchain', status: 'pending', title: 'Server route with Band or LangChain',
    reason: 'Neither adapter is on main yet. Scripted when the first one lands.' },
  { id: 'os-store-windows', status: 'pending', title: 'OS password store on Windows',
    reason: 'Needs a Windows test machine agreed first.' },
  { id: 'short-lived-key', status: 'scripted', title: 'Hosted agent signs with a short-lived key until it ends',
    unproven: ['The owner approved from the OS password store route. The Mac app and the server signer grant operations are not exercised here.',
      'The short-lived key is kept on the agent side, so the agent can read it. That is the accepted weakness of this route.',
      'Revoking a short-lived key.'] },
  { id: 'hand-over', status: 'pending', title: 'Key hand-over from a key file to a signer-made key',
    reason: 'The hand-over change is not merged yet, in either repository. Scripted when it lands.' },
  { id: 'buzz-link', status: 'scripted', title: 'Buzz Link: co-signed Nostr proof through the signer',
    unproven: ['The Buzz agent half: its BIP-340 signature is synthetic, and the fake registry does not check it.',
      'The real Buzz host and the native Mac signer link operation: stand-ins ran the plugin-side flow.',
      'Revoking a link.'] },
  { id: 'ans-link', status: 'pending', title: 'ANS link on a signer-made identity',
    reason: 'The ANS link is checked by the registry, which is not in this repository. The public contract vectors already refuse an ANS register or choose.' },
  { id: 'zipviz-join', status: 'pending', title: 'zipviz join from the command line',
    reason: 'Lives in the zipviz-cli repository; its run is scripted there against the same fake registry shape.' },
];

const exact = (value, keys) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === keys.length && Object.keys(value).every(key => keys.includes(key));
const environment = home => ({ PATH: process.env.PATH ?? '/usr/bin:/bin', TMPDIR: tmpdir(), ...(home ? { HOME: home } : {}) });

function argumentsFor(argv) {
  const [command, ...rest] = argv;
  const allowed = { list: [], 'dry-run': ['--out', '--route'], verify: ['--input'] }[command];
  if (!allowed) throw new Error('Use list, dry-run or verify.');
  const options = {};
  for (let index = 0; index < rest.length; index += 2) {
    const [key, value] = [rest[index], rest[index + 1]];
    if (!allowed.includes(key) || options[key] !== undefined || !value || value.startsWith('--')) throw new Error('Invalid arguments.');
    options[key] = value;
  }
  if (command === 'dry-run' && !options['--out']) throw new Error('Invalid arguments.');
  if (command === 'verify' && !options['--input']) throw new Error('Invalid arguments.');
  if (options['--route'] && !ROUTES.some(route => route.id === options['--route'] && route.status === 'scripted')) throw new Error('Not a scripted route.');
  return { command, options };
}

async function harness(scratch) {
  const outfile = join(scratch, 'signup-harness.mjs');
  await build({ entryPoints: [join(root, 'scripts/rehearsal/signup-harness.ts')], bundle: true, platform: 'node', format: 'esm',
    target: 'node22', outfile, logLevel: 'silent',
    banner: { js: "import { createRequire as __rehearsalRequire } from 'node:module'; const require = __rehearsalRequire(import.meta.url);" } });
  return outfile;
}

async function boundedJSON(path) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size > maxFile) throw new Error('Invalid file.');
    const buffer = Buffer.alloc(maxFile + 1);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    return JSON.parse(buffer.subarray(0, bytesRead).toString('utf8'));
  } finally { await handle.close(); }
}

function validateTransfer(transfer) {
  assert(transfer && typeof transfer === 'object');
  if (transfer.format === 'zipviz-signup-rehearsal-link-v1') {
    assert(exact(transfer, ['format', 'fixtureOnly', 'domain', 'publicKey', 'statement', 'ed25519_sig', 'nostr_event']));
    assert.equal(transfer.fixtureOnly, true);
    assert.match(transfer.domain, /^rh-[a-z]{1,6}-[a-z0-9]{5}\.z\.viz$/);
    assert.match(transfer.publicKey, /^[0-9a-f]{64}$/);
    assert.equal(typeof transfer.statement, 'string');
    assert(Buffer.byteLength(transfer.statement) <= 1024);
    assert.match(transfer.ed25519_sig, /^[0-9a-f]{128}$/);
    assert(exact(transfer.nostr_event, ['id', 'pubkey', 'created_at', 'kind', 'tags', 'content', 'sig']));
    return;
  }
  const session = 'card' in transfer;
  assert(exact(transfer, ['format', 'fixtureOnly', 'domain', 'publicKey', 'message', 'timestamp', 'signature', 'signing_version',
    ...(session ? ['card'] : [])]));
  assert.equal(transfer.format, 'zipviz-signup-rehearsal-transfer-v1');
  assert.equal(transfer.fixtureOnly, true);
  assert.match(transfer.domain, /^rh-[a-z]{1,6}-[a-z0-9]{5}\.z\.viz$/);
  assert.match(transfer.publicKey, /^[0-9a-f]{64}$/);
  if (session) {
    assert(transfer.card && typeof transfer.card === 'object' && !Array.isArray(transfer.card));
    assert.equal(transfer.card.domain, transfer.domain);
    assert.notEqual(transfer.card.public_key, transfer.publicKey);
  }
  assert.equal(typeof transfer.message, 'string');
  assert(Buffer.byteLength(transfer.message) <= 4096);
  assert.equal(new Date(transfer.timestamp).toISOString(), transfer.timestamp);
  assert.equal(Buffer.from(transfer.signature, 'base64').length, 64);
  assert.equal(Buffer.from(transfer.signature, 'base64').toString('base64'), transfer.signature);
  assert.equal(transfer.signing_version, 1);
}

/** Verifies a transfer file with public data only, as the other machine would. */
async function verify(input, bundle) {
  const transfer = await boundedJSON(input);
  validateTransfer(transfer);
  const { canonicalMessageV1, liveSessionKeys, nostrEventSerialization } = await import(pathToFileURL(bundle).href);
  if (transfer.format === 'zipviz-signup-rehearsal-link-v1') return verifyLink(transfer, nostrEventSerialization);
  const key = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(transfer.publicKey, 'hex')]), format: 'der', type: 'spki' });
  const check = message => verifySignature(null, Buffer.from(canonicalMessageV1({ from: transfer.domain, message, timestamp: transfer.timestamp })),
    key, Buffer.from(transfer.signature, 'base64'));
  // A short-lived key counts only if the card carries a live grant for it, signed by the owner key, for message-v1.
  const granted = !transfer.card || liveSessionKeys(transfer.card, transfer.domain, Date.parse(transfer.timestamp))
    .some(k => k.publicKey === transfer.publicKey && k.purposes.includes('message-v1'));
  const verified = granted && check(transfer.message);
  const tamperedRejected = !check(transfer.message + '\nALTERED');
  assert(verified && tamperedRejected);
  return { result: 'passed', domain: transfer.domain, verified, tamperedRejected, freshProcess: true, networkRequests: 0,
    checkedAgainst: transfer.card ? 'card grant' : 'public key' };
}

/** Buzz Link evidence: the .viz half against the name's key, and the agent half's event bound to the same statement. */
function verifyLink(transfer, nostrEventSerialization) {
  const key = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(transfer.publicKey, 'hex')]), format: 'der', type: 'spki' });
  const event = transfer.nostr_event;
  const check = statement => {
    const parts = statement.split(':');
    return parts.length === 13 && parts.slice(0, 5).join(':') === 'zipviz:identity-link:v2:link:api.zipviz.ai' &&
      parts[5] === transfer.domain && parts[6] === transfer.publicKey && parts[7] === event.pubkey &&
      event.content === statement && createHash('sha256').update(nostrEventSerialization(event)).digest('hex') === event.id &&
      verifySignature(null, Buffer.from(statement), key, Buffer.from(transfer.ed25519_sig, 'hex'));
  };
  const verified = check(transfer.statement);
  const parts = transfer.statement.split(':');
  parts[10] = String(Number(parts[10]) + 1); // a changed generation
  const tamperedRejected = !check(parts.join(':'));
  assert(verified && tamperedRejected);
  return { result: 'passed', domain: transfer.domain, verified, tamperedRejected, freshProcess: true, networkRequests: 0,
    checkedAgainst: 'both halves' };
}

/** Every encoding to search for: private key canaries, the owner's address, and any PEM private key. */
function scanText(text, canaries) {
  let privateKeyMatches = 0;
  for (const value of canaries) if (value && text.includes(value)) privateKeyMatches++;
  if (/PRIVATE KEY/.test(text)) privateKeyMatches++;
  return { privateKeyMatches, ownerEmailMatches: text.includes(OWNER_EMAIL) ? 1 : 0 };
}

async function filesUnder(dir) {
  const found = [];
  let entries;
  try { entries = await readdir(dir, { withFileTypes: true }); } catch { return found; }
  for (const entry of entries) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) found.push(...await filesUnder(path)); else found.push(path);
  }
  return found;
}

function runChild(args, home) {
  return new Promise((resolveRun, reject) => {
    const child = spawn(process.execPath, args, { cwd: root, env: { ...environment(home), ZIPVIZ_REHEARSAL_ROOT: root }, stdio: ['ignore', 'pipe', 'pipe', 'pipe'] });
    const timer = setTimeout(() => child.kill('SIGKILL'), 60000);
    let stdout = '', stderr = '', side = '';
    child.stdout.setEncoding('utf8'); child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.setEncoding('utf8'); child.stderr.on('data', chunk => { stderr += chunk; });
    child.stdio[3].setEncoding('utf8'); child.stdio[3].on('data', chunk => { side += chunk; });
    child.once('error', reject);
    child.once('close', code => {
      clearTimeout(timer);
      const canaries = side.split('\n').filter(Boolean).flatMap(line => JSON.parse(line).canary);
      resolveRun({ code, stdout, stderr, canaries });
    });
  });
}

async function runRoute(route, out, bundle) {
  const home = await mkdtemp(join(tmpdir(), 'zipviz-signup-home-'));
  try {
    const folder = join(out, route.id);
    await mkdir(folder, { mode: 0o700 });
    const ran = await runChild([bundle, route.id], home);
    await writeFile(join(folder, 'run.log'), `exit ${ran.code}\n${ran.stdout}${ran.stderr}`, { flag: 'wx', mode: 0o600 });
    if (ran.code !== 0) throw new Error(`Route ${route.id} failed.`);
    const result = JSON.parse(ran.stdout.trim().split('\n').at(-1));
    const steps = [...(result.steps ?? [])];
    let verification;
    if (result.transfer) {
      validateTransfer(result.transfer);
      const transferPath = join(folder, 'transfer.json');
      await writeFile(transferPath, JSON.stringify(result.transfer, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
      // A fresh process reads only the public transfer file, as the other machine would.
      const checked = await runChild([script, 'verify', '--input', transferPath]);
      await writeFile(join(folder, 'verify.log'), `exit ${checked.code}\n${checked.stdout}${checked.stderr}`, { flag: 'wx', mode: 0o600 });
      verification = checked.code === 0 ? JSON.parse(checked.stdout) : { verified: false, tamperedRejected: false, freshProcess: true };
      steps.push({ step: 'verify', ok: verification.verified === true }, { step: 'tampered', ok: verification.tamperedRejected === true });
      if ('ended' in result) steps.push({ step: 'ended', ok: result.ended === true });
      if (!steps.every(step => step.ok)) throw new Error(`Route ${route.id} did not verify.`);
    }
    const homeFiles = await filesUnder(home);
    const record = {
      format: 'zipviz-signup-rehearsal-v1', fixtureOnly: true, route: route.id, title: route.title, result: 'passed',
      registry: 'loopback-fake', registryAddress: '127.0.0.1', names: NAMES, physicalMachines: 1, node: process.version, os: process.platform,
      ...(result.routeTaken ? { routeTaken: result.routeTaken, custodyReported: result.custodyReported, domain: result.domain,
        publicKey: result.publicKey, keyFingerprint: result.keyFingerprint } : {}),
      ...(result.signerOperations ? { signerOperations: result.signerOperations } : {}),
      ...(result.keyringOperations ? { keyringOperations: result.keyringOperations } : {}),
      ...(result.freshStart ? { freshStart: result.freshStart } : {}),
      ...(result.keyKind ? { keyKind: result.keyKind, session: result.session } : {}),
      ...(result.link ? { link: result.link } : {}),
      ...(result.refusal ? { refusal: result.refusal } : {}),
      registryRequests: result.registryRequests,
      ...(steps.length ? { steps } : {}),
      ...(verification ? { verify: { verified: verification.verified, tamperedRejected: verification.tamperedRejected, freshProcess: true,
        ...(verification.checkedAgainst && verification.checkedAgainst !== 'public key' ? { checkedAgainst: verification.checkedAgainst } : {}) } } : {}),
      keyFilesUnderZipvizKeys: homeFiles.filter(file => file.startsWith(join(home, '.zipviz', 'keys'))).length,
      filesWritten: homeFiles.length,
      unproven: [...route.unproven, ...UNPROVEN],
    };
    if (record.keyFilesUnderZipvizKeys !== 0) throw new Error(`Route ${route.id} left a key file.`);
    await writeFile(join(folder, 'record.json'), JSON.stringify(record, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    return { record, canaries: ran.canaries };
  } finally { await rm(home, { recursive: true, force: true }); }
}

async function dryRun(out, only, bundle) {
  await mkdir(out, { mode: 0o700 }); // Exclusive: never overwrite an earlier run's evidence.
  const routes = [];
  const canaries = [];
  for (const route of ROUTES) {
    if (route.status === 'private') {
      routes.push({ route: route.id, title: route.title, status: 'private', result: route.result, privateRef: route.privateRef, reason: route.reason });
      continue;
    }
    if (route.status !== 'scripted' || (only && route.id !== only)) {
      routes.push({ route: route.id, title: route.title, status: 'not-run', reason: route.reason ?? 'Not selected for this run.' });
      continue;
    }
    const { record, canaries: found } = await runRoute(route, out, bundle);
    canaries.push(...found);
    routes.push({ route: route.id, title: route.title, status: 'passed', custodyReported: record.custodyReported ?? null });
  }
  // The search must be able to fail: prove it trips on a planted key and address first.
  // A run with no keys (no-signer alone) plants a PEM private key marker instead.
  const planted = canaries[0] ?? '-----BEGIN PRIVATE KEY-----';
  const selfTest = scanText(`log ${planted} ${OWNER_EMAIL}`, canaries);
  const selfTestTripped = selfTest.privateKeyMatches > 0 && selfTest.ownerEmailMatches > 0;
  const files = await filesUnder(out);
  const totals = { privateKeyMatches: 0, ownerEmailMatches: 0 };
  for (const file of files) {
    const found = scanText(await readFile(file, 'utf8'), canaries);
    totals.privateKeyMatches += found.privateKeyMatches; totals.ownerEmailMatches += found.ownerEmailMatches;
  }
  const summary = {
    format: 'zipviz-signup-rehearsal-summary-v1', fixtureOnly: true,
    result: totals.privateKeyMatches === 0 && totals.ownerEmailMatches === 0 && selfTestTripped ? 'passed' : 'failed',
    registry: 'loopback-fake', registryAddress: '127.0.0.1', names: NAMES, physicalMachines: 1, node: process.version, os: process.platform,
    leakScan: { scannedFiles: files.length, keysSearched: canaries.length, ...totals, selfTestTripped },
    routes, unproven: UNPROVEN,
  };
  const text = JSON.stringify(summary, null, 2) + '\n';
  const own = scanText(text, canaries);
  if (own.privateKeyMatches || own.ownerEmailMatches) summary.result = 'failed';
  await writeFile(join(out, 'summary.json'), JSON.stringify(summary, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
  if (summary.result !== 'passed') throw new Error('Leak search failed.');
  return { result: summary.result, out, routes: routes.map(({ route, status }) => ({ route, status })), leakScan: summary.leakScan };
}

async function main() {
  const { command, options } = argumentsFor(process.argv.slice(2));
  if (command === 'list') return { routes: ROUTES.map(({ id, status, title, reason, result, privateRef }) =>
    ({ id, status, title, ...(result ? { result, privateRef } : {}), ...(reason ? { reason } : {}) })) };
  const scratch = await mkdtemp(join(tmpdir(), 'zipviz-signup-rehearsal-'));
  try {
    const bundle = await harness(scratch);
    if (command === 'verify') return await verify(resolve(options['--input']), bundle);
    return await dryRun(resolve(options['--out']), options['--route'], bundle);
  } finally { await rm(scratch, { recursive: true, force: true }); }
}

main().then(result => console.log(JSON.stringify(result, null, 2)), () => {
  console.error('Sign-up rehearsal failed. Check the arguments, that the output folder is new, and the route logs.');
  process.exitCode = 1;
});

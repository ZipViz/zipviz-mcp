#!/usr/bin/env node
// Owner-run artifact staging. Credentials remain in the owner's OS services.
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { constants, createReadStream } from 'node:fs';
import { chmod, copyFile, lstat, mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { dirname, isAbsolute, join, parse, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as packaging from './package.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const certificateSHA1 = 'FBBE8452EC2BAE4806EE03C04AD97254B06C0A27';
const teamId = 'WGUXMG2GU6', notaryProfile = 'zipviz-notary';
const uuid = value => typeof value === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(value);
class ReleaseError extends Error {}
const fail = message => { throw new ReleaseError(message); };
function absolute(value) {
  if (typeof value !== 'string' || !isAbsolute(value) || resolve(value) !== value || /[\x00-\x1f\x7f]/.test(value))
    fail('Use canonical absolute paths without control characters.');
  return value;
}
function inputs(options) {
  if (!options || typeof options !== 'object' || Object.keys(options).some(key => !['version', 'stagingDir', 'provisioningProfile', 'scanApproved'].includes(key)))
    fail('Unknown release input.');
  if (typeof options.version !== 'string' || !/^\d+\.\d+\.\d+$/.test(options.version) || options.version.length > 40)
    fail('Use an explicit numeric three-part release version.');
  const stagingDir = absolute(options.stagingDir), provisioningProfile = absolute(options.provisioningProfile);
  if (stagingDir === parse(stagingDir).root || stagingDir.toLowerCase() === root.toLowerCase() || stagingDir.toLowerCase().startsWith(root.toLowerCase() + '/'))
    fail('Use a fresh staging directory outside the source checkout.');
  if (provisioningProfile.toLowerCase() === stagingDir.toLowerCase() || provisioningProfile.toLowerCase().startsWith(stagingDir.toLowerCase() + '/'))
    fail('The existing provisioning profile must be outside the fresh stage.');
  return { version: options.version, stagingDir, provisioningProfile };
}

/** Syntax and public plan only: no filesystem, tool, profile or credential access. */
export function checkRelease(options) {
  const config = inputs(options);
  return { mode: 'check', ...config, signingIdentitySHA1: certificateSHA1, teamId, notaryProfile,
    credentialsAccessed: false, commandsExecuted: 0, releaseAuthorized: false,
    releaseGate: 'Independent security clearance and explicit owner approval required; designated local GUI workstation only.',
    steps: ['compile-native', 'build-bundle', 'verify-unsigned', 'snapshot-plugin', 'sign', 'notarize-staple-assess', 'record-public-artifacts'] };
}

function runner(stage) {
  const env = { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', ...(process.env.HOME ? { HOME: process.env.HOME } : {}),
    ...(stage ? { TMPDIR: join(stage, 'tmp'), CLANG_MODULE_CACHE_PATH: join(stage, 'clang-cache'), SWIFTPM_MODULECACHE_OVERRIDE: join(stage, 'module-cache') } : {}) };
  return (file, args, input) => new Promise((resolveRun, reject) => {
    const child = execFile(file, args, { cwd: root, env, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024,
      timeout: file === '/usr/bin/swift' ? 300000 : 30 * 60 * 1000 }, (error, stdout, stderr) => {
      if (error) reject(new ReleaseError('Release tool failed; inspect the preserved stage locally.'));
      else resolveRun({ stdout, stderr });
    });
    child.stdin.on('error', () => {}); child.stdin.end(input ?? '');
  });
}

/** Tests supply facts/runners in-process; the CLI has no alternate context flags. */
export async function requireOwnerGUI(context = {}) {
  const env = context.env ?? process.env;
  const uid = context.uid ?? process.getuid?.();
  if ((context.platform ?? process.platform) !== 'darwin' || !Number.isSafeInteger(uid) || uid === 0 ||
      !(context.stdinTTY ?? process.stdin.isTTY) || !(context.stdoutTTY ?? process.stdout.isTTY) ||
      ['SSH_CONNECTION', 'SSH_CLIENT', 'SSH_TTY', 'CI'].some(key => Object.hasOwn(env, key)))
    fail('Release requires an interactive owner macOS GUI console, without SSH or CI.');
  let consoleUid;
  try { consoleUid = await (context.consoleUid ?? (async () => (await stat('/dev/console')).uid))(); }
  catch { fail('Cannot establish the owner GUI console session.'); }
  if (consoleUid !== uid) fail('The release user must own the active GUI console.');
  // This read-only session query precedes stage creation and all Apple operations.
  let result;
  try { result = await (context.run ?? runner())('/bin/launchctl', ['managername']); }
  catch { fail('Cannot establish the owner Aqua GUI session.'); }
  if (!result || result.stdout !== 'Aqua\n' && result.stdout !== 'Aqua' || result.stderr !== '')
    fail('Release requires the local Aqua GUI session.');
}

async function freshStage(path) {
  let current = parse(path).root;
  for (const part of dirname(path).slice(current.length).split('/').filter(Boolean)) {
    current = join(current, part);
    const info = await lstat(current);
    if (!info.isDirectory() || info.isSymbolicLink() || (info.mode & 0o022) && !(info.mode & 0o1000))
      fail('Unsafe or symlinked release staging ancestor.');
  }
  // mkdir is exclusive; no overwrite, resume, cleanup or permission repair.
  await mkdir(path, { mode: 0o700 });
  await chmod(path, 0o700);
  await mkdir(join(path, 'tmp'), { mode: 0o700 });
}
async function step(name, operation) {
  try { return await operation(); }
  catch (error) {
    const failure = new ReleaseError(`${name} failed; preserve the stage and reconcile locally before a new attempt.`);
    if (uuid(error?.submissionId)) failure.submissionId = error.submissionId;
    throw failure;
  }
}
async function fileHash(path) {
  const info = await lstat(path);
  if (!info.isFile() || info.isSymbolicLink()) fail('Release artifact must be a regular file.');
  const digest = createHash('sha256');
  for await (const bytes of createReadStream(path)) digest.update(bytes);
  return digest.digest('hex');
}
async function pluginSnapshot(stage) {
  const source = join(root, 'integrations/buzz');
  const catalog = JSON.parse(await readFile(join(source, 'signer-artifacts.json'), 'utf8'));
  if (!Array.isArray(catalog) || catalog.length !== 0) fail('Expected the separately reviewed empty signer catalog.');
  const destination = join(stage, 'buzz');
  await mkdir(destination, { mode: 0o700 });
  const hashes = {};
  for (const name of ['manifest.json', 'plugin.js']) {
    const file = join(source, name), info = await lstat(file);
    if (!info.isFile() || info.isSymbolicLink()) fail('Plugin snapshot must use reviewed regular files.');
    await copyFile(file, join(destination, name), constants.COPYFILE_EXCL);
    await chmod(join(destination, name), 0o600);
    hashes[name] = await fileHash(join(destination, name));
  }
  return { directory: destination, signerCatalogEntries: 0, signingEnabled: false, sha256: hashes };
}

/** Real release entry point. Never called by check mode or CI. */
export async function release(options, context = {}) {
  const config = inputs(options);
  if (options.scanApproved !== true) fail('Explicit owner approval after independent security scan clearance is required.');
  await requireOwnerGUI(context);
  const run = context.run ?? runner(config.stagingDir), operations = context.packaging ?? packaging;
  const packageContext = { run, env: context.env ?? process.env, platform: context.platform ?? process.platform };
  await step('Stage preparation', () => freshStage(config.stagingDir));
  const args = ['build', '--package-path', join(root, 'native/SignerHost'), '--scratch-path', join(config.stagingDir, 'build'),
    '--cache-path', join(config.stagingDir, 'cache'), '--config-path', join(config.stagingDir, 'config'), '--security-path', join(config.stagingDir, 'security'),
    '--disable-keychain', '--disable-netrc', '--configuration', 'release', '--disable-get-task-allow-entitlement', '--arch', 'arm64',
    '--product', 'zipviz-signer', '-Xlinker', '-no_adhoc_codesign'];
  const executable = await step('Native compilation', async () => {
    await run('/usr/bin/swift', args);
    const response = await run('/usr/bin/swift', [...args, '--show-bin-path']);
    const bin = absolute(response.stdout.trim());
    if (!bin.startsWith(join(config.stagingDir, 'build') + '/')) fail('Unexpected native compiler output location.');
    return join(bin, 'zipviz-signer');
  });
  const bundle = join(config.stagingDir, 'ZipVizSigner.app'), archive = join(config.stagingDir, 'ZipVizSigner.zip');
  await step('Bundle creation', () => operations.buildBundle({ executable, output: bundle, version: config.version, teamId, arch: 'arm64' }));
  await step('Unsigned verification', () => operations.verifyBundle({ bundle }));
  // Freeze and validate the initial unpinned plugin before any signing/submission.
  const plugin = await step('Plugin snapshot', () => pluginSnapshot(config.stagingDir));
  const common = { bundle, identity: certificateSHA1, teamId, provisioningProfile: config.provisioningProfile };
  await step('Signing', () => operations.signBundle(common, packageContext));
  const notarized = await step('Notarization', () => operations.notarizeBundle({ ...common, keychainProfile: notaryProfile, archive }, packageContext));
  if (notarized.mode !== 'notarized' || !uuid(notarized.submissionId)) fail('Missing accepted notarization result.');
  try {
    const result = { result: 'staged', version: config.version, bundle, archive, submissionId: notarized.submissionId,
      signingIdentitySHA1: certificateSHA1, teamId, notaryProfile,
      executableSha256: await fileHash(join(bundle, 'Contents/MacOS/zipviz-signer')), archiveSha256: await fileHash(archive), plugin,
      published: false, installed: false, catalogModified: false,
      runtimeAuthorization: 'Not tested; native owner consent, protected installation and Keychain custody require separate validation.' };
    await step('Public result recording', () => writeFile(join(config.stagingDir, 'release-result.json'), JSON.stringify(result, null, 2) + '\n', { flag: 'wx', mode: 0o600 }));
    return result;
  } catch (error) {
    const failure = new ReleaseError('Post-notarization recording failed; preserve the stage and reconcile the accepted submission locally.');
    failure.submissionId = notarized.submissionId;
    throw failure;
  }
}

export async function main(argv = process.argv.slice(2)) {
  const [mode, ...args] = argv, options = {};
  if (!['check', 'release'].includes(mode)) fail('Use check or release.');
  const names = { '--version': 'version', '--staging-dir': 'stagingDir', '--provisioning-profile': 'provisioningProfile' };
  for (let index = 0; index < args.length; index++) {
    const flag = args[index];
    if (flag === '--scan-approved' && mode === 'release' && !Object.hasOwn(options, 'scanApproved')) { options.scanApproved = true; continue; }
    const name = names[flag];
    if (!name || Object.hasOwn(options, name) || !args[index + 1] || args[index + 1].startsWith('--')) fail('Unknown, duplicate or missing release option.');
    options[name] = args[++index];
  }
  return mode === 'check' ? checkRelease(options) : release(options);
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().then(result => process.stdout.write(JSON.stringify(result, null, 2) + '\n')).catch(error => {
    // Never serialize system exceptions, command lines, tool output or environment.
    const message = error instanceof ReleaseError ? error.message : 'Release preparation failed; inspect the preserved stage locally.';
    process.stderr.write(JSON.stringify({ error: message, ...(uuid(error?.submissionId) ? { submissionId: error.submissionId } : {}) }) + '\n');
    process.exitCode = 1;
  });
}

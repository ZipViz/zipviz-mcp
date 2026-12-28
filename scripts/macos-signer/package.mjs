#!/usr/bin/env node
// Packaging tooling runs outside the native app. It provides no signer runtime.
import { chmod, copyFile, lstat, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { constants } from 'node:fs';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { basename, dirname, isAbsolute, join, parse, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { inspectMachO } from './macho.mjs';
const ID = 'ai.zipviz.signer', NAME = 'ZipVizSigner.app', FIXTURE_NAME = 'ZipVizSignerFixture.app';
const decoder = fileURLToPath(new URL('./decode-plist.py', import.meta.url));
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const exact = (value, keys) => record(value) && Object.keys(value).length === keys.length && Object.keys(value).every(key => keys.includes(key));
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const fail = message => { throw new Error(message); };
const validTeam = value => typeof value === 'string' && /^[A-Z0-9]{10}$/.test(value);
const validVersion = value => typeof value === 'string' && /^\d+\.\d+\.\d+$/.test(value) && value.length <= 40;
const archList = arch => arch === 'universal' ? ['arm64', 'x86_64'] : ['arm64', 'x86_64'].includes(arch) ? [arch] : fail('Specify --arch arm64, x86_64 or universal');
function absolute(value, label) {
  if (typeof value !== 'string' || !isAbsolute(value) || value !== resolve(value) || value.includes('\0'))
    fail(`Expected a canonical absolute ${label} path`);
  return value;
}
async function safePath(path, { file = false, parentOnly = false } = {}) {
  absolute(path, 'input/output');
  const target = parentOnly ? dirname(path) : path, root = parse(target).root;
  let current = root;
  for (const component of target.slice(root.length).split('/').filter(Boolean)) {
    current = join(current, component);
    const stat = await lstat(current);
    if (stat.isSymbolicLink())
      fail('Symlinked packaging paths are forbidden');
    const final = current === target;
    if (!final || !file) {
      if (!stat.isDirectory())
        fail('Packaging ancestor must be a directory');
      if ((stat.mode & 0o022) && !(stat.mode & 0o1000))
        fail('Unsafe writable packaging ancestor');
    }
    else if (!stat.isFile() || stat.nlink !== 1 || (stat.mode & 0o022))
      fail('Unsafe native executable/profile file');
  }
  if (parentOnly) {
    const parent = await lstat(target);
    if (parent.mode & 0o022)
      fail('Output parent must not be group/world writable');
  }
}
async function boundedRead(path, limit) {
  const stat = await lstat(path);
  if (!stat.isFile() || stat.size > limit)
    fail('Packaging input is invalid or oversized');
  const value = await readFile(path);
  if (value.length > limit)
    fail('Packaging input grew past its size limit');
  return value;
}
async function absent(path) {
  try {
    await lstat(path);
  }
  catch (error) {
    if (error.code === 'ENOENT')
      return;
    throw error;
  }
  fail('Output already exists; packaging never overwrites it');
}
function info(meta) {
  const name = meta.kind === 'fixture' ? 'ZipViz Signer Fixture — NON-DISTRIBUTABLE' : 'ZipViz Signer';
  const pairs = { CFBundleExecutable: 'zipviz-signer', CFBundleIdentifier: meta.bundleIdentifier, CFBundleName: name, CFBundlePackageType: 'APPL', CFBundleShortVersionString: meta.version, CFBundleVersion: meta.version, LSMinimumSystemVersion: '13.0', LSUIElement: true, ...(meta.kind === 'fixture' ? { ZipVizNonDistributable: true } : {}) };
  const escape = value => value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
  return '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>\n' + Object.entries(pairs).map(([key, value]) => `<key>${key}</key>${typeof value === 'boolean' ? '<true/>' : `<string>${escape(value)}</string>`}`).join('\n') + '\n</dict></plist>\n';
}
const metadataKeys = ['format', 'kind', 'bundleIdentifier', 'teamId', 'version', 'architectures', 'unsignedExecutableSha256'];
async function inspectBundle(options, allowSigned = false) {
  const bundle = absolute(options.bundle, 'bundle');
  await safePath(bundle);
  const contents = join(bundle, 'Contents'), resources = join(contents, 'Resources'), executable = join(contents, 'MacOS', 'zipviz-signer');
  const checkEntries = async (path, expected) => {
    await safePath(path);
    const entries = (await readdir(path)).sort();
    if (JSON.stringify(entries) !== JSON.stringify([...expected].sort()))
      fail('Unexpected bundle content');
  };
  await checkEntries(bundle, ['Contents']);
  const entries = ['Info.plist', 'MacOS', 'Resources'];
  const existing = await readdir(contents);
  if (allowSigned)
    for (const optional of ['embedded.provisionprofile', '_CodeSignature'])
      if (existing.includes(optional))
        entries.push(optional);
  await checkEntries(contents, entries);
  await checkEntries(join(contents, 'MacOS'), ['zipviz-signer']);
  await checkEntries(resources, ['package-metadata.json']);
  if (allowSigned && existing.includes('_CodeSignature')) {
    await checkEntries(join(contents, '_CodeSignature'), ['CodeResources']);
    await safePath(join(contents, '_CodeSignature', 'CodeResources'), { file: true });
  }
  if (allowSigned && existing.includes('embedded.provisionprofile'))
    await safePath(join(contents, 'embedded.provisionprofile'), { file: true });
  const metadata = join(resources, 'package-metadata.json');
  await safePath(metadata, { file: true });
  const metadataText = (await boundedRead(metadata, 8192)).toString('utf8');
  if (metadataText.length > 8192)
    fail('Package metadata is oversized');
  const meta = JSON.parse(metadataText);
  if (!exact(meta, metadataKeys) || meta.format !== 1 || !['production', 'fixture'].includes(meta.kind) || !validTeam(meta.teamId) || !validVersion(meta.version) || !Array.isArray(meta.architectures) || !/^[a-f0-9]{64}$/.test(meta.unsignedExecutableSha256))
    fail('Invalid package metadata');
  const fixture = meta.kind === 'fixture';
  if (meta.bundleIdentifier !== ID + (fixture ? '.fixture' : '') || basename(bundle) !== (fixture ? FIXTURE_NAME : NAME))
    fail('Fixture/production bundle identity mismatch');
  if (options.fixture !== undefined && options.fixture !== fixture)
    fail('Fixture mode mismatch');
  const expected = info(meta);
  await safePath(join(contents, 'Info.plist'), { file: true });
  if (await readFile(join(contents, 'Info.plist'), 'utf8') !== expected)
    fail('Bundle Info.plist changed or contains unexpected values');
  await safePath(executable, { file: true });
  const bytes = await boundedRead(executable, 128 * 1024 * 1024), inspected = inspectMachO(bytes);
  if (!fixture && bytes.includes(Buffer.from("ZIPVIZ_NON_DISTRIBUTABLE_FIXTURE")))
    fail("A non-distributable fixture cannot be relabeled as production");
  if (JSON.stringify(inspected.architectures) !== JSON.stringify(meta.architectures))
    fail('Bundle architecture changed');
  if (!allowSigned && (inspected.signaturePresent || existing.includes('_CodeSignature') || existing.includes('embedded.provisionprofile')))
    fail('Expected a genuinely unsigned bundle');
  if (!inspected.signaturePresent && hash(bytes) !== meta.unsignedExecutableSha256)
    fail('Native executable hash changed');
  return { bundle, meta, executable, ...inspected };
}
function summary(value, mode) {
  return { mode, kind: value.meta.kind, fixture: value.meta.kind === 'fixture', bundleIdentifier: value.meta.bundleIdentifier, architectures: value.architectures, arch: value.architectures, version: value.meta.version, teamId: value.meta.teamId, signaturePresent: value.signaturePresent };
}
export async function buildBundle(options) {
  const executable = absolute(options.executable, 'executable'), output = absolute(options.output, 'output');
  if (!validTeam(options.teamId) || !validVersion(options.version))
    fail('Specify an explicit 10-character team ID and numeric version');
  const architectures = archList(options.arch), fixture = options.fixture === true;
  if (basename(output) !== (fixture ? FIXTURE_NAME : NAME))
    fail('Fixture/production output must use its separate exact app name');
  if (!fixture && /fixture|(?:^|[-_.])checks?(?:$|[-_.])/i.test(basename(executable)))
    fail('A fixture or contract checker cannot be a production signer');
  if (/^(?:node(?:js)?|python(?:\d(?:\.\d+)?)?|ruby|perl|bash|sh|zsh|deno|bun|java)$/i.test(basename(executable)))
    fail('An interpreter cannot be the native signer executable');
  await safePath(executable, { file: true });
  await safePath(output, { parentOnly: true });
  await absent(output);
  const bytes = await boundedRead(executable, 128 * 1024 * 1024), native = inspectMachO(bytes);
  if (native.signaturePresent)
    fail('Input must be unsigned, including no linker ad-hoc signature');
  if (JSON.stringify(native.architectures) !== JSON.stringify(architectures))
    fail('Input architecture does not match --arch');
  if (!fixture && bytes.includes(Buffer.from('ZIPVIZ_NON_DISTRIBUTABLE_FIXTURE')))
    fail('Fixture executable cannot be packaged as production');
  const meta = { format: 1, kind: fixture ? 'fixture' : 'production', bundleIdentifier: ID + (fixture ? '.fixture' : ''), teamId: options.teamId, version: options.version, architectures, unsignedExecutableSha256: hash(bytes) };
  let created = false;
  try {
    await mkdir(output, { mode: 0o755 });
    created = true;
    await mkdir(join(output, 'Contents', 'MacOS'), { recursive: true, mode: 0o755 });
    await mkdir(join(output, 'Contents', 'Resources'), { mode: 0o755 });
    await writeFile(join(output, 'Contents', 'Info.plist'), info(meta), { mode: 0o644, flag: 'wx' });
    await writeFile(join(output, 'Contents', 'MacOS', 'zipviz-signer'), bytes, { mode: 0o755, flag: 'wx' });
    await writeFile(join(output, 'Contents', 'Resources', 'package-metadata.json'), JSON.stringify(meta, null, 2) + '\n', { mode: 0o644, flag: 'wx' });
    // Creation modes are masked by the caller's umask. Normalize only this new
    // unsigned bundle; the enclosing staging directory must remain private.
    for (const [path, mode] of [
      [output, 0o755],
      [join(output, 'Contents'), 0o755],
      [join(output, 'Contents', 'MacOS'), 0o755],
      [join(output, 'Contents', 'Resources'), 0o755],
      [join(output, 'Contents', 'MacOS', 'zipviz-signer'), 0o755],
      [join(output, 'Contents', 'Info.plist'), 0o644],
      [join(output, 'Contents', 'Resources', 'package-metadata.json'), 0o644],
    ])
      await chmod(path, mode);
    return summary(await inspectBundle({ bundle: output, fixture }), 'unsigned');
  }
  catch (error) {
    if (created)
      await rm(output, { recursive: true, force: true });
    throw error;
  }
}
export async function verifyBundle(options) { return summary(await inspectBundle(options), 'unsigned'); }
async function defaultRunner(file, args, input) {
  // execFile has no shell and never logs command output or credential material.
  return new Promise((resolve, reject) => {
    const child = execFile(file, args, { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, timeout: 30 * 60 * 1000 }, (error, stdout, stderr) => error ? reject(error) : resolve({ stdout, stderr }));
    child.stdin.on('error', () => { });
    child.stdin.end(input ?? '');
  });
}
function guiContext(context) {
  const env = context.env ?? process.env;
  if ((context.platform ?? process.platform) !== 'darwin' || ['SSH_CONNECTION', 'SSH_CLIENT', 'SSH_TTY'].some(key => Object.hasOwn(env, key)))
    fail('Signing/notarization requires the owner macOS GUI session; SSH is refused');
  return { now: context.now ?? Date.now, run: context.run ?? defaultRunner };
}
async function tool(ctx, file, args, input) {
  try {
    const result = await ctx.run(file, args, input);
    if (!result || typeof result.stdout !== 'string' || typeof result.stderr !== 'string' || result.stdout.length > 4 * 1024 * 1024 || result.stderr.length > 4 * 1024 * 1024)
      fail('Invalid tool response');
    return result;
  }
  catch {
    fail(`Packaging tool command failed (${basename(file)}); inspect it locally without copying private output`);
  }
}
function releaseInputs(options) {
  if (!validTeam(options.teamId) || typeof options.identity !== 'string' || !/^[A-Fa-f0-9]{40}$/.test(options.identity))
    fail('An explicit Developer ID certificate SHA-1 and team ID are required');
  absolute(options.provisioningProfile, 'provisioning profile');
}
async function decodePlist(ctx, xml) {
  const { stdout } = await tool(ctx, '/usr/bin/python3', [decoder], xml);
  try {
    const value = JSON.parse(stdout);
    if (!record(value))
      throw new Error();
    return value;
  }
  catch {
    fail('Invalid public packaging plist metadata');
  }
}
function expectedEntitlements(teamId) {
  return { 'com.apple.application-identifier': teamId + '.' + ID, 'com.apple.developer.team-identifier': teamId, 'keychain-access-groups': [teamId + '.' + ID] };
}
function sameEntitlements(value, teamId) {
  const expected = expectedEntitlements(teamId);
  return exact(value, Object.keys(expected)) && value['com.apple.application-identifier'] === expected['com.apple.application-identifier'] && value['com.apple.developer.team-identifier'] === teamId && JSON.stringify(value['keychain-access-groups']) === JSON.stringify(expected['keychain-access-groups']);
}
function entitlementXml(teamId) {
  return `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>com.apple.application-identifier</key><string>${teamId}.${ID}</string><key>com.apple.developer.team-identifier</key><string>${teamId}</string><key>keychain-access-groups</key><array><string>${teamId}.${ID}</string></array></dict></plist>`;
}
async function profilePreflight(options, ctx) {
  await safePath(options.provisioningProfile, { file: true });
  await boundedRead(options.provisioningProfile, 2 * 1024 * 1024);
  const { stdout } = await tool(ctx, '/usr/bin/security', ['cms', '-D', '-i', options.provisioningProfile]);
  const profile = await decodePlist(ctx, stdout);
  // Decoded CMS metadata is consistency preflight, NOT profile authenticity or runtime authorization.
  const ent = profile.Entitlements;
  if (JSON.stringify(profile.TeamIdentifier) !== JSON.stringify([options.teamId]) || JSON.stringify(profile.ApplicationIdentifierPrefix) !== JSON.stringify([options.teamId]) || profile.ProvisionsAllDevices !== true || 'ProvisionedDevices' in profile || !Array.isArray(profile.Platform) || !profile.Platform.includes('OSX') || typeof profile.ExpirationDate !== 'string' || !Number.isFinite(Date.parse(profile.ExpirationDate)) || Date.parse(profile.ExpirationDate) <= ctx.now() || !record(ent) || ent['get-task-allow'] === true || ent['com.apple.security.get-task-allow'] === true || ![options.teamId + '.' + ID, options.teamId + '.*'].includes(ent['com.apple.application-identifier']) || ent['com.apple.developer.team-identifier'] !== options.teamId || !Array.isArray(ent['keychain-access-groups']) || !ent['keychain-access-groups'].some(group => group === options.teamId + '.' + ID || group === options.teamId + '.*'))
    fail('Provisioning profile metadata does not match the closed distribution policy');
  if (!Array.isArray(profile.DeveloperCertificates) || !profile.DeveloperCertificates.some(value => typeof value === 'string' && createHash('sha1').update(Buffer.from(value, 'base64')).digest('hex').toUpperCase() === options.identity.toUpperCase()))
    fail('Selected certificate is absent from provisioning profile metadata');
}
async function signedChecks(options, ctx) {
  await tool(ctx, '/usr/bin/codesign', ['--verify', '--deep', '--strict', '--verbose=2', options.bundle]);
  const display = await tool(ctx, '/usr/bin/codesign', ['--display', '--verbose=4', options.bundle]);
  const details = (display.stdout + '\n' + display.stderr).replace(/\r\n/g, '\n');
  const lines = details.split('\n');
  const field = name => lines.filter(line => line.startsWith(name + '='));
  const identifiers = field('Identifier'), teams = field('TeamIdentifier'), timestamps = field('Timestamp');
  // Match complete diagnostic fields, never a decoy substring or local signing time.
  if (identifiers.length !== 1 || identifiers[0] !== 'Identifier=' + ID ||
      teams.length !== 1 || teams[0] !== 'TeamIdentifier=' + options.teamId ||
      !/^Authority=Developer ID Application:[^\r\n]+$/m.test(details) ||
      !/^CodeDirectory\b[^\r\n]*\bflags=0x[0-9a-f]+\([^)\r\n]*\bruntime\b[^)\r\n]*\)[^\r\n]*$/im.test(details) ||
      timestamps.length !== 1 || !/^Timestamp=(?!none\b)\S[^\r\n]*$/i.test(timestamps[0]))
    fail('Signed identifier, team, Developer ID authority, Hardened Runtime or secure timestamp mismatch');
  const { stdout } = await tool(ctx, '/usr/bin/codesign', ['--display', '--entitlements', '-', '--xml', options.bundle]);
  if (!sameEntitlements(await decodePlist(ctx, stdout), options.teamId))
    fail('Actual signed entitlements differ from the closed private-group policy');
  // Verify the actual leaf certificate fingerprint, not only the requested identity argument.
  const temp = await mkdtemp(join(dirname(options.bundle), '.zipviz-certificate-'));
  try {
    const prefix = join(temp, 'leaf');
    await tool(ctx, '/usr/bin/codesign', ['--display', '--extract-certificates=' + prefix, options.bundle]);
    const leaf = await boundedRead(prefix + '0', 64 * 1024);
    if (createHash('sha1').update(leaf).digest('hex').toUpperCase() !== options.identity.toUpperCase())
      fail('Actual signing certificate fingerprint mismatch');
  }
  finally {
    await rm(temp, { recursive: true, force: true });
  }
}
export async function signBundle(options, context = {}) {
  const ctx = guiContext(context);
  releaseInputs(options);
  const inspected = await inspectBundle({ bundle: options.bundle });
  if (inspected.meta.kind !== 'production')
    fail('Non-distributable fixture cannot be signed');
  if (inspected.meta.teamId !== options.teamId)
    fail('Package team mismatch');
  await profilePreflight(options, ctx);
  const temp = await mkdtemp(join(dirname(options.bundle), '.zipviz-entitlements-'));
  try {
    const entitlements = join(temp, 'entitlements.plist');
    await writeFile(entitlements, entitlementXml(options.teamId), { mode: 0o600, flag: 'wx' });
    await copyFile(options.provisioningProfile, join(options.bundle, 'Contents', 'embedded.provisionprofile'), constants.COPYFILE_EXCL);
    await tool(ctx, '/usr/bin/codesign', ['--sign', options.identity.toUpperCase(), '--options', 'runtime', '--timestamp', '--entitlements', entitlements, options.bundle]);
    await signedChecks(options, ctx);
    return { ...summary(await inspectBundle({ bundle: options.bundle }, true), 'signed'), profileMetadata: 'consistent; authenticity and login-context runtime authorization require independent Apple validation' };
  }
  finally {
    await rm(temp, { recursive: true, force: true });
  }
}
export async function notarizeBundle(options, context = {}) {
  const ctx = guiContext(context);
  releaseInputs(options);
  if (typeof options.keychainProfile !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(options.keychainProfile))
    fail('Use only a preconfigured non-secret notarytool keychain profile name');
  const archive = absolute(options.archive, 'archive');
  if (!archive.endsWith('.zip'))
    fail('Final archive must be a ZIP');
  if (archive.toLowerCase().startsWith(absolute(options.bundle, 'bundle').toLowerCase() + '/'))
    fail('Archive must be outside the signed bundle');
  await safePath(archive, { parentOnly: true });
  await absent(archive);
  const inspected = await inspectBundle({ bundle: options.bundle }, true);
  if (inspected.meta.kind !== 'production')
    fail('Non-distributable fixture cannot be notarized');
  if (inspected.meta.teamId !== options.teamId || !inspected.signaturePresent)
    fail('Matching signed production app required');
  const embedded = join(options.bundle, 'Contents', 'embedded.provisionprofile');
  await safePath(options.provisioningProfile, { file: true });
  if (!(await boundedRead(embedded, 2 * 1024 * 1024)).equals(await boundedRead(options.provisioningProfile, 2 * 1024 * 1024)))
    fail('Embedded provisioning profile differs from the explicitly supplied profile');
  await profilePreflight(options, ctx);
  await signedChecks(options, ctx);
  const temp = await mkdtemp(join(dirname(archive), '.zipviz-notary-'));
  let submissionId;
  try {
    const submission = join(temp, 'submission.zip');
    await tool(ctx, '/usr/bin/ditto', ['-c', '-k', '--sequesterRsrc', '--keepParent', options.bundle, submission]);
    const { stdout } = await tool(ctx, '/usr/bin/xcrun', ['notarytool', 'submit', submission, '--keychain-profile', options.keychainProfile, '--wait', '--output-format', 'json']);
    let result;
    try {
      result = JSON.parse(stdout);
    }
    catch {
      fail('Notarization returned invalid JSON; do not automatically resubmit');
    }
    if (typeof result.id === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(result.id))
      submissionId = result.id;
    if (!submissionId || result.status !== 'Accepted')
      fail('Notarization is not Accepted; do not automatically resubmit');
    const logResponse = await tool(ctx, '/usr/bin/xcrun', ['notarytool', 'log', submissionId, '--keychain-profile', options.keychainProfile]);
    let log;
    try {
      log = JSON.parse(logResponse.stdout);
    }
    catch {
      fail('Invalid notarization log');
    }
    if (log.jobId !== submissionId || log.status !== 'Accepted' || log.statusCode !== 0 || log.issues !== null && (!Array.isArray(log.issues) || log.issues.length))
      fail('Notarization log requires owner review before stapling');
    await tool(ctx, '/usr/bin/xcrun', ['stapler', 'staple', options.bundle]);
    await tool(ctx, '/usr/bin/xcrun', ['stapler', 'validate', options.bundle]);
    const assessment = await tool(ctx, '/usr/sbin/spctl', ['--assess', '--type', 'execute', '--verbose=4', options.bundle]);
    const diagnostics = (assessment.stdout + '\n' + assessment.stderr).replace(/\r\n/g, '\n');
    const assessmentLines = diagnostics.split('\n'), sources = assessmentLines.filter(line => line.startsWith('source='));
    if (/assessments[ \t]+disabled/i.test(diagnostics) || /override[ \t]*=/i.test(diagnostics) ||
        !assessmentLines.includes(options.bundle + ': accepted') || sources.length !== 1 || sources[0] !== 'source=Notarized Developer ID')
      fail('Gatekeeper assessment did not establish notarized Developer ID acceptance');
    await absent(archive);
    const finalArchive = join(temp, 'distribution.zip');
    await tool(ctx, '/usr/bin/ditto', ['-c', '-k', '--sequesterRsrc', '--keepParent', options.bundle, finalArchive]);
    await copyFile(finalArchive, archive, constants.COPYFILE_EXCL);
    return { ...summary(inspected, 'notarized'), submissionId, archive, runtimeAuthorization: 'not tested; owner login-context native-host checks remain required' };
  }
  catch (error) {
    if (submissionId)
      error.submissionId = submissionId;
    throw error;
  }
  finally {
    await rm(temp, { recursive: true, force: true });
  }
}
export async function main(argv = process.argv.slice(2)) {
  const [command, ...args] = argv, options = {};
  const names = { '--executable': 'executable', '--output': 'output', '--version': 'version', '--team-id': 'teamId', '--arch': 'arch', '--bundle': 'bundle', '--identity': 'identity', '--provisioning-profile': 'provisioningProfile', '--keychain-profile': 'keychainProfile', '--archive': 'archive' };
  for (let i = 0; i < args.length; i++) {
    const flag = args[i], key = flag === '--fixture' ? 'fixture' : names[flag];
    if (!key || key in options)
      fail('Unknown or duplicate packaging option');
    if (flag === '--fixture')
      options.fixture = true;
    else {
      if (!args[i + 1] || args[i + 1].startsWith('--'))
        fail('Missing packaging option value');
      options[key] = args[++i];
    }
  }
  const actions = { build: buildBundle, verify: verifyBundle, sign: signBundle, notarize: notarizeBundle };
  if (!Object.hasOwn(actions, command))
    fail('Use build, verify, sign or notarize');
  const allowed = { build: ['executable', 'output', 'version', 'teamId', 'arch', 'fixture'], verify: ['bundle', 'fixture'], sign: ['bundle', 'identity', 'teamId', 'provisioningProfile'], notarize: ['bundle', 'identity', 'teamId', 'provisioningProfile', 'keychainProfile', 'archive'] };
  if (Object.keys(options).some(key => !allowed[command].includes(key)))
    fail('Option is not valid for this packaging operation');
  return actions[command](options);
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().then(result => process.stdout.write(JSON.stringify(result) + '\n')).catch(error => { process.stderr.write(JSON.stringify({ error: error.message, ...(error.submissionId ? { submissionId: error.submissionId } : {}) }) + '\n'); process.exitCode = 1; });
}

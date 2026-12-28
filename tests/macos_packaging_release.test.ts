import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm, stat, writeFile, mkdir, chmod, realpath, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
// @ts-expect-error Release orchestration is dependency-free Node ESM.
import { checkRelease, release, requireOwnerGUI } from '../scripts/macos-signer/release.mjs';

const exec = promisify(execFile);
const script = 'scripts/macos-signer/release.mjs';
const certificateSHA1 = 'FBBE8452EC2BAE4806EE03C04AD97254B06C0A27';
const submissionId = '00000000-0000-4000-8000-000000000001';
let dir: string;
beforeEach(async () => { dir = await mkdtemp(join(await realpath(tmpdir()), 'zipviz-release-test-')); await chmod(dir, 0o700); });
afterEach(async () => { await rm(dir, { recursive: true, force: true }); });
const config = () => ({ version: '1.2.3', stagingDir: join(dir, 'stage'), provisioningProfile: join(dir, 'missing.provisionprofile') });
const argv = () => ['--version', '1.2.3', '--staging-dir', join(dir, 'stage'), '--provisioning-profile', join(dir, 'missing.provisionprofile')];
function fixture() {
  const calls: string[] = [];
  const run = vi.fn(async (file: string, args: string[]) => {
    if (file === '/bin/launchctl') { calls.push('gui'); return { stdout: 'Aqua\n', stderr: '' }; }
    expect(file).toBe('/usr/bin/swift');
    if (args.includes('--show-bin-path')) return { stdout: join(dir, 'stage', 'build', 'release') + '\n', stderr: '' };
    calls.push('compile');
    await mkdir(join(dir, 'stage', 'build', 'release'), { recursive: true });
    await writeFile(join(dir, 'stage', 'build', 'release', 'zipviz-signer'), 'synthetic executable');
    return { stdout: '', stderr: '' };
  });
  const packaging = {
    buildBundle: vi.fn(async (options: any) => { calls.push('build'); await mkdir(join(options.output, 'Contents', 'MacOS'), { recursive: true }); await writeFile(join(options.output, 'Contents', 'MacOS', 'zipviz-signer'), 'synthetic signed executable'); return { mode: 'unsigned', fixture: false }; }),
    verifyBundle: vi.fn(async () => { calls.push('verify'); return { mode: 'unsigned', fixture: false }; }),
    signBundle: vi.fn(async () => { calls.push('sign'); return { mode: 'signed' }; }),
    notarizeBundle: vi.fn(async (options: any) => { calls.push('notarize'); await writeFile(options.archive, 'synthetic stapled archive'); return { mode: 'notarized', submissionId }; }),
  };
  return { calls, run, packaging, context: { platform: 'darwin', env: {}, stdinTTY: true, stdoutTTY: true, uid: 501, consoleUid: async () => 501, run, packaging } };
}

describe('credential-free release check', () => {
  it('plans with public identity references without reading a profile or creating output', async () => {
    const plan = checkRelease(config());
    expect(plan).toMatchObject({ mode: 'check', credentialsAccessed: false, commandsExecuted: 0, signingIdentitySHA1: certificateSHA1, teamId: 'WGUXMG2GU6', notaryProfile: 'zipviz-notary' });
    expect(plan.steps).toEqual(['compile-native', 'build-bundle', 'verify-unsigned', 'snapshot-plugin', 'sign', 'notarize-staple-assess', 'record-public-artifacts']);
    await expect(stat(config().stagingDir)).rejects.toMatchObject({ code: 'ENOENT' });
  });
  it('runs the actual CLI with no credentials, no available tools and a missing profile', async () => {
    const { stdout, stderr } = await exec(process.execPath, [script, 'check', ...argv()], {
      env: { PATH: '/does-not-exist', APPLE_ID: 'unused-canary', APPLE_PASSWORD: 'unused-canary' }, timeout: 10_000,
    });
    expect(JSON.parse(stdout)).toMatchObject({ mode: 'check', credentialsAccessed: false, commandsExecuted: 0 });
    expect(stdout + stderr).not.toContain('unused-canary');
    await expect(stat(config().stagingDir)).rejects.toMatchObject({ code: 'ENOENT' });
  });
  it.each([
    ['--password', 'argument-canary'], ['--identity', 'argument-canary'], ['--keychain-profile', 'argument-canary'],
    ['--team-id', 'argument-canary'], ['--executable', '/unreviewed/helper'], ['--scan-approved'],
  ])('rejects unknown/credential/override arguments without echoing them: %s', async (...extra) => {
    try { await exec(process.execPath, [script, 'check', ...argv(), ...extra], { timeout: 10_000 }); throw new Error('unexpected success'); }
    catch (error: any) { expect(error.code).toBe(1); expect(error.stderr).not.toContain('argument-canary'); expect(error.stderr).not.toContain('/unreviewed/helper'); }
  });
  it.each([
    { version: '1.2' }, { version: '1.2.3\n' }, { stagingDir: '/' }, { stagingDir: '/tmp/../stage' },
    { stagingDir: process.cwd() }, { provisioningProfile: 'relative.profile' }, { provisioningProfile: '/tmp/profile\n' },
  ])('rejects malformed public inputs', changed => { expect(() => checkRelease({ ...config(), ...changed })).toThrow(); });
});

describe('owner-gated release orchestration with test doubles only', () => {
  it('refuses absent scan approval before any filesystem or command work', async () => {
    const f = fixture();
    await expect(release(config(), f.context)).rejects.toThrow(/approval/i);
    expect(f.run).not.toHaveBeenCalled(); expect(f.packaging.signBundle).not.toHaveBeenCalled();
    await expect(stat(config().stagingDir)).rejects.toMatchObject({ code: 'ENOENT' });
  });
  it.each([
    { platform: 'linux' }, { env: { SSH_CONNECTION: '' } }, { env: { SSH_CLIENT: 'x' } }, { env: { SSH_TTY: 'x' } },
    { env: { CI: 'true' } }, { stdinTTY: false }, { stdoutTTY: false }, { uid: 0 }, { consoleUid: async () => 502 },
  ])('rejects noninteractive, remote or wrong-console execution before build: %j', async changed => {
    const f = fixture();
    await expect(release({ ...config(), scanApproved: true }, { ...f.context, ...changed })).rejects.toThrow(/GUI|console|interactive/i);
    expect(f.packaging.signBundle).not.toHaveBeenCalled();
    await expect(stat(config().stagingDir)).rejects.toMatchObject({ code: 'ENOENT' });
  });
  it('requires the Aqua launchd session', async () => {
    const f = fixture(); f.run.mockResolvedValue({ stdout: 'Background\n', stderr: '' });
    await expect(requireOwnerGUI(f.context)).rejects.toThrow(/GUI|Aqua/i);
    expect(f.run).toHaveBeenCalledExactlyOnceWith('/bin/launchctl', ['managername']);
  });
  it('uses the fixed native product and existing closed packaging operations in order', async () => {
    const f = fixture();
    const report = await release({ ...config(), scanApproved: true }, f.context);
    expect(f.calls).toEqual(['gui', 'compile', 'build', 'verify', 'sign', 'notarize']);
    const swift = f.run.mock.calls.find(([file]) => file === '/usr/bin/swift')![1];
    expect(swift).toEqual(expect.arrayContaining(['--configuration', 'release', '--product', 'zipviz-signer', '--disable-get-task-allow-entitlement', '-Xlinker', '-no_adhoc_codesign', '--disable-keychain', '--disable-netrc', '--arch', 'arm64']));
    const common = { identity: certificateSHA1, teamId: 'WGUXMG2GU6', provisioningProfile: config().provisioningProfile, bundle: join(dir, 'stage', 'ZipVizSigner.app') };
    expect(f.packaging.signBundle.mock.calls[0][0]).toEqual(common);
    expect(f.packaging.notarizeBundle.mock.calls[0][0]).toEqual({ ...common, keychainProfile: 'zipviz-notary', archive: join(dir, 'stage', 'ZipVizSigner.zip') });
    expect(report).toMatchObject({ result: 'staged', submissionId, published: false, installed: false, catalogModified: false, plugin: { signerCatalogEntries: 0 } });
    expect(report.archiveSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(await readFile(join(dir, 'stage', 'buzz', 'plugin.js'))).toEqual(await readFile('integrations/buzz/plugin.js'));
    expect(JSON.parse(await readFile(join(dir, 'stage', 'release-result.json'), 'utf8'))).toEqual(report);
    expect((await stat(config().stagingDir)).mode & 0o777).toBe(0o700);
  });
  it('never reuses an existing or symlinked stage', async () => {
    const f = fixture(); await mkdir(config().stagingDir);
    await expect(release({ ...config(), scanApproved: true }, f.context)).rejects.toThrow();
    expect(f.packaging.signBundle).not.toHaveBeenCalled();
    await rm(config().stagingDir, { recursive: true }); await symlink(dir, config().stagingDir);
    await expect(release({ ...config(), scanApproved: true }, f.context)).rejects.toThrow();
    expect(f.packaging.signBundle).not.toHaveBeenCalled();
  });
  it('stops at signing failure, preserves stage and hides raw tool errors', async () => {
    const f = fixture(); f.packaging.signBundle.mockRejectedValue(new Error('sensitive-canary'));
    try { await release({ ...config(), scanApproved: true }, f.context); throw new Error('unexpected success'); }
    catch (error) { expect(String(error)).toMatch(/sign.*failed/i); expect(String(error)).not.toContain('sensitive-canary'); }
    expect(f.packaging.notarizeBundle).not.toHaveBeenCalled();
    expect(await stat(config().stagingDir)).toBeTruthy();
    expect(f.packaging.signBundle).toHaveBeenCalledTimes(1);
    expect(await readFile(join(dir, 'stage', 'buzz', 'plugin.js'))).toEqual(await readFile('integrations/buzz/plugin.js'));
  });
  it('never retries unknown notarization and retains only a valid submission reference', async () => {
    const f = fixture(); f.packaging.notarizeBundle.mockRejectedValue(Object.assign(new Error('sensitive-canary'), { submissionId }));
    await expect(release({ ...config(), scanApproved: true }, f.context)).rejects.toMatchObject({ submissionId });
    expect(f.packaging.notarizeBundle).toHaveBeenCalledTimes(1);
    await expect(stat(join(dir, 'stage', 'release-result.json'))).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await stat(config().stagingDir)).toBeTruthy();
  });
  it('does not disclose invalid submission data from provider errors', async () => {
    const f = fixture(); f.packaging.notarizeBundle.mockRejectedValue(Object.assign(new Error('sensitive-canary'), { submissionId: 'sensitive-canary' }));
    try { await release({ ...config(), scanApproved: true }, f.context); throw new Error('unexpected success'); }
    catch (error: any) { expect(String(error)).not.toContain('sensitive-canary'); expect(error.submissionId).toBeUndefined(); }
  });
});

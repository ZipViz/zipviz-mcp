import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const exec = promisify(execFile);
const script = 'scripts/two-machine-rehearsal.mjs';
let scratch: string;
let bundle: any;
const run = (...args: string[]) => exec(process.execPath, [script, ...args], { timeout: 30_000, maxBuffer: 64 * 1024 });
beforeAll(async () => {
  scratch = await mkdtemp(join(tmpdir(), 'zipviz-rehearsal-test-'));
  await run('dry-run', '--out', join(scratch, 'roundtrip'));
  bundle = JSON.parse(await readFile(join(scratch, 'roundtrip', 'machine-a', 'transfer.json'), 'utf8'));
}, 30_000);
afterAll(async () => { if (scratch) await rm(scratch, { recursive: true, force: true }); });

describe('fixture-only two-machine rehearsal CLI', () => {
  it('records both directions through the plugin and rejects altered copies', async () => {
    const report = JSON.parse(await readFile(join(scratch, 'roundtrip', 'dry-run.json'), 'utf8'));
    expect(report).toMatchObject({ result: 'passed', physicalMachines: 1, buzzHost: 'fake', signer: 'protocol-double', networkRequests: 0 });
    expect(report.directions).toHaveLength(2);
    for (const direction of report.directions) {
      expect(direction).toMatchObject({ verified: true, alteredMessageRejected: true, signerOperations: ['prepare-message', 'commit-message'] });
    }
    expect(bundle).toMatchObject({ fixtureOnly: true, domain: 'machine-a.example.viz', signing_version: 1 });
    expect(Object.keys(bundle).sort()).toEqual(['domain', 'fixtureOnly', 'format', 'message', 'publicKey', 'signature', 'signer', 'signing_version', 'timestamp'].sort());
    expect(JSON.stringify(report)).not.toMatch(/PRIVATE KEY|credentialRef|seed/i);
  });

  it('verifies a transferred public bundle in a fresh process', async () => {
    const { stdout } = await run('verify', '--input', join(scratch, 'roundtrip', 'machine-a', 'transfer.json'));
    expect(JSON.parse(stdout)).toMatchObject({ result: 'passed', verified: true, alteredMessageRejected: true, networkRequests: 0 });
  });

  it.each([
    ['message', 'Changed exact bytes'],
    ['domain', 'machine-b.example.viz'],
    ['publicKey', '00'.repeat(32)],
    ['signature', Buffer.alloc(64, 1).toString('base64')],
    ['timestamp', '2026-01-01T00:00:00.000Z'],
    ['domain', 'live.viz'],
    ['fixtureOnly', false],
    ['key_path', '/private/owner-key'],
  ])('fails closed for changed or out-of-scope %s %#', async (field, value) => {
    const path = join(scratch, `bad-${field}-${String(value).length}.json`);
    await writeFile(path, JSON.stringify({ ...bundle, [field]: value }));
    await expect(run('verify', '--input', path)).rejects.toMatchObject({ code: 1 });
  });

  it('rejects oversized files, unknown arguments and output reuse', async () => {
    const path = join(scratch, 'oversized.json');
    await writeFile(path, ' '.repeat(32769));
    await expect(run('verify', '--input', path)).rejects.toMatchObject({ code: 1 });
    await expect(run('sign', '--machine', 'a', '--out', join(scratch, 'new'), '--domain', 'live.viz')).rejects.toMatchObject({ code: 1 });
    await expect(run('sign', '--machine', 'a', '--out', join(scratch, 'roundtrip'))).rejects.toMatchObject({ code: 1 });
  });

  it('refuses symlinked transfer input and preserves the production catalog', async () => {
    const link = join(scratch, 'linked.json');
    await symlink(join(scratch, 'roundtrip', 'machine-a', 'transfer.json'), link);
    await expect(run('verify', '--input', link)).rejects.toMatchObject({ code: 1 });
    expect(JSON.parse(await readFile('integrations/buzz/signer-artifacts.json', 'utf8'))).toEqual([]);
  });

  it('refuses a FIFO without waiting for a writer', async () => {
    const pipe = join(scratch, 'transfer-pipe');
    await exec('mkfifo', [pipe], { timeout: 1000 });
    await expect(exec(process.execPath, [script, 'verify', '--input', pipe], { timeout: 1000 })).rejects.toMatchObject({ code: 1, killed: false });
  });
});

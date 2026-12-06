import { build } from 'esbuild';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

const owner = 'a'.repeat(64);
const pubkey = 'b'.repeat(64);
const local = { key: pubkey + '@background.example', pubkey, owner, relay: 'wss://background.example', place: 'here' };
const origin = 'https://background.example';
const client = { key: local.key, pubkey, owner };
let apply: (context: any) => void;
let fixtureFolder: string;
beforeAll(async () => {
  // This fixture compiles a separate test-only bundle. Production catalog and
  // distributed bundle have no artifact entries and no runtime override.
  const bundle = await build({
    entryPoints: ['integrations/buzz/plugin-source.ts'], bundle: true,
    platform: 'browser', format: 'esm', target: 'es2022', write: false,
    define: { __ZIPVIZ_SIGNER_ARTIFACTS__: JSON.stringify([{ target: 'Darwin arm64', id: 'zipviz-signer-darwin-arm64' }]) },
  });
  fixtureFolder = await mkdtemp(join(tmpdir(), 'zipviz-buzz-fixture-'));
  const file = join(fixtureFolder, 'plugin.mjs');
  await writeFile(file, bundle.outputFiles[0].text);
  ({ apply } = await import(pathToFileURL(file).href));
});
afterAll(async () => { if (fixtureFolder) await rm(fixtureFolder, { recursive: true, force: true }); });
function fakeHost(options: { target?: string | null; rows?: any[]; memberships?: any[]; spawn?: any } = {}) {
  const state = {
    status: 'ready', rows: options.rows ?? [local],
    memberships: options.memberships ?? [{ key: local.key, origin, connected: true }],
  };
  const tools = new Map<string, any>();
  const tabs: any[] = [];
  let cleanup = () => {};
  const runCommand = vi.fn(async (id: string) => id === 'zipviz-platform' ? (options.target === undefined ? 'Darwin arm64\n' : options.target) : '');
  const spawn = options.spawn ?? vi.fn(async () => { throw new Error('Native fixture absent'); });
  const request = vi.fn(async () => { throw new Error('Unexpected request'); });
  apply({
    host: { request, runCommand, spawn },
    effect(start: any) { cleanup = start(); },
    react: { createElement(type: string, props: any, ...children: any[]) { return { type, props, children }; } },
    agents: {
      snapshot() { return { status: state.status, agents: [], running: state.rows }; },
      memberships: vi.fn(() => state.memberships),
      find() { throw new Error('Selected-community lookup must not be used'); },
      addTool(tool: any) { tools.set(tool.name, tool); },
      addInstructions() {}, registerTab(tab: any) { tabs.push(tab); },
    },
  });
  return { state, tabs, tools, request, runCommand, spawn, cleanup: () => cleanup(),
    sign: (caller: any = client, args: any = { message: 'Exact message', timestamp: '2026-12-05T18:00:00.000Z' }) =>
      tools.get('zipviz_sign_message').call(caller, {}, args),
  };
}

describe('Buzz lazy native host adapter', () => {
  it('activates and renders the local owner tab without probing, prompting or network', () => {
    const h = fakeHost();
    expect(h.tabs).toHaveLength(1);
    const tab = h.tabs[0];
    expect(tab.when(local)).toBe(true);
    for (const changed of [{ place: 'hosted' }, { place: 'elsewhere' }, { deleting: true }, { unfinished: true }]) {
      expect(tab.when({ ...local, ...changed })).toBe(false);
    }
    const rendered = JSON.stringify(tab.component({ agent: local }));
    expect(rendered).toContain('across this agent');
    expect(rendered).toContain('does not access a private key');
    expect(h.request).not.toHaveBeenCalled();
    expect(h.runCommand).not.toHaveBeenCalled();
    expect(h.spawn).not.toHaveBeenCalled();
  });

  it('does not expose the local identity tab for remote execution bindings', () => {
    const h = fakeHost();
    expect(h.tabs[0].when({ ...local, executionBinding: { mode: 'remote' } })).toBe(false);
    expect(h.tabs[0].when({ ...local, executionBinding: true })).toBe(false);
    expect(h.tabs[0].when(local)).toBe(true);
    expect(h.runCommand).not.toHaveBeenCalled();
    expect(h.spawn).not.toHaveBeenCalled();
  });

  it.each([
    ['wss://background.example', 'https://background.example'],
    ['https://background.example', 'https://background.example'],
    ['WSS://BACKGROUND.EXAMPLE.:443/', 'https://background.example'],
    ['wss://background.example', 'https://BACKGROUND.EXAMPLE./'],
    ['wss://background.example.:9443/', 'https://background.example:9443'],
  ])('normalizes released secure relay origins %s / %s', async (relay, memberOrigin) => {
    const h = fakeHost({ rows: [{ ...local, relay }], memberships: [{ key: local.key, origin: memberOrigin, connected: true }] });
    await h.sign();
    expect(h.runCommand.mock.calls.map(call => call[0])).toEqual(['zipviz-platform', 'zipviz-signer-installed', 'zipviz-signer-runnable', 'zipviz-signer-signature']);
    expect(h.spawn).toHaveBeenCalledExactlyOnceWith('zipviz-signer-darwin-arm64', expect.objectContaining({ onStdout: expect.any(Function) }));
  });

  it.each([
    ['http://background.example', 'https://background.example'],
    ['ws://background.example', 'https://background.example'],
    ['wss://background.example', 'wss://background.example'],
    ['wss://background.example', 'http://background.example'],
    ['wss://background.example', 'ws://background.example'],
    ['wss://user@background.example', 'https://background.example'],
    ['wss://background.example', 'https://user@background.example'],
    ['wss://background.example/path', 'https://background.example'],
    ['wss://background.example', 'https://background.example/path'],
    ['wss://background.example/..', 'https://background.example'],
    ['https://background.example', 'https://background.example/..'],
    ['wss://background.example/?', 'https://background.example'],
    ['wss://background.example/#', 'https://background.example'],
    ['https://background.example', 'https://background.example/?'],
    ['https://background.example', 'https://background.example/#'],
    ['wss://background.example?query', 'https://background.example'],
    ['wss://background.example', 'https://background.example#fragment'],
    ['wss://different.example', 'https://background.example'],
    ['wss://background.example:9443', 'https://background.example'],
  ])('rejects insecure or ambiguous secure relay origins %s / %s', async (relay, memberOrigin) => {
    const h = fakeHost({ rows: [{ ...local, relay }], memberships: [{ key: local.key, origin: memberOrigin, connected: true }] });
    expect(JSON.parse(await h.sign()).error).toBe('E_CALLER_INELIGIBLE');
    expect(h.runCommand).not.toHaveBeenCalled();
    expect(h.spawn).not.toHaveBeenCalled();
  });

  it('resolves a background membership without selected-community lookup', async () => {
    const h = fakeHost();
    await h.sign();
    expect(h.runCommand.mock.calls.map(call => call[0])).toEqual(['zipviz-platform', 'zipviz-signer-installed', 'zipviz-signer-runnable', 'zipviz-signer-signature']);
    expect(h.spawn).toHaveBeenCalledExactlyOnceWith('zipviz-signer-darwin-arm64', expect.objectContaining({
      args: ["--stdio"], onStdout: expect.any(Function), env: expect.objectContaining({ NODE_OPTIONS: null, LD_PRELOAD: null }),
    }));
    expect(h.spawn.mock.calls[0][1]).not.toHaveProperty('agentCredential');
    expect(h.spawn.mock.calls[0][1]).not.toHaveProperty('secrets');
    expect(h.request).not.toHaveBeenCalled();
  });

  it.each(['zipviz-signer-installed', 'zipviz-signer-runnable', 'zipviz-signer-signature'].flatMap(id =>
    [null, 'forged advisory output', 'throw'].map(value => [id, value] as const)))('does not let advisory %s output gate pinned message signing %#', async (id, value) => {
    const signature = Buffer.alloc(64, 1).toString('base64');
    const messages: any[] = [];
    const spawn = vi.fn(async (_id: string, options: any) => ({
      exited: new Promise<number | null>(() => {}), kill: vi.fn(async () => {}),
      async write(line: string) {
        const request = JSON.parse(line); messages.push(request);
        const result = request.op === 'prepare-message'
          ? { state: 'ready', pendingId: 'pending0000000001', subject: request.subject, viz_domain: 'first.example.viz',
              timestamp: request.timestamp, expiresAt: Date.now() + 60000, bindingRevision: 1 }
          : { viz_domain: 'first.example.viz', signature, timestamp: '2026-12-05T18:00:00.000Z', signing_version: 1 };
        options.onStdout(JSON.stringify({ protocol: 1, id: request.id, result }) + '\n');
      },
    }));
    const h = fakeHost({ spawn });
    h.runCommand.mockImplementation(async command => {
      if (command === 'zipviz-platform') return 'Darwin arm64';
      if (command !== id) return '';
      if (value === 'throw') throw new Error('Advisory command unavailable');
      return value;
    });
    expect(JSON.parse(await h.sign())).toMatchObject({ viz_domain: 'first.example.viz', signature });
    expect(h.runCommand.mock.calls.map(call => call[0])).toEqual(['zipviz-platform']);
    expect(h.spawn).toHaveBeenCalledExactlyOnceWith('zipviz-signer-darwin-arm64', expect.objectContaining({ args: ['--stdio'] }));
    expect(messages.map(message => message.op)).toEqual(['prepare-message', 'commit-message']);
    expect(h.request).not.toHaveBeenCalled();
  });

  it.each([null, 'Windows ARM64', 'Darwin x86_64', 'Darwin arm64 extra', 'x'.repeat(129)])('refuses unknown or oversized target without fallback %#', async target => {
    const h = fakeHost({ target });
    const result = JSON.parse(await h.sign());
    expect(result.error).toBe('E_SIGNER_UNAVAILABLE');
    expect(h.spawn).not.toHaveBeenCalled();
  });

  it.each([
    { caller: { ...client, owner: undefined } },
    { caller: { ...client, key: 'wrong-membership' } },
    { caller: { ...client, pubkey: 'c'.repeat(64) } },
    { rows: [{ ...local, owner: 'c'.repeat(64) }] },
    { rows: [{ ...local, place: 'elsewhere' }] },
    { rows: [{ ...local, place: 'hosted' }] },
    { rows: [{ ...local, deleting: true }] },
    { rows: [{ ...local, unfinished: true }] },
    { rows: [{ ...local, executionBinding: { mode: 'remote' } }] },
    { rows: [local, local] },
    { memberships: [] },
    { memberships: [{ key: local.key, origin, connected: false }] },
    { memberships: [{ key: local.key, origin, connected: true, deleting: true }] },
    { memberships: [{ key: local.key, origin: 'https://other.example', connected: true }] },
    { memberships: [{ key: local.key, origin, connected: true }, { key: local.key, origin, connected: true }] },
  ])('rejects unresolved and ineligible callers before any helper call %#', async fixture => {
    const h = fakeHost(fixture);
    const result = JSON.parse(await h.sign(fixture.caller ?? client));
    expect(result).toHaveProperty('error');
    expect(h.runCommand).not.toHaveBeenCalled();
    expect(h.spawn).not.toHaveBeenCalled();
  });

  it('rejects a loading snapshot and an aborted call before probing', async () => {
    const h = fakeHost();
    h.state.status = 'loading';
    await h.sign();
    h.state.status = 'ready';
    await h.sign({ ...client, signal: AbortSignal.abort() });
    expect(h.runCommand).not.toHaveBeenCalled();
    expect(h.spawn).not.toHaveBeenCalled();
  });

  it('passes only the exact per-agent public subject to native review and uses the bound receipt', async () => {
    const messages: any[] = [];
    const second = { ...local, pubkey: 'c'.repeat(64), key: 'c'.repeat(64), relay: 'wss://second.example' };
    const spawn = vi.fn(async (_id: string, options: any) => ({
      exited: new Promise<number | null>(() => {}),
      kill: vi.fn(async () => {}),
      async write(line: string) {
        const request = JSON.parse(line);
        messages.push(request);
        const viz_domain = request.subject.platformAgentRef === pubkey ? 'first.example.viz' : 'second.example.viz';
        const result = request.op === 'prepare-message'
          ? { state: 'ready', pendingId: 'pending0000000001', subject: request.subject, viz_domain,
              timestamp: '2026-12-05T18:00:00.000Z', expiresAt: Date.now() + 60000, bindingRevision: 1 }
          : { viz_domain, signature: Buffer.alloc(64, 1).toString('base64'), timestamp: '2026-12-05T18:00:00.000Z', signing_version: 1 };
        const response = JSON.stringify({ protocol: 1, id: request.id, result }) + '\n';
        // A process event may split an envelope at arbitrary UTF-16 boundaries.
        options.onStdout(response.slice(0, 17));
        options.onStdout(response.slice(17));
      },
    }));
    const h = fakeHost({ rows: [local, second], memberships: [
      { key: local.key, origin, connected: true },
      { key: second.key, origin: 'https://second.example', connected: true },
    ], spawn });
    const first = JSON.parse(await h.sign());
    const other = JSON.parse(await h.sign({ key: second.key, pubkey: second.pubkey, owner }));
    expect(first.viz_domain).toBe('first.example.viz');
    expect(other.viz_domain).toBe('second.example.viz');
    expect(messages.map(message => message.op)).toEqual(['prepare-message', 'commit-message', 'prepare-message', 'commit-message']);
    expect(messages[0].subject).toEqual({ platformId: 'buzz', platformOwnerRef: owner, platformAgentRef: pubkey });
    expect(messages[2].subject.platformAgentRef).toBe(second.pubkey);
    expect(messages[0]).not.toHaveProperty('credentialRef');
    expect(messages[0]).not.toHaveProperty('key_path');
  });

  it('rechecks the exact membership after native owner review before committing', async () => {
    const messages: any[] = [];
    let h: ReturnType<typeof fakeHost>;
    const spawn = vi.fn(async (_id: string, options: any) => ({
      exited: new Promise<number | null>(() => {}), kill: vi.fn(async () => {}),
      async write(line: string) {
        const request = JSON.parse(line);
        messages.push(request);
        if (request.op === 'prepare-message') {
          h.state.rows = [{ ...local, deleting: true }];
          options.onStdout(JSON.stringify({ protocol: 1, id: request.id, result: {
            state: 'ready', pendingId: 'pending0000000001', subject: request.subject, viz_domain: 'first.example.viz',
            timestamp: request.timestamp, expiresAt: Date.now() + 60000, bindingRevision: 1,
          } }) + '\n');
        } else options.onStdout(JSON.stringify({ protocol: 1, id: request.id, result: { state: 'cancelled' } }) + '\n');
      },
    }));
    h = fakeHost({ spawn });
    expect(JSON.parse(await h.sign())).toHaveProperty('error');
    expect(messages.map(message => message.op)).toEqual(['prepare-message', 'cancel-message']);
  });

  it('closes an in-flight helper when the plugin unloads', async () => {
    let started!: () => void;
    const ready = new Promise<void>(resolve => { started = resolve; });
    const kill = vi.fn(async () => {});
    const h = fakeHost({ spawn: vi.fn(async () => ({
      exited: new Promise<number | null>(() => {}), kill,
      async write() { started(); },
    })) });
    const result = h.sign();
    await ready;
    h.cleanup();
    expect(JSON.parse(await result)).toHaveProperty('error');
    expect(kill).toHaveBeenCalled();
  });

  it('kills a helper whose spawn finishes after plugin teardown', async () => {
    let started!: () => void;
    let finishSpawn!: (process: any) => void;
    const ready = new Promise<void>(resolve => { started = resolve; });
    const process = new Promise<any>(resolve => { finishSpawn = resolve; });
    const kill = vi.fn(async () => {});
    const h = fakeHost({ spawn: vi.fn(() => { started(); return process; }) });
    const result = h.sign();
    await ready;
    h.cleanup();
    finishSpawn({ exited: new Promise(() => {}), kill, write: vi.fn(async () => {}) });
    expect(JSON.parse(await result)).toHaveProperty('error');
    expect(kill).toHaveBeenCalledOnce();
  });

  it('forwards tool cancellation to the waiting channel and helper cleanup', async () => {
    let started!: () => void;
    const ready = new Promise<void>(resolve => { started = resolve; });
    const kill = vi.fn(async () => {});
    const h = fakeHost({ spawn: vi.fn(async () => ({
      exited: new Promise<number | null>(() => {}), kill,
      async write() { started(); },
    })) });
    const controller = new AbortController();
    const result = h.sign({ ...client, signal: controller.signal });
    await ready;
    controller.abort();
    expect(JSON.parse(await result).error).toBe('E_CANCELLED');
    expect(kill).toHaveBeenCalledOnce();
  });

  it('has one core-only runtime import and an empty production artifact catalog', async () => {
    const source = await readFile('integrations/buzz/plugin-source.ts', 'utf8');
    const imports = [...source.matchAll(/from\s+['"]([^'"]+)['"]/g)].map(match => match[1]);
    expect(imports).toEqual(['../../src/core/index.js']);
    expect(source).not.toMatch(/key_path|readFile|security\s+find|createPrivateKey|canonicalize|verified:\s*true/);
    expect(JSON.parse(await readFile('integrations/buzz/signer-artifacts.json', 'utf8'))).toEqual([]);
  });
});

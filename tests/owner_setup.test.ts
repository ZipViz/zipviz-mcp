import { describe, expect, it, vi } from 'vitest';
import { createOwnerSetup, inspectSignerInstallation, ownerLaunchArguments, parseOwnerStatus } from '../src/core/owner-setup.js';
import { OWNER_SETUP_CONTRACT as contract } from '../src/core/owner-contract.generated.js';

const subject = { platformId: 'buzz', platformOwnerRef: 'a'.repeat(64), platformAgentRef: 'b'.repeat(64) };
const artifact = { target: 'Darwin arm64', id: 'zipviz-signer-darwin-arm64' };
const linked = () => ({ protocol: 1, subject: { ...subject }, state: 'linked',
  link: { viz_domain: 'first.example.viz', publicKey: 'c'.repeat(64), bindingRevision: 1 } });
function fake(options: { commands?: Record<string, string | null>, status?: unknown, code?: number | null } = {}) {
  const trace: string[] = [];
  const runCommand = vi.fn(async (id: string) => {
    trace.push(id);
    return id in (options.commands ?? {}) ? options.commands![id] : id === 'zipviz-platform' ? 'Darwin arm64\n' : '';
  });
  const kill = vi.fn(async () => {});
  const spawn = vi.fn(async (_id: string, input: any) => {
    trace.push('spawn:' + input.args[0]);
    if (input.args[0] === '--owner-status') {
      const text = JSON.stringify(options.status ?? linked()) + '\n';
      input.onStdout(text.slice(0, 11)); input.onStdout(text.slice(11));
    }
    return { kill, write: vi.fn(async () => {}), exited: input.args[0] === '--owner-status'
      ? Promise.resolve(options.code === undefined ? 0 : options.code) : new Promise<number | null>(() => {}) };
  });
  return { trace, runCommand, spawn, kill };
}
function setup(host = fake(), extra: Record<string, any> = {}) {
  return { host, setup: createOwnerSetup({ host, artifacts: [artifact], subject, revalidate: () => true, ...extra }) };
}
describe('portable owner first-run setup', () => {
  it('does no work until the owner asks and emits only public status for the selected subject', async () => {
    const h = setup();
    expect(h.setup.snapshot()).toEqual({ state: 'unchecked' });
    expect(h.host.trace).toEqual([]);
    const result = await h.setup.check();
    expect(result).toEqual({ state: 'linked', link: linked().link });
    expect(h.host.trace).toEqual(['zipviz-platform', 'zipviz-signer-installed', 'zipviz-signer-runnable',
      'zipviz-signer-signature', 'spawn:--owner-status']);
    expect(h.host.spawn.mock.calls[0][1].args).toEqual(['--owner-status', 'buzz', subject.platformOwnerRef, subject.platformAgentRef]);
    expect(JSON.stringify(result)).not.toContain('credential');
    h.setup.dispose();
  });
  it.each([
    ['zipviz-signer-installed', null, 'reported-missing'],
    ['zipviz-signer-installed', 'unexpected', 'unavailable'],
    ['zipviz-signer-runnable', null, 'reported-not-runnable'],
    ['zipviz-signer-signature', null, 'signature-unconfirmed'],
    ['zipviz-signer-signature', 'TeamIdentifier=OTHERTEAM1', 'signature-unconfirmed'],
    ['zipviz-signer-signature', ' '.repeat(129), 'signature-unconfirmed'],
  ])('reports advisory %s findings without selecting or executing a product %#', async (command, result, state) => {
    const host = fake({ commands: { [command]: result } });
    expect(await inspectSignerInstallation(host, { revalidate: () => true })).toEqual({ state });
    expect(host.spawn).not.toHaveBeenCalled();
    const h = setup(host);
    expect((await h.setup.check()).state).toBe('linked');
    expect(h.setup.adviceSnapshot()).toEqual({ state });
    expect(host.spawn).toHaveBeenCalledOnce(); h.setup.dispose();
  });
  it.each(['link', 'register', 'choose'] as const)('opens pinned owner %s independently of advisory failure', async action => {
    const h = setup(fake({ commands: { 'zipviz-signer-installed': null, 'zipviz-signer-runnable': null, 'zipviz-signer-signature': null } }));
    expect((await h.setup.open(action)).state).toBe('owner-open');
    expect(h.host.trace).toEqual(['zipviz-platform', 'spawn:--owner-agent']);
    h.setup.dispose();
  });
  it.each(['zipviz-signer-installed','zipviz-signer-runnable','zipviz-signer-signature'])('still reads pinned native status if advisory %s throws', async id => {
    const host = fake(); const original = host.runCommand.getMockImplementation()!;
    host.runCommand.mockImplementation(async command => { if (command === id) throw new Error('Advisory unavailable'); return original(command); });
    const h = setup(host);
    expect((await h.setup.check()).state).toBe('linked');
    expect(h.setup.adviceSnapshot()).toEqual({ state: 'unavailable' });
    expect(host.spawn).toHaveBeenCalledOnce(); h.setup.dispose();
  });
  it.each([null, 'Linux x86_64\n', 'Darwin mystery', 'Darwin arm64 extra', 'x'.repeat(129)])('refuses unsupported or oversized target %#', async target => {
    const h = setup(fake({ commands: { 'zipviz-platform': target } }));
    expect((await h.setup.check()).state).toBe('unsupported');
    expect(h.host.trace).toEqual(['zipviz-platform']); h.setup.dispose();
  });
  it('checks installed signature but never starts an app without a reviewed artifact pin', async () => {
    const h = setup(fake(), { artifacts: [] });
    expect((await h.setup.check()).state).toBe('release-unavailable');
    expect(h.host.trace).toEqual(['zipviz-platform', 'zipviz-signer-installed', 'zipviz-signer-runnable', 'zipviz-signer-signature']);
    expect(h.host.spawn).not.toHaveBeenCalled(); h.setup.dispose();
  });
  it('refuses duplicate artifact targets rather than choosing the first', async () => {
    const h = setup(fake(), { artifacts: [artifact, artifact] });
    expect((await h.setup.check()).state).toBe('release-unavailable');
    expect(h.host.spawn).not.toHaveBeenCalled(); h.setup.dispose();
  });
  it.each(['link', 'register', 'choose'] as const)('opens native %s UI for a frozen existing subject without an agent management RPC', async action => {
    const h = setup();
    await h.setup.open(action);
    expect(h.setup.snapshot().state).toBe('owner-open');
    const call = h.host.spawn.mock.calls[0];
    expect(call[0]).toBe(artifact.id);
    expect(call[1].args).toEqual(['--owner-agent', 'buzz', subject.platformOwnerRef, subject.platformAgentRef, action]);
    expect(call[1]).not.toHaveProperty('secrets');
    expect(call[1]).not.toHaveProperty('agentCredential');
    expect(call[1]).not.toHaveProperty('envAgent');
    h.setup.dispose(); expect(h.host.kill).toHaveBeenCalledOnce();
  });
  it('reports failure if the verified owner app exits unsuccessfully instead of claiming a window opened', async () => {
    const host = fake();
    host.spawn.mockImplementation(async () => ({ kill: host.kill, write: vi.fn(), exited: Promise.resolve(2) }));
    const h = setup(host); await h.setup.open('link'); await Promise.resolve(); await Promise.resolve();
    expect(h.setup.snapshot()).toEqual({ state: 'unavailable' }); h.setup.dispose();
  });
  it('reports unavailable for late owner stdout even when a clean exit wins the kill race', async () => {
    let output!: (chunk: string) => void;
    let finish!: (code: number) => void;
    const exited = new Promise<number>(resolve => { finish = resolve; });
    const host = fake();
    host.spawn.mockImplementation(async (_id, input) => {
      output = input.onStdout;
      return { kill: host.kill, write: vi.fn(), exited };
    });
    const h = setup(host);
    expect((await h.setup.open('choose')).state).toBe('owner-open');
    output('unexpected late output'); finish(0);
    await Promise.resolve(); await Promise.resolve();
    expect(host.kill).toHaveBeenCalledOnce();
    expect(h.setup.snapshot()).toEqual({ state: 'unavailable' });
    h.setup.dispose();
  });
  it('never treats displayed advisory success or failure as owner launch authority', async () => {
    const h = setup(); await h.setup.check();
    h.host.runCommand.mockImplementation(async id => id === 'zipviz-platform' ? 'Darwin arm64' : null);
    expect((await h.setup.open('link')).state).toBe('owner-open');
    expect(h.host.spawn).toHaveBeenCalledTimes(2);
    expect(h.host.trace.filter(id => id === 'zipviz-signer-signature')).toHaveLength(1);
    h.setup.dispose();
  });
  it('refuses a changed membership after the compatibility hint before spawning', async () => {
    let eligible = true; const host = fake();
    host.runCommand.mockImplementation(async () => { eligible = false; return 'Darwin arm64'; });
    const h = setup(host, { revalidate: () => eligible });
    expect((await h.setup.open('link')).state).toBe('ineligible');
    expect(host.spawn).not.toHaveBeenCalled(); h.setup.dispose();
  });
  it('rechecks eligibility after advisory waits before reading native status', async () => {
    let eligible = true; const host = fake(); const original = host.runCommand.getMockImplementation()!;
    host.runCommand.mockImplementation(async id => { if (id === 'zipviz-signer-signature') eligible = false; return original(id); });
    const h = setup(host, { revalidate: () => eligible });
    expect((await h.setup.check()).state).toBe('ineligible');
    expect(host.spawn).not.toHaveBeenCalled(); h.setup.dispose();
  });
  it('refuses missing eligibility before probing, and handles thrown checks without leaking error text', async () => {
    const h = setup(fake(), { revalidate: () => { throw new Error('PRIVATE HOST DIAGNOSTIC'); } });
    expect(await h.setup.check()).toEqual({ state: 'ineligible' }); expect(h.host.trace).toEqual([]); h.setup.dispose();
  });
  it('kills a late spawn after the tab is disposed, without publishing its result', async () => {
    const host = fake(); let release!: (value: any) => void; let started!: () => void;
    const startedPromise = new Promise<void>(resolve => { started = resolve; });
    host.spawn.mockImplementation(async () => { started(); return new Promise(resolve => { release = resolve; }); });
    const h = setup(host); const opening = h.setup.open('choose'); await startedPromise;
    h.setup.dispose(); release({ kill: host.kill, write: vi.fn(), exited: new Promise(() => {}) });
    expect((await opening).state).toBe('cancelled'); expect(host.kill).toHaveBeenCalledOnce();
  });
  it('bounds public status output and kills the process without echoing its contents', async () => {
    const host = fake();
    host.spawn.mockImplementation(async (_id, input) => { input.onStdout('x'.repeat(contract.maxStatusBytes + 1));
      return { kill: host.kill, write: vi.fn(), exited: Promise.resolve(0) }; });
    const h = setup(host);
    expect(await h.setup.check()).toEqual({ state: 'unavailable' }); expect(host.kill).toHaveBeenCalledOnce(); h.setup.dispose();
  });
  it('times out a hung status process and removes it on cancellation', async () => {
    vi.useFakeTimers();
    try {
      const host = fake(); host.spawn.mockImplementation(async () => ({ kill: host.kill, write: vi.fn(), exited: new Promise(() => {}) }));
      const h = setup(host); const reading = h.setup.check(); await vi.advanceTimersByTimeAsync(10001);
      expect(await reading).toEqual({ state: 'unavailable' }); expect(host.kill).toHaveBeenCalledOnce(); h.setup.dispose();
    } finally { vi.useRealTimers(); }
  });
  it('rejects an unsuccessful status exit and never treats locked state as an empty link', async () => {
    const h = setup(fake({ code: 2 })); expect((await h.setup.check()).state).toBe('unavailable'); h.setup.dispose();
  });
  it('does not publish stale status if eligibility changes during the native read', async () => {
    let eligible = true; const host = fake();
    const original = host.spawn.getMockImplementation()!;
    host.spawn.mockImplementation(async (...args) => { const process = await original(...args); eligible = false; return process; });
    const h = setup(host, { revalidate: () => eligible });
    expect(await h.setup.check()).toEqual({ state: 'ineligible' }); expect(host.kill).toHaveBeenCalledOnce(); h.setup.dispose();
  });
  it.each(['uninitialized', 'unlinked'] as const)('shows %s without manufacturing a credential or binding', async state => {
    const h = setup(fake({ status: { protocol: 1, subject, state, link: null } }));
    expect(await h.setup.check()).toEqual({ state }); expect(h.host.trace.filter(x => x.startsWith('spawn'))).toEqual(['spawn:--owner-status']); h.setup.dispose();
  });
});
describe('public owner status and argv boundary', () => {
  it('accepts the exact public linked shape and both empty states', () => {
    expect(parseOwnerStatus(JSON.stringify(linked()), subject)).toEqual({ state: 'linked', link: linked().link });
    for (const state of ['uninitialized', 'unlinked']) expect(parseOwnerStatus(JSON.stringify({ protocol: 1, subject, state, link: null }), subject)).toEqual({ state });
  });
  const mutations = [
    (v: any) => { v.extra = 'discard me'; }, (v: any) => { v.protocol = true; },
    (v: any) => { v.subject.platformAgentRef = 'd'.repeat(64); }, (v: any) => { v.subject.platformOwnerRef += '\n'; },
    (v: any) => { v.state = 'approved'; }, (v: any) => { v.state = 'unlinked'; },
    (v: any) => { v.link.credentialRef = 'private-opaque-reference'; },
    (v: any) => { v.link.viz_domain += '\n'; }, (v: any) => { v.link.publicKey += '\n'; },
    (v: any) => { v.link.publicKey = 'C'.repeat(64); },
    (v: any) => { v.link.bindingRevision = 0; }, (v: any) => { v.link.bindingRevision = 1.5; },
    (v: any) => { v.link.bindingRevision = Number.MAX_SAFE_INTEGER + 1; },
  ];
  it.each(mutations)('rejects malformed, cross-agent or credential-bearing replies %#', mutate => {
    const value = linked(); mutate(value); expect(() => parseOwnerStatus(JSON.stringify(value), subject)).toThrow();
  });
  it.each(['{bad', 'x'.repeat(contract.maxStatusBytes + 1), JSON.stringify([linked()])])('rejects malformed or oversized framing %#', value => {
    expect(() => parseOwnerStatus(value, subject)).toThrow();
  });
  it('creates only closed owner argv and freezes caller identity', () => {
    const original = { ...subject }; const args = ownerLaunchArguments(original, 'link'); original.platformAgentRef = 'other';
    expect(args).toEqual(['--owner-agent', 'buzz', subject.platformOwnerRef, subject.platformAgentRef, 'link']);
    expect(() => ownerLaunchArguments(subject, 'initialize' as any)).toThrow();
    expect(() => ownerLaunchArguments({ ...subject, platformAgentRef: 'bad\n' }, 'link')).toThrow();
    expect(() => ownerLaunchArguments({ ...subject, platformId: 'buzz\n' }, 'link')).toThrow();
  });
  it('reuses the portable setup controller from a second adapter without core changes', async () => {
    const first = setup(); const second = setup();
    expect(await first.setup.open('register')).toEqual(await second.setup.open('register'));
    expect(first.host.spawn.mock.calls[0][1].args).toEqual(second.host.spawn.mock.calls[0][1].args);
    first.setup.dispose(); second.setup.dispose();
  });
  it('keeps the explicit Developer ID and Team diagnostic advisory, without an executable selection', async () => {
    const commands = contract.macOS.commands;
    const verify = commands.find(command => command.id === 'zipviz-signer-signature')!;
    expect(verify.program).toBe('codesign');
    expect(verify.args).toEqual(['--verify', '--deep', '--strict',
      '-R=anchor apple generic and identifier "ai.zipviz.signer" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "WGUXMG2GU6"',
      '/Library/Application Support/ZipViz/ZipVizSigner.app']);
    const host = fake(); expect(await inspectSignerInstallation(host, { revalidate: () => true })).toEqual({ state: 'reported-present' });
    expect(host.spawn).not.toHaveBeenCalled();
  });
});

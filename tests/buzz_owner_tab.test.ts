import { build } from 'esbuild';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
let apply: (context: any) => void; let folder: string;
const agent = { key: 'b'.repeat(64) + '@one.example', owner: 'a'.repeat(64), pubkey: 'b'.repeat(64), place: 'here', relay: 'wss://one.example' };
beforeAll(async () => {
  const bundle = await build({ entryPoints: ['integrations/buzz/plugin-source.ts'], bundle: true, platform: 'browser', format: 'esm', write: false,
    define: { __ZIPVIZ_SIGNER_ARTIFACTS__: JSON.stringify([{ target: 'Darwin arm64', id: 'zipviz-signer-darwin-arm64' }]) } });
  folder = await mkdtemp(join(tmpdir(), 'zipviz-owner-tab-'));
  const path = join(folder, 'plugin.mjs'); await writeFile(path, bundle.outputFiles[0].text);
  ({ apply } = await import(pathToFileURL(path).href));
});
afterAll(async () => { if (folder) await rm(folder, { recursive: true, force: true }); });
function hooks() {
  const slots: any[] = []; let cursor = 0; let effects: (() => void)[] = [];
  const equal = (a: readonly any[], b: readonly any[]) => a.length === b.length && a.every((value, i) => value === b[i]);
  const react = {
    createElement(type: string, props: any, ...children: any[]) { return { type, props, children }; },
    useState(initial: any) { const i = cursor++; if (!slots[i]) slots[i] = { value: typeof initial === 'function' ? initial() : initial };
      return [slots[i].value, (value: any) => { slots[i].value = value; }]; },
    useMemo(factory: any, deps: readonly any[]) { const i = cursor++; if (!slots[i] || !equal(slots[i].deps, deps)) slots[i] = { value: factory(), deps }; return slots[i].value; },
    useEffect(effect: any, deps: readonly any[]) { const i = cursor++; if (!slots[i] || !equal(slots[i].deps, deps)) {
      effects.push(() => { slots[i]?.cleanup?.(); slots[i] = { deps, effect, cleanup: effect() }; }); } },
  };
  return { react, render(component: any, selected: any) { cursor = 0; const tree = component({ agent: selected });
    const pending = effects; effects = []; pending.forEach(effect => effect()); return tree; },
    replay() { slots.forEach(slot => { if (slot?.effect) { slot.cleanup?.(); slot.cleanup = slot.effect(); } }); },
    unmount() { slots.forEach(slot => slot?.cleanup?.()); },
    remount() { slots.forEach(slot => slot?.cleanup?.()); slots.length = 0; effects = []; } };
}
function host(options: { trust?: string | null; status?: any; statusExit?: Promise<number | null> } = {}) {
  const h = hooks(); let tab: any; let unload = () => {}; let selected = agent;
  const state = { rows: [agent] as any[], memberships: [{ key: agent.key, origin: 'https://one.example', connected: true }] as any[] };
  const tools: any[] = [];
  const runCommand = vi.fn(async id => id === 'zipviz-platform' ? 'Darwin arm64' :
    id === 'zipviz-signer-signature' ? (options.trust === undefined ? '' : options.trust) : '');
  const kill = vi.fn(async () => {});
  const spawn = vi.fn(async (_id, input) => {
    if (input.args[0] === '--owner-status') input.onStdout(JSON.stringify(options.status ?? { protocol: 1,
      subject: { platformId: 'buzz', platformOwnerRef: selected.owner, platformAgentRef: selected.pubkey }, state: 'unlinked', link: null }) + '\n');
    return { write: vi.fn(), kill, exited: input.args[0] === '--owner-status' ? (options.statusExit ?? Promise.resolve(0)) : new Promise(() => {}) };
  });
  const request = vi.fn(async () => { throw new Error('Unexpected network'); });
  apply({ host: { runCommand, spawn, request }, react: h.react, effect(start: any) { unload = start(); },
    agents: { registerTab(value: any) { tab = value; }, addTool(value: any) { tools.push(value); }, addInstructions() {},
      snapshot() { return { status: 'ready', running: state.rows }; }, memberships() { return state.memberships; } } });
  const render = () => h.render(tab.component, selected);
  const find = (tree: any, label: string): any => {
    if (!tree || typeof tree !== 'object') return undefined;
    if (tree.type === 'button' && tree.children.includes(label)) return tree;
    return tree.children?.map((child: any) => find(child, label)).find(Boolean);
  };
  return { tab, tools, runCommand, spawn, kill, request, state, render, unload, unmount: h.unmount, replay: h.replay, remount: h.remount,
    select(next: any) { selected = next; },
    async click(label: string) { const button = find(render(), label); expect(button, label).toBeDefined(); await button.props.onClick(); return render(); } };
}
describe('Buzz existing-agent owner tab', () => {
  it('renders first-run actions without probing on apply or render, and does not add management tools', () => {
    const h = host(); const tree = JSON.stringify(h.render());
    expect(tree).toContain('Check installation'); expect(tree).toContain('Link a .viz I already hold');
    expect(tree).toContain('Register a .viz for this agent'); expect(tree).toContain('Choose or switch identity');
    expect(tree).toContain(agent.pubkey); expect(tree).toContain('across this agent');
    expect(h.runCommand).not.toHaveBeenCalled(); expect(h.spawn).not.toHaveBeenCalled(); expect(h.request).not.toHaveBeenCalled();
    expect(h.tools.map(tool => tool.name)).toEqual(['zipviz_lookup','zipviz_verify','zipviz_explain_verification','zipviz_status','zipviz_sign_message']);
    h.unmount(); h.unload();
  });
  it.each([['Link a .viz I already hold', 'link'], ['Register a .viz for this agent', 'register'], ['Choose or switch identity', 'choose']])('routes %s only to the selected existing agent', async (label, action) => {
    const h = host(); const tree = await h.click(label);
    expect(h.spawn.mock.calls[0][1].args).toEqual(['--owner-agent', 'buzz', agent.owner, agent.pubkey, action]);
    expect(JSON.stringify(tree)).toContain('native owner window'); expect(JSON.stringify(tree)).not.toContain('Identity linked successfully');
    expect(h.request).not.toHaveBeenCalled(); h.unmount(); expect(h.kill).toHaveBeenCalledOnce(); h.unload();
  });
  it('displays only the protected public identity and fingerprint returned for this subject', async () => {
    const h = host({ status: { protocol: 1, subject: { platformId: 'buzz', platformOwnerRef: agent.owner, platformAgentRef: agent.pubkey },
      state: 'linked', link: { viz_domain: 'linked.example.viz', publicKey: 'c'.repeat(64), bindingRevision: 3 } } });
    const tree = JSON.stringify(await h.click('Check installation'));
    expect(tree).toContain('linked.example.viz'); expect(tree).toContain('c'.repeat(64)); expect(tree).not.toContain('credentialRef');
    h.unmount(); h.unload();
  });
  it('labels the publisher diagnostic advisory and still reads the pinned native status', async () => {
    const h = host({ trust: null }); const tree = JSON.stringify(await h.click('Check installation'));
    expect(tree).toContain('https://github.com/ZipViz/zipviz-mcp/releases'); expect(tree).toContain('signature');
    expect(tree).toContain('Advisory'); expect(tree).toContain('ZipVizSigner is ready');
    expect(h.spawn).toHaveBeenCalledOnce(); h.unmount(); h.unload();
  });
  it('refuses stale or remote agent context before host commands', async () => {
    const h = host(); h.render(); h.state.rows = [{ ...agent, place: 'elsewhere' }];
    const tree = JSON.stringify(await h.click('Link a .viz I already hold'));
    expect(tree).toContain('unavailable'); expect(h.runCommand).not.toHaveBeenCalled(); h.unmount(); h.unload();
  });
  it('discards the old agent display when the selected agent changes', async () => {
    const h = host({ status: { protocol: 1, subject: { platformId: 'buzz', platformOwnerRef: agent.owner, platformAgentRef: agent.pubkey },
      state: 'linked', link: { viz_domain: 'linked.example.viz', publicKey: 'c'.repeat(64), bindingRevision: 3 } } });
    await h.click('Check installation');
    const next = { ...agent, pubkey: 'd'.repeat(64), key: 'd'.repeat(64) + '@one.example' };
    h.state.rows = [next]; h.state.memberships = [{ key: next.key, origin: 'https://one.example', connected: true }]; h.select(next);
    const tree = JSON.stringify(h.render()); expect(tree).not.toContain('linked.example.viz'); expect(tree).toContain(next.pubkey);
    h.unmount(); h.unload();
  });
  it('survives the released Buzz StrictMode effect cleanup and replay without I/O', async () => {
    const h = host(); h.render(); h.replay();
    expect(h.runCommand).not.toHaveBeenCalled(); expect(h.spawn).not.toHaveBeenCalled();
    const tree = JSON.stringify(await h.click('Check installation'));
    expect(tree).toContain('ZipVizSigner is ready'); expect(h.spawn).toHaveBeenCalledOnce();
    h.unmount(); h.unload();
  });
  it('can retry after a not-ready membership becomes ready without remounting', async () => {
    const h = host(); h.state.rows = []; h.render(); h.state.rows = [agent];
    expect(JSON.stringify(await h.click('Check installation'))).toContain('ZipVizSigner is ready');
    h.unmount(); h.unload();
  });
  it('owns a fresh controller after an actual unmount and remount', async () => {
    const h = host(); await h.click('Choose or switch identity'); h.remount();
    expect(h.kill).toHaveBeenCalledOnce();
    expect(JSON.stringify(await h.click('Check installation'))).toContain('ZipVizSigner is ready');
    h.unmount(); h.unload();
  });
  it('never paints an old asynchronous link result into a newly selected agent', async () => {
    let finish!: (code: number) => void;
    const statusExit = new Promise<number>(resolve => { finish = resolve; });
    const h = host({ statusExit, status: { protocol: 1, subject: { platformId: 'buzz', platformOwnerRef: agent.owner, platformAgentRef: agent.pubkey },
      state: 'linked', link: { viz_domain: 'old.example.viz', publicKey: 'c'.repeat(64), bindingRevision: 1 } } });
    const reading = h.click('Check installation'); await vi.waitFor(() => expect(h.spawn).toHaveBeenCalledOnce());
    const next = { ...agent, pubkey: 'd'.repeat(64), key: 'd'.repeat(64) + '@one.example' };
    h.state.rows = [next]; h.state.memberships = [{ key: next.key, origin: 'https://one.example', connected: true }]; h.select(next); h.render();
    finish(0); await reading;
    expect(JSON.stringify(h.render())).not.toContain('old.example.viz'); expect(h.kill).toHaveBeenCalledOnce();
    h.unmount(); h.unload();
  });
  it('kills an owner window on plugin unload even while the tab is mounted', async () => {
    const h = host(); await h.click('Choose or switch identity'); h.unload(); expect(h.kill).toHaveBeenCalledOnce(); h.unmount();
  });
});

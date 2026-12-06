// Buzz API v1 adapter. Shared behavior and protocol validation live in the core.
import {
  createZipVizCore, ZIPVIZ_TOOLS, VERIFY_PEER_INSTRUCTIONS,
  createSignerClient, createJsonLineChannel,
  type AgentSubject, type SignerPort,
} from '../../src/core/index.js';

type Args = Record<string, unknown>;
type Agent = {
  key: string; pubkey: string; owner: string; relay: string; place: string;
  deleting?: true; unfinished?: true; executionBinding?: unknown;
};
type Client = { key?: string; pubkey?: string; owner?: string; signal?: AbortSignal };
type Process = {
  write(data: string): Promise<void>; kill(): Promise<void>; exited: Promise<number | null>;
};
type Context = {
  host: {
    request: Parameters<typeof createZipVizCore>[0]['request'];
    runCommand?(id: string): Promise<string | null>;
    spawn?(id: string, options: { args: readonly string[]; onStdout(data: string): void; env: Record<string, null> }): Promise<Process>;
  };
  agents: {
    addTool(tool: { name: string; description: string; inputSchema: Readonly<Args>; call(client: Client, context: unknown, args: Args): Promise<string> }): void;
    addInstructions(input: { id: string; text: string }): void;
    registerTab(tab: { id: string; title: string; when(agent: Agent): boolean; component(props: { agent: Agent }): unknown }): void;
    snapshot(): { status: string; running: readonly Agent[] };
    memberships(pubkey: string): readonly { key: string; origin: string; connected: boolean; deleting?: true }[];
  };
  react: { createElement(type: string, props: Args | null, ...children: unknown[]): unknown };
  effect(start: () => () => void): void;
};
type Artifact = Readonly<{ target: string; id: string }>;
// Defined only at build time from the reviewed artifact catalog. No runtime override.
declare const __ZIPVIZ_SIGNER_ARTIFACTS__: readonly Artifact[];

export const inject = ['agents', 'host', 'react'];

export function apply(ctx: Context): void {
  let active = true;
  const pending = new Set<() => void>();
  ctx.effect(() => () => {
    active = false;
    for (const stop of [...pending]) stop();
    pending.clear();
  });

  const unavailable = (): never => { throw new Error('E_SIGNER_UNAVAILABLE'); };
  // Buzz v1.0.11 stores Agent.relay as wss:, but memberships() returns
  // its canonical https: origin. Keep its relayOrigin raw-origin checks:
  // URL alone would silently normalize paths and empty query/fragment markers.
  const canonicalRelay = (value: string, allowWss = false): string | undefined => {
    if (typeof value !== 'string') return undefined;
    const input = value.trim();
    const secureOrigin = allowWss
      ? /^(?:wss|https):\/\/[^/?#\\\s@]+\/?$/i
      : /^https:\/\/[^/?#\\\s@]+\/?$/i;
    if (input.length > 2048 || !secureOrigin.test(input)) return undefined;
    try {
      const url = new URL(input);
      url.protocol = 'https:';
      // DNS's final dot is an alias, not a different community.
      if (url.hostname.endsWith('.')) url.hostname = url.hostname.slice(0, -1);
      return url.origin;
    } catch { return undefined; }
  };
  function resolve(client: Client): { subject: AgentSubject; key: string; relay: string } | undefined {
    if (!active || !client.owner || !client.pubkey || !client.key) return undefined;
    try {
      const snapshot = ctx.agents.snapshot();
      if (snapshot.status !== 'ready') return undefined;
      const rows = snapshot.running.filter(agent => agent.key === client.key && agent.pubkey === client.pubkey && agent.owner === client.owner);
      if (rows.length !== 1) return undefined;
      const agent = rows[0];
      if (agent.place !== 'here' || agent.deleting || agent.unfinished || agent.executionBinding) return undefined;
      const memberships = ctx.agents.memberships(client.pubkey).filter(member => member.key === agent.key);
      if (memberships.length !== 1 || !memberships[0].connected || memberships[0].deleting) return undefined;
      const relay = canonicalRelay(memberships[0].origin);
      if (!relay || relay !== canonicalRelay(agent.relay, true)) return undefined;
      return { subject: { platformId: 'buzz', platformOwnerRef: agent.owner, platformAgentRef: agent.pubkey }, key: agent.key, relay };
    } catch { return undefined; }
  }

  const signer: SignerPort = {
    async signMessage(request, options) {
      if (!active || options.signal?.aborted || !__ZIPVIZ_SIGNER_ARTIFACTS__.length || !ctx.host.runCommand || !ctx.host.spawn) return unavailable();
      const target = await ctx.host.runCommand('zipviz-platform').catch(() => null);
      // The fixed uname command is a compatibility hint, never authorization.
      if (typeof target !== 'string' || new TextEncoder().encode(target).byteLength > 128) return unavailable();
      const artifacts = __ZIPVIZ_SIGNER_ARTIFACTS__.filter(artifact => artifact.target === target.trim());
      if (artifacts.length !== 1 || !active || options.signal?.aborted) return unavailable();
      let process: Process | undefined;
      let killed = false;
      const stopProcess = () => { if (process && !killed) { killed = true; void process.kill().catch(() => {}); } };
      const channel = createJsonLineChannel(
        line => process ? process.write(line) : Promise.reject(new Error('E_SIGNER_UNAVAILABLE')),
        stopProcess,
      );
      const stop = () => channel.close();
      pending.add(stop);
      try {
        process = await ctx.host.spawn(artifacts[0].id, {
          args: ["--stdio"],
          onStdout: chunk => channel.receive(chunk),
          // Defense in depth only. Native hardening/protected service principals
          // are the boundary, including environment inherited from login shells.
          env: { NODE_OPTIONS: null, NODE_PATH: null, DYLD_INSERT_LIBRARIES: null, DYLD_LIBRARY_PATH: null, LD_PRELOAD: null, LD_LIBRARY_PATH: null },
        });
        if (!active || options.signal?.aborted) return unavailable();
        void process.exited.then(() => channel.fail(), () => channel.fail());
        return await createSignerClient(channel).signMessage(request, options);
      } finally {
        pending.delete(stop);
        channel.close();
        stopProcess();
      }
    },
  };
  const core = createZipVizCore({ request: input => ctx.host.request(input), signer });
  for (const tool of ZIPVIZ_TOOLS) {
    ctx.agents.addTool({
      ...tool,
      async call(client, _context, args) {
        if (tool.name !== 'zipviz_sign_message') return core.callTool(tool.name, args);
        const caller = resolve(client);
        return core.callTool(tool.name, args, {
          subject: caller?.subject,
          signal: client.signal,
          revalidate: () => {
            const current = resolve(client);
            return !!current && !!caller && current.key === caller.key && current.relay === caller.relay &&
              current.subject.platformOwnerRef === caller.subject.platformOwnerRef && current.subject.platformAgentRef === caller.subject.platformAgentRef;
          },
        });
      },
    });
  }
  ctx.agents.addInstructions({ id: 'verify-peer', text: VERIFY_PEER_INSTRUCTIONS });
  ctx.agents.registerTab({
    id: 'identity', title: 'ZipViz',
    when: agent => agent.place === 'here' && !agent.deleting && !agent.unfinished,
    component: () => ctx.react.createElement('section', null,
      ctx.react.createElement('p', null, 'ZipViz links an existing agent to an identity its owner holds. A link applies across this agent’s communities on this device.'),
      ctx.react.createElement('p', null, 'Public lookup, verification and standing are available. Signing setup is unavailable until a reviewed native signer release is installed.'),
      ctx.react.createElement('p', null, 'Opening this tab does not access a private key or request authentication. This plugin has not linked or registered an identity.')),
  });
}

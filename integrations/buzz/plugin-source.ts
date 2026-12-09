// Buzz API v1 adapter. Shared behavior and protocol validation live in the core.
import {
  createZipVizCore, ZIPVIZ_TOOLS, VERIFY_PEER_INSTRUCTIONS,
  createSignerClient, createJsonLineChannel, createOwnerSetup, selectSignerArtifact, OWNER_SETUP_CONTRACT,
  type OwnerSetupState,
  type AgentSubject, type SignerPort,
  runNostrLink, NostrLinkError, type NostrEventTemplate,
} from '../../src/core/index.js';

type Args = Record<string, unknown>;
type Agent = {
  key: string; pubkey: string; owner: string; relay: string; place: string;
  deleting?: true; unfinished?: true; executionBinding?: unknown;
};
type Client = {
  key?: string; pubkey?: string; owner?: string; signal?: AbortSignal;
  /** Buzz 1.0: signs a template as the agent, with the agent's own key, and posts it. */
  publish?(template: NostrEventTemplate): Promise<unknown>;
};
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
  react: {
    createElement(type: string, props: Args | null, ...children: unknown[]): unknown;
    useState?<T>(initial: T | (() => T)): [T, (value: T) => void];
    useMemo?<T>(factory: () => T, dependencies: readonly unknown[]): T;
    useEffect?(effect: () => void | (() => void), dependencies: readonly unknown[]): void;
  };
  effect(start: () => () => void): void;
};
type Artifact = Readonly<{ target: string; id: string }>;
// Defined only at build time from the reviewed artifact catalog. No runtime override.
declare const __ZIPVIZ_SIGNER_ARTIFACTS__: readonly Artifact[];
// ELU-1252, defined only at build time from integrations/buzz/nostr-link.json. Off.
declare const __ZIPVIZ_NOSTR_LINK__: boolean;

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
      const installation = await selectSignerArtifact(ctx.host, __ZIPVIZ_SIGNER_ARTIFACTS__, {
        signal: options.signal,
        revalidate: async () => active && (options.revalidate ? await options.revalidate() : true),
      });
      if (installation.state !== 'ready' || !active || options.signal?.aborted) return unavailable();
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
        process = await ctx.host.spawn(installation.artifact.id, {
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
  // A build that does not define the switch leaves it off.
  if (typeof __ZIPVIZ_NOSTR_LINK__ !== 'undefined' && __ZIPVIZ_NOSTR_LINK__ === true) {
    // ELU-1252. The agent signs its own half through Buzz; the signer signs the
    // .viz half after review and Touch ID and submits both. No key passes here.
    ctx.agents.addTool({
      name: 'zipviz_link_nostr',
      description: 'Publish (or revoke) the public proof that this Buzz agent and its linked .viz name belong together. You sign your half with your own Buzz key; the owner reviews and approves the .viz half in ZipVizSigner. Your half is posted to this community.',
      inputSchema: { type: 'object', properties: { action: { type: 'string', enum: ['link', 'revoke'] } }, required: ['action'], additionalProperties: false },
      async call(client, _context, args) {
        try {
          const action = args.action;
          if ((action !== 'link' && action !== 'revoke') || Object.keys(args).length !== 1) throw new NostrLinkError('E_LINK_SHAPE');
          if (typeof client.publish !== 'function') throw new NostrLinkError('E_LINK_ONE_SIDED');
          const caller = resolve(client);
          if (!caller) throw new NostrLinkError('E_INELIGIBLE');
          const publish = client.publish.bind(client);
          const result = await runNostrLink({
            host: { request: input => ctx.host.request(input), runCommand: ctx.host.runCommand?.bind(ctx.host), spawn: ctx.host.spawn?.bind(ctx.host) },
            artifacts: __ZIPVIZ_SIGNER_ARTIFACTS__, subject: caller.subject, purpose: action, publish,
            signal: client.signal,
            revalidate: () => {
              const current = resolve(client);
              return active && !!current && current.key === caller.key && current.relay === caller.relay &&
                current.subject.platformOwnerRef === caller.subject.platformOwnerRef && current.subject.platformAgentRef === caller.subject.platformAgentRef;
            },
          });
          return JSON.stringify(result);
        } catch (error) {
          const code = error instanceof NostrLinkError ? error.code : 'E_SIGNER_UNAVAILABLE';
          const registry = error instanceof NostrLinkError && error.registryCode ? { registry_code: error.registryCode } : {};
          return JSON.stringify({ error: code, ...registry });
        }
      },
    });
  }
  ctx.agents.addInstructions({ id: 'verify-peer', text: VERIFY_PEER_INSTRUCTIONS });
  ctx.agents.registerTab({
    id: 'identity', title: 'ZipViz',
    when: agent => agent.place === 'here' && !agent.deleting && !agent.unfinished && !agent.executionBinding,
    component: function OwnerIdentity({ agent }) {
      const React = ctx.react;
      const intro = 'ZipViz links an existing agent to an identity its owner holds. A link applies across this agent’s communities on this device.';
      const privacy = 'Opening this tab does not access a private key or request authentication. Public verification is already available.';
      if (!React.useMemo || !React.useState || !React.useEffect) return React.createElement('section', null,
        React.createElement('p', null, intro), React.createElement('p', null, privacy));
      // Memoize only inert routing data. Each effect owns a fresh controller,
      // including React StrictMode cleanup/replay on the released Buzz host.
      const holder = React.useMemo(() => ({
        current: undefined as ReturnType<typeof createOwnerSetup> | undefined,
        client: Object.freeze({ key: agent.key, owner: agent.owner, pubkey: agent.pubkey }),
      }), [agent.key, agent.owner, agent.pubkey]);
      const [view, setView] = React.useState({ holder, state: { state: 'unchecked' } as OwnerSetupState });
      const state: OwnerSetupState = view.holder === holder ? view.state : { state: 'unchecked' };
      React.useEffect(() => {
        let original: ReturnType<typeof resolve>;
        const controller = createOwnerSetup({ host: ctx.host, artifacts: __ZIPVIZ_SIGNER_ARTIFACTS__,
          subject: { platformId: 'buzz', platformOwnerRef: holder.client.owner, platformAgentRef: holder.client.pubkey },
          revalidate: () => {
            const current = resolve(holder.client);
            if (!current) return false;
            if (!original) original = current;
            return original.key === current.key && original.relay === current.relay &&
              original.subject.platformOwnerRef === current.subject.platformOwnerRef && original.subject.platformAgentRef === current.subject.platformAgentRef;
          },
        });
        holder.current = controller;
        setView({ holder, state: controller.snapshot() });
        const unsubscribe = controller.subscribe(() => {
          if (holder.current === controller) setView({ holder, state: controller.snapshot() });
        });
        const stop = () => {
          unsubscribe(); controller.dispose();
          if (holder.current === controller) holder.current = undefined;
          pending.delete(stop);
        };
        pending.add(stop);
        return stop;
      }, [holder]);
      const messages: Record<OwnerSetupState['state'], string> = {
        unchecked: 'Check installation to set up this existing agent.',
        checking: 'Reading native public identity and advisory installation diagnostics.',
        opening: 'Selecting the pinned ZipVizSigner release before opening owner review.',
        'owner-open': 'Continue in the native owner window. After closing it, check installation again to refresh the identity.',
        unsupported: 'Native ZipViz signing setup is unavailable on this platform. Public verification remains available.',
        'release-unavailable': 'This plugin has no matching reviewed signer release enabled yet. Install the matching signed app when a release is available.',
        unavailable: 'ZipVizSigner is unavailable or its store is locked. Check the app in macOS, then try again.',
        ineligible: 'Setup is unavailable for this agent’s current local membership. Reopen the agent when it is ready.',
        cancelled: 'Setup was cancelled. Nothing is linked by opening this tab.',
        uninitialized: 'ZipVizSigner is ready. Its native owner window will ask before initializing the store or creating a credential.',
        unlinked: 'ZipVizSigner is ready. Choose how to link this existing agent.',
        linked: 'This existing agent has a linked ZipViz identity on this device.',
      };
      const advice = holder.current?.adviceSnapshot();
      const adviceMessages = {
        'reported-present': 'Advisory checks report the app and requested signature requirement present.',
        'reported-missing': 'Advisory checks could not find the app. Use the official release page if installation is needed.',
        'reported-not-runnable': 'Advisory checks could not confirm that the app can run.',
        'signature-unconfirmed': 'Advisory checks could not confirm the requested signature and publisher requirement.',
        unavailable: 'Advisory installation checks were unavailable.',
      };
      const busy = ['checking', 'opening', 'owner-open'].includes(state.state);
      const button = (label: string, action: () => Promise<unknown>) => React.createElement('button',
        { type: 'button', disabled: busy, onClick: action }, label);
      return React.createElement('section', { style: { display: 'grid', gap: 'var(--space-2)' } },
        React.createElement('p', null, intro),
        React.createElement('p', null, 'Existing agent public reference: ', React.createElement('code', { style: { overflowWrap: 'anywhere' } }, agent.pubkey)),
        React.createElement('p', null, privacy),
        React.createElement('p', { role: 'status', 'aria-live': 'polite' }, messages[state.state]),
        advice ? React.createElement('p', null, adviceMessages[advice.state], ' These diagnostics can be spoofed. Signing uses only the reviewed app and its native security checks and approval.') : null,
        state.state === 'linked' ? React.createElement('div', null,
          React.createElement('p', null, 'Linked identity: ', state.link.viz_domain),
          React.createElement('p', null, 'Public key fingerprint: ', React.createElement('code', { style: { overflowWrap: 'anywhere' } }, state.link.publicKey))) : null,
        button('Check installation', () => holder.current?.check() ?? Promise.resolve({ state: 'cancelled' })),
        React.createElement('div', { style: { display: 'flex', flexWrap: 'wrap', gap: 'var(--space-2)' } },
          button('Link a .viz I already hold', () => holder.current?.open('link') ?? Promise.resolve({ state: 'cancelled' })),
          button('Register a .viz for this agent', () => holder.current?.open('register') ?? Promise.resolve({ state: 'cancelled' })),
          button('Choose or switch identity', () => holder.current?.open('choose') ?? Promise.resolve({ state: 'cancelled' }))),
        React.createElement('p', null, 'The native owner window lets you choose among held credentials. Creating a credential and linking or changing an identity each require your explicit approval. Requested registration names are subject to registry allocation.'),
        React.createElement('a', { href: OWNER_SETUP_CONTRACT.macOS.releaseUrl, target: '_blank', rel: 'noopener noreferrer' }, 'Install signed ZipVizSigner'),
        React.createElement('p', null, 'Install only the matching signed app from the official release page. This plugin never downloads or installs it for you.'));
    },
  });
}

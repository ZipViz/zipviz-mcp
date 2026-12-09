// ELU-1252 acceptance with a fake Buzz host, a fake signer and a fake registry
// that follows the ELU-724 link rules. Synthetic .example.viz data only; Buzz
// 1.0 is never installed or run.
import { execFileSync } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey, sign as edSign, verify as edVerify } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { describe, expect, it, vi } from 'vitest';
import {
  bindSignedStatement, checkAgentEvent, checkLinkChallenge, nostrEventSerialization, NostrLinkError, runNostrLink,
} from '../src/core/nostr-link.js';
import * as shipped from '../integrations/buzz/plugin.js';

const vectors = JSON.parse(readFileSync('test-vectors/nostr-link-v1.json', 'utf8'));
// Runtime test-only key from a public phrase; never stored, never a real agent's.
const seed = createHash('sha256').update('zipviz ELU-1252 fake-host test key').digest();
const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
const publicKey = createPublicKey(privateKey);
const vizKey = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('hex');
const base = vectors.cases.find((item: any) => item.name === 'link-both-halves');
// The fake-host flow signs with its runtime key; the vectors' patterned .viz key is shape-only.
const agent: string = base.expected.nostr_pubkey;
const otherAgent = 'bc'.repeat(32);
const domain = 'first.example.viz';
const incarnation: string = base.challenge.incarnation;
const T0 = base.expected.now_ms;
const subject = { platformId: 'buzz', platformOwnerRef: 'a'.repeat(64), platformAgentRef: agent };
const artifacts = [{ target: 'Darwin arm64', id: 'zipviz-signer-darwin-arm64' }];
const V = 'zipviz:identity-link:v2';
const sha = (text: string) => createHash('sha256').update(text).digest('hex');

/** Follows the ELU-724 rules: both halves to link, either to revoke, generations only go up, a revoked link never comes back. */
function fakeRegistry(now: () => number) {
  const consumed = new Map<string, number>();
  const live = new Map<string, { generation: number; status: 'active' | 'revoked' }>();
  const evidence = new Set<string>();
  const stored: string[] = [];
  let tamper: ((challenge: any) => any) | undefined;
  const statement = (f: any) => [V, f.purpose, 'api.zipviz.ai', f.domain, f.ed25519_key, f.nostr_pubkey, f.incarnation, f.revision, f.generation, f.issued_at, f.expires_at].join(':');
  const reply = (status: number, body: unknown) => ({ status, headers: {}, body: JSON.stringify(body) });
  function challenge(name: string, nostr: string, purpose: 'link' | 'revoke') {
    const pair = name + ':' + nostr;
    const current = live.get(pair);
    if (purpose === 'revoke' && current?.status !== 'active') return reply(404, { error: 'not found', code: 'E_LINK_NOT_FOUND' });
    const generation = purpose === 'link' ? (consumed.get(pair) ?? 0) + 1 : current!.generation;
    const issued_at = now(), expires_at = issued_at + 600000;
    const f = { v: V, purpose, domain: name, ed25519_key: vizKey, nostr_pubkey: nostr, incarnation, revision: 0, generation, issued_at, expires_at };
    let body: any = { v: V, purpose, statement: statement(f), domain: name, ed25519_key: vizKey, nostr_pubkey: nostr, incarnation, revision: 0,
      generation, issued_at, expires_at, nostr_event_template: { kind: 30388, tags: [['d', name], ['p', nostr], ['v', V]], content: statement(f) } };
    if (tamper) {
      // A tampered field is served consistently (statement and template rebuilt) unless the tamper replaced the statement itself.
      const original = body.statement;
      body = tamper(body);
      if (body.statement === original) {
        body.statement = statement(body);
        body.nostr_event_template = { kind: 30388, tags: [['d', body.domain], ['p', body.nostr_pubkey], ['v', V]], content: body.statement };
      }
    }
    return reply(200, body);
  }
  function submit(name: string, nostr: string, purpose: 'link' | 'revoke', text: string) {
    if (Buffer.byteLength(text) > 8192) return reply(413, { code: 'E_CONSENT_TOO_LARGE' });
    if (evidence.has(sha(text))) return reply(409, { code: 'E_REPLAY' });
    const doc = JSON.parse(text);
    const parts = String(doc.statement).split(':');
    if (doc.v !== V || parts.length !== 13 || parts[3] !== purpose || parts[5] !== name || parts[7] !== nostr) return reply(400, { code: 'E_CONSENT_STATEMENT' });
    const generation = Number(parts[10]), expires = Number(parts[12]);
    if (expires <= now()) return reply(401, { code: 'E_CONSENT_EXPIRED' });
    const hasEd = 'ed25519_sig' in doc, hasNostr = 'nostr_event' in doc;
    if (purpose === 'link' ? !(hasEd && hasNostr) : !(hasEd || hasNostr)) return reply(403, { code: 'E_CONSENT_SIGNERS' });
    if (hasEd && !edVerify(null, Buffer.from(doc.statement), publicKey, Buffer.from(doc.ed25519_sig, 'hex'))) return reply(403, { code: 'E_CONSENT_ED25519_SIG' });
    if (hasNostr && (doc.nostr_event.content !== doc.statement || doc.nostr_event.pubkey !== nostr ||
        sha(nostrEventSerialization(doc.nostr_event)) !== doc.nostr_event.id)) return reply(403, { code: 'E_CONSENT_CONTENT_MISMATCH' });
    const pair = name + ':' + nostr;
    if (purpose === 'link') {
      if (generation !== (consumed.get(pair) ?? 0) + 1) return reply(409, { code: 'E_GENERATION_ORDER' });
      if (live.get(pair)?.status === 'active') return reply(409, { code: 'E_LINK_CONFLICT' });
      consumed.set(pair, generation); live.set(pair, { generation, status: 'active' });
    } else {
      const current = live.get(pair);
      if (!current || current.status !== 'active' || current.generation !== generation) return reply(404, { code: 'E_LINK_NOT_FOUND' });
      current.status = 'revoked';
    }
    evidence.add(sha(text)); stored.push(text);
    // The exact ELU-724 answers: a revoke answer carries no generation.
    return reply(purpose === 'link' ? 201 : 200, purpose === 'link'
      ? { proof_id: '00000000-0000-4000-8000-000000000001', domain: name, subject: nostr, generation, status: 'active', verified_at: now() }
      : { proof_id: '00000000-0000-4000-8000-000000000001', domain: name, subject: nostr, status: 'revoked', revoked_at: now() });
  }
  const request = vi.fn(async (input: { url: string; method: string; body?: string }) => {
    const url = new URL(input.url);
    expect(url.origin).toBe('https://api.zipviz.ai');
    let m = /^\/v1\/agent\/([^/]+)\/links\/nostr\/([0-9a-f]{64})\/challenge$/.exec(url.pathname);
    if (m && input.method === 'GET') return challenge(m[1], m[2], url.searchParams.get('purpose') === 'revoke' ? 'revoke' : 'link');
    m = /^\/v1\/agent\/([^/]+)\/links\/nostr$/.exec(url.pathname);
    if (m && input.method === 'POST') return submit(m[1], JSON.parse(input.body!).statement.split(':')[7], 'link', input.body!);
    m = /^\/v1\/agent\/([^/]+)\/links\/nostr\/([0-9a-f]{64})\/revoke$/.exec(url.pathname);
    if (m && input.method === 'POST') return submit(m[1], m[2], 'revoke', input.body!);
    throw new Error('Unexpected request ' + input.method + ' ' + input.url);
  });
  return { request, stored, live, setTamper(next?: (c: any) => any) { tamper = next; } };
}

/** Stands in for the Mac signer: rereads the statement from the registry, checks both halves, then asks for Touch ID. */
function fakeSigner(registry: ReturnType<typeof fakeRegistry>, now: () => number, link = { viz_domain: domain, publicKey: vizKey, bindingRevision: 1 }) {
  const counts = { touchId: 0, launches: 0 };
  const spawn = vi.fn(async (_id: string, options: { args: readonly string[]; onStdout(data: string): void }) => {
    const args = options.args;
    let finish!: (code: number) => void;
    const exited = new Promise<number>(resolve => { finish = resolve; });
    queueMicrotask(async () => {
      try {
        if (args[0] === '--owner-status') {
          options.onStdout(JSON.stringify({ protocol: 1, subject: { platformId: args[1], platformOwnerRef: args[2], platformAgentRef: args[3] }, state: 'linked', link }));
          return finish(0);
        }
        if (args[0] !== '--nostr-link' || args.length !== 2) return finish(2);
        counts.launches++;
        const request = JSON.parse(Buffer.from(args[1], 'base64url').toString('utf8'));
        if (request.domain !== link.viz_domain) return finish(2);
        const path = `/v1/agent/${request.domain}/links/nostr/${request.subject.platformAgentRef}/challenge?purpose=${request.purpose}`;
        const got = await registry.request({ url: 'https://api.zipviz.ai' + path, method: 'GET' } as any);
        const fresh = checkLinkChallenge(JSON.parse(got.body), { purpose: request.purpose, domain: link.viz_domain,
          ed25519Key: link.publicKey, nostrPubkey: request.subject.platformAgentRef }, now());
        const challenge = request.nostr_event ? bindSignedStatement(fresh, request.nostr_event.content, now()) : fresh;
        const event = checkAgentEvent(request.nostr_event, challenge, now(), e => sha(nostrEventSerialization(e)));
        counts.touchId++;
        const ed25519_sig = edSign(null, Buffer.from(challenge.statement), privateKey).toString('hex');
        const body = JSON.stringify(event ? { v: V, statement: challenge.statement, ed25519_sig, nostr_event: event } : { v: V, statement: challenge.statement, ed25519_sig });
        const target = request.purpose === 'link' ? `/v1/agent/${request.domain}/links/nostr` : `/v1/agent/${request.domain}/links/nostr/${request.subject.platformAgentRef}/revoke`;
        const posted = await registry.request({ url: 'https://api.zipviz.ai' + target, method: 'POST', body } as any);
        if (posted.status !== 200 && posted.status !== 201) return finish(3);
        const result = JSON.parse(posted.body);
        options.onStdout(JSON.stringify({ v: 1, purpose: request.purpose, domain: result.domain, nostr_pubkey: result.subject, generation: challenge.generation, status: result.status }));
        finish(0);
      } catch { finish(4); }
    });
    return { kill: async () => finish(9), exited };
  });
  const runCommand = vi.fn(async (id: string) => id === 'zipviz-platform' ? 'Darwin arm64' : '');
  return { spawn, runCommand, counts };
}

/** The agent's half: Buzz signs with the agent's own key. Synthetic: the sig is not real BIP-340. */
function agentPublisher(now: () => number, pubkey = agent, mutate?: (e: any) => any) {
  const published: any[] = [];
  const publish = vi.fn(async (template: { kind: number; tags: string[][]; content: string }) => {
    let event: any = { pubkey, created_at: Math.floor(now() / 1000), kind: template.kind, tags: template.tags, content: template.content };
    event = { id: sha(nostrEventSerialization(event)), ...event, sig: '5a'.repeat(64) };
    if (mutate) event = mutate(event);
    published.push(event);
    return event;
  });
  return { publish, published };
}

function setup(options: { mutate?: (e: any) => any; pubkey?: string; link?: any; realClock?: true } = {}) {
  let clock = T0;
  const now = options.realClock ? () => Date.now() : () => clock;
  const registry = fakeRegistry(now);
  const signer = fakeSigner(registry, now, options.link);
  const agentHalf = agentPublisher(now, options.pubkey, options.mutate);
  const host = { request: registry.request, runCommand: signer.runCommand, spawn: signer.spawn };
  const go = (purpose: 'link' | 'revoke', publish = agentHalf.publish) =>
    runNostrLink({ host, artifacts, subject, purpose, publish, revalidate: () => true, now });
  return { registry, signer, agentHalf, go, advance(ms: number) { clock += ms; } };
}
async function refusal(promise: Promise<unknown>): Promise<string> {
  try { await promise; return 'ok'; } catch (error) { return error instanceof NostrLinkError ? error.code : String(error); }
}

describe('Buzz Link publishes the co-signed proof through the signer (ELU-1252)', () => {
  it('produces both halves over the exact fixed statement', async () => {
    const s = setup();
    const result = await s.go('link');
    expect(result).toEqual({ v: 1, purpose: 'link', domain, nostr_pubkey: agent, generation: 1, status: 'active' });
    expect(s.agentHalf.publish).toHaveBeenCalledTimes(1);
    expect(s.signer.counts.touchId).toBe(1);
    const doc = JSON.parse(s.registry.stored[0]);
    expect(Object.keys(doc)).toEqual(['v', 'statement', 'ed25519_sig', 'nostr_event']);
    expect(doc.statement).toBe([V, 'link', 'api.zipviz.ai', domain, vizKey, agent, incarnation, 0, 1, T0, T0 + 600000].join(':'));
    expect(doc.nostr_event.content).toBe(doc.statement);
    expect(doc.nostr_event.pubkey).toBe(agent);
    expect(doc.nostr_event.tags).toEqual([['d', domain], ['p', agent], ['v', V]]);
    expect(edVerify(null, Buffer.from(doc.statement), publicKey, Buffer.from(doc.ed25519_sig, 'hex'))).toBe(true);
  });

  it.each([
    ['keys swapped', (c: any) => ({ ...c, ed25519_key: c.nostr_pubkey, nostr_pubkey: c.ed25519_key }), 'E_LINK_SWAPPED'],
    ['expired', (c: any) => ({ ...c, issued_at: c.issued_at - 700000, expires_at: c.issued_at - 100000 }), 'E_LINK_EXPIRED'],
    ['for another agent', (c: any) => ({ ...c, nostr_pubkey: otherAgent }), 'E_LINK_WRONG_AGENT'],
    ['for another identity', (c: any) => ({ ...c, domain: 'second.example.viz' }), 'E_LINK_WRONG_IDENTITY'],
    ['with a statement that is not the fixed format', (c: any) => ({ ...c, statement: c.statement + ':x' }), 'E_LINK_STATEMENT'],
  ])('refuses a challenge %s before any signature is asked for', async (_name, tamper, code) => {
    const s = setup();
    s.registry.setTamper(tamper);
    expect(await refusal(s.go('link'))).toBe(code);
    expect(s.agentHalf.publish).not.toHaveBeenCalled();
    expect(s.signer.counts.launches).toBe(0);
    expect(s.signer.counts.touchId).toBe(0);
  });

  it.each([
    ['one-sided (no agent half)', async () => undefined, 'E_LINK_ONE_SIDED'],
    ['swapped (signed by the .viz key)', undefined, 'E_LINK_SWAPPED', vizKey],
    ['from the wrong agent', undefined, 'E_LINK_WRONG_AGENT', otherAgent],
  ])('refuses an agent half that is %s before the signer is asked', async (_name, publish, code, pubkey?: string) => {
    const s = setup({ pubkey });
    expect(await refusal(s.go('link', publish as any))).toBe(code);
    expect(s.signer.counts.launches).toBe(0);
    expect(s.signer.counts.touchId).toBe(0);
    expect(s.registry.stored).toHaveLength(0);
  });

  it('refuses an agent half that arrives after the statement expired', async () => {
    const s = setup();
    const late = vi.fn(async (template: any) => {
      s.advance(600000);
      const event: any = { pubkey: agent, created_at: Math.floor((T0 + 600000) / 1000) + 1, kind: template.kind, tags: template.tags, content: template.content };
      return { id: sha(nostrEventSerialization(event)), ...event, sig: 'ab'.repeat(64) };
    });
    expect(await refusal(s.go('link', late))).toBe('E_LINK_EXPIRED');
    expect(s.signer.counts.touchId).toBe(0);
  });

  it('refuses when the signer holds no link for this agent', async () => {
    const s = setup();
    s.signer.spawn.mockImplementationOnce(async (_id: string, options: any) => {
      queueMicrotask(() => options.onStdout(JSON.stringify({ protocol: 1, subject, state: 'unlinked', link: null })));
      return { kill: async () => {}, exited: Promise.resolve(0) };
    });
    expect(await refusal(s.go('link'))).toBe('E_UNLINKED');
    expect(s.agentHalf.publish).not.toHaveBeenCalled();
  });

  it('revokes the same way, and after a revoke the link cannot come back', async () => {
    const s = setup();
    await s.go('link');
    const firstLink = s.registry.stored[0];
    const oldEvent = s.agentHalf.published[0];
    s.advance(1000);
    expect(await s.go('revoke')).toEqual({ v: 1, purpose: 'revoke', domain, nostr_pubkey: agent, generation: 1, status: 'revoked' });
    expect(s.signer.counts.touchId).toBe(2);
    expect(JSON.parse(s.registry.stored[1]).nostr_event.content).toContain(':revoke:');

    // Replaying the first link's evidence is refused by the registry.
    const replay = await s.registry.request({ url: `https://api.zipviz.ai/v1/agent/${domain}/links/nostr`, method: 'POST', body: firstLink });
    expect(replay.status).toBe(409);
    expect(JSON.parse(replay.body).code).toBe('E_REPLAY');

    // Offering the old agent half again is refused before any signature: the fresh statement is generation 2.
    const touchIdBefore = s.signer.counts.touchId;
    expect(await refusal(s.go('link', vi.fn(async () => oldEvent)))).toBe('E_LINK_STATEMENT');
    expect(s.signer.counts.touchId).toBe(touchIdBefore);
    expect(s.registry.live.get(domain + ':' + agent)?.status).toBe('revoked');

    // A second revoke has nothing to revoke.
    expect(await refusal(s.go('revoke'))).toBe('E_REGISTRY');
  });

  it('refuses a signer result that does not match the request', async () => {
    const s = setup();
    const real = s.signer.spawn.getMockImplementation()!;
    s.signer.spawn.mockImplementation(async (id: string, options: any) => real(id, options.args[0] === '--nostr-link'
      ? { ...options, onStdout: (text: string) => options.onStdout(text.replace(agent, otherAgent)) } : options));
    expect(await refusal(s.go('link'))).toBe('E_SIGNER_UNAVAILABLE');
  });
});

describe('Buzz plugin bundle (ELU-1252)', () => {
  it('passes the bundle allowlist check with no new crypto or key code', () => {
    execFileSync(process.execPath, ['scripts/build-buzz-plugin.mjs', '--check'], { stdio: 'pipe' });
    const script = readFileSync('scripts/build-buzz-plugin.mjs', 'utf8');
    expect(script).toContain("'src/core/nostr-link.ts'");
    expect(script).toContain("'src/core/nostr-link.generated.ts'");
    for (const file of ['src/core/nostr-link.ts', 'src/core/nostr-link.generated.ts']) {
      const text = readFileSync(file, 'utf8');
      expect(text).not.toMatch(/\bcrypto\b|subtle|createHash|secp256k1|schnorr|privateKey|private_key|\bseed\b|nsec|node:/i);
      expect(text).not.toMatch(/^\s*import\s.*from\s+["'](?!\.\/|\.\.\/)/m);
    }
  });

  it('is switched off: the shipped plugin adds no link tool', () => {
    expect(JSON.parse(readFileSync('integrations/buzz/nostr-link.json', 'utf8'))).toEqual({ enabled: false });
    const names: string[] = [];
    shipped.apply({ host: { request: async () => { throw new Error('no'); } }, react: { createElement() { return null; } }, effect(start: any) { start(); },
      agents: { registerTab() {}, snapshot() { return { status: 'ready', running: [] }; }, memberships() { return []; },
        addTool(tool: any) { names.push(tool.name); }, addInstructions() {} } } as any);
    expect(names).not.toContain('zipviz_link_nostr');
    expect(readFileSync('integrations/buzz/plugin.js', 'utf8')).toMatch(/if \(false\) \{\s*ctx\.agents\.addTool\(\{\s*name: "zipviz_link_nostr"/);
  });

  it('the signer side is switched off too: packaging writes no ZipVizNostrLink key', () => {
    expect(readFileSync('scripts/macos-signer/package.mjs', 'utf8')).not.toContain('ZipVizNostrLink');
    expect(readFileSync('native/SignerHost/Sources/ZipVizSigner/ZipVizSignerMain.swift', 'utf8'))
      .toMatch(/if case \.nostrLink = command \{[\s\S]{0,200}guard NostrLinkSwitch\.enabled\(Bundle\.main\.infoDictionary\) else \{ throw HostFailure\.protocolViolation \}/);
  });

  it('when a reviewed build turns it on, the agent tool runs the same flow on the fake host', async () => {
    const folder = mkdtempSync(join(tmpdir(), 'zipviz-nostr-link-'));
    try {
      const out = join(folder, 'plugin.mjs');
      const result = await build({ entryPoints: [resolve('integrations/buzz/plugin-source.ts')], bundle: true, platform: 'browser', format: 'esm',
        target: 'es2022', write: false, define: { __ZIPVIZ_SIGNER_ARTIFACTS__: JSON.stringify(artifacts), __ZIPVIZ_NOSTR_LINK__: 'true' } });
      writeFileSync(out, result.outputFiles[0].text);
      const plugin = await import(pathToFileURL(out).href);
      // The built plugin reads the real clock, so the fake registry does too.
      const s = setup({ realClock: true });
      const local = { key: agent, pubkey: agent, owner: 'a'.repeat(64), relay: 'wss://community.example', place: 'here' };
      const tools = new Map<string, any>();
      plugin.apply({ host: { request: s.registry.request, runCommand: s.signer.runCommand, spawn: s.signer.spawn },
        react: { createElement() { return null; } }, effect(start: any) { start(); },
        agents: { registerTab() {}, snapshot() { return { status: 'ready', running: [local] }; },
          memberships() { return [{ key: agent, origin: 'https://community.example', connected: true }]; },
          addTool(tool: any) { tools.set(tool.name, tool); }, addInstructions() {} } });
      const tool = tools.get('zipviz_link_nostr');
      expect(tool.inputSchema).toEqual({ type: 'object', properties: { action: { type: 'string', enum: ['link', 'revoke'] } }, required: ['action'], additionalProperties: false });
      // No publish capability from the host: refused before anything is signed.
      expect(JSON.parse(await tool.call({ ...local }, {}, { action: 'link' }))).toEqual({ error: 'E_LINK_ONE_SIDED' });
      expect(s.signer.counts.touchId).toBe(0);
      // An unknown action is refused.
      expect(JSON.parse(await tool.call({ ...local, publish: s.agentHalf.publish }, {}, { action: 'steal' }))).toEqual({ error: 'E_LINK_SHAPE' });
      const linked = JSON.parse(await tool.call({ ...local, publish: s.agentHalf.publish }, {}, { action: 'link' }));
      expect(linked).toMatchObject({ purpose: 'link', domain, nostr_pubkey: agent, generation: 1, status: 'active' });
      expect(s.signer.counts.touchId).toBe(1);
    } finally { rmSync(folder, { recursive: true, force: true }); }
  });
});

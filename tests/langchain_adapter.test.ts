// ELU-1255 acceptance tests for the thin LangChain adapter. Fixtures only:
// synthetic .viz names, the public test vectors and fake signer/registry ports.
import { build } from 'esbuild';
import { createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import { canonicalMessageV1, SignerError, type CoreHostRequest, type SignerPort } from '../src/core/index.js';
import { parseStartHint } from '../src/core/one-sign-up.js';
import { LANGCHAIN_NO_OWNER_REF, LANGCHAIN_PLATFORM, langchainSubject, zipvizLangChainTools } from '../integrations/langchain/adapter.js';
import { attachZipViz } from './fixtures/second-adapter.js';

type Made = { func: (input: Record<string, unknown>) => Promise<string>; fields: { name: string; description: string; schema: Record<string, unknown> } };
// Stands in for `tool` from `langchain`: records exactly what the adapter hands it.
const fakeTool = (func: Made['func'], fields: Made['fields']): Made => ({ func, fields });
const byName = (tools: Made[]) => new Map(tools.map(t => [t.fields.name, t]));
const messageVectors = JSON.parse(readFileSync('contracts/message-v1-vectors.json', 'utf8')) as Array<Record<string, string>>;
const signUpVectors = JSON.parse(readFileSync('test-vectors/one-sign-up-v1.json', 'utf8')).vectors as Array<{ id: string; kind: string; input: string; expected: { ok?: boolean; code?: string } }>;
const AGENT_REF = 'fixture:langchain:agent';
const signature = Buffer.alloc(64, 7).toString('base64');

describe('LangChain adapter: no crypto or key code', () => {
  it('bundles only the allowlisted portable core modules', async () => {
    const result = await build({ entryPoints: ['integrations/langchain/adapter.ts'], bundle: true, write: false, metafile: true, platform: 'neutral', format: 'esm', logLevel: 'silent' });
    const inputs = Object.keys(result.metafile.inputs).sort();
    expect(inputs).toEqual([
      'integrations/langchain/adapter.ts',
      'src/core/index.ts', 'src/core/message-v1.ts', 'src/core/nostr-link.generated.ts', 'src/core/nostr-link.ts',
      'src/core/one-sign-up.generated.ts', 'src/core/one-sign-up.ts', 'src/core/owner-contract.generated.ts',
      'src/core/owner-setup.ts', 'src/core/ports.ts', 'src/core/runtime.ts', 'src/core/signer-client.ts',
      'src/core/signer-contract.generated.ts', 'src/core/tools.ts', 'src/core/verification.ts',
      'src/lib/ed25519-signature.ts', 'src/lib/iso-timestamp.ts', 'src/lib/model-text.ts', 'src/lib/producer-reputation.ts',
      'src/lib/registry-card.ts', 'src/lib/untrusted.ts', 'src/lib/verify-contract.ts', 'src/lib/viz-domain.ts',
    ].sort());
    for (const input of inputs) expect(input).not.toMatch(/crypto|key-custody|keygen|os-store|join|session-key|signer\/|signup-route|node_modules/i);
  });
  it('imports nothing but the shared core', () => {
    const source = readFileSync('integrations/langchain/adapter.ts', 'utf8').replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
    const specifiers = [...source.matchAll(/(?:import|export)[^'"]*from\s*['"]([^'"]+)['"]/g)].map(m => m[1]).sort();
    expect(specifiers).toEqual(['../../src/core/index.js', '../../src/core/one-sign-up.js']);
    expect(source).not.toMatch(/node:|crypto|subtle|privateKey|seed|readFile|process\.env/i);
  });
});

describe('LangChain adapter: tools', () => {
  it('is read-only by default: no signing tool without a signer and an agent', () => {
    const request = vi.fn();
    const names = zipvizLangChainTools({ tool: fakeTool, request }).map(t => t.fields.name);
    expect(names).toEqual(['zipviz_lookup', 'zipviz_verify', 'zipviz_status']);
    const signer = { signMessage: vi.fn() };
    expect(zipvizLangChainTools({ tool: fakeTool, request, signer }).map(t => t.fields.name)).not.toContain('zipviz_sign_message');
    expect(request).not.toHaveBeenCalled();
    expect(signer.signMessage).not.toHaveBeenCalled();
  });
  it('hands LangChain the core names, descriptions and plain JSON schemas', () => {
    const tools = byName(zipvizLangChainTools({ tool: fakeTool, request: vi.fn(), signer: { signMessage: vi.fn() }, agentRef: AGENT_REF }));
    expect([...tools.keys()]).toEqual(['zipviz_lookup', 'zipviz_verify', 'zipviz_status', 'zipviz_sign_message']);
    for (const t of tools.values()) {
      expect(t.fields.schema).toMatchObject({ type: 'object', additionalProperties: false });
      expect(t.fields.description.length).toBeGreaterThan(20);
    }
  });
  it.each([
    ['zipviz_lookup', { domain: 'peer.example.viz' }, [{ name: 'peer.example.viz', protocols: ['a2a'] }]],
    ['zipviz_status', { domain: 'peer.example.viz' }, [{ name: 'peer.example.viz', protocols: ['a2a'] }, { identity: 'other.example.viz', blue_tick: true }]],
    ['zipviz_verify', { domain: 'peer.example.viz', message: 'Exact', timestamp: '2026-12-05T18:00:00Z', signature: 'c2ln' }, [{ verified: false, code: 'E_SIG_MISMATCH', error: 'untrusted' }]],
  ])('%s gives the same answer and requests as the second adapter', async (name, args, replies) => {
    const queue = () => { const q = (replies as unknown[]).map(b => ({ status: 200, headers: {}, body: JSON.stringify(b) })); return vi.fn(async () => q.shift()!); };
    const ours = queue(), other = queue();
    const second = new Map<string, (a: Record<string, unknown>) => Promise<string>>();
    attachZipViz((n, _s, call) => second.set(n, call), other);
    const tool = byName(zipvizLangChainTools({ tool: fakeTool, request: ours })).get(name as string)!;
    expect(await tool.func(args as Record<string, unknown>)).toEqual(await second.get(name as string)!(args as Record<string, unknown>));
    expect(ours.mock.calls).toEqual(other.mock.calls);
  });
});

describe('LangChain adapter: signing goes through the signer only', () => {
  const sign = (signer: SignerPort, agentRef = AGENT_REF) =>
    byName(zipvizLangChainTools({ tool: fakeTool, request: vi.fn(), signer, agentRef, now: () => new Date('2026-12-05T18:00:00.000Z') }))
      .get('zipviz_sign_message')!.func({ message: 'Exact message' });

  it('is refused when the signer has no link for this agent', async () => {
    const signer = { signMessage: vi.fn(async () => { throw new SignerError('E_UNLINKED'); }) };
    const out = JSON.parse(await sign(signer));
    expect(out.error).toBe('E_UNLINKED');
    expect(out).not.toHaveProperty('signature');
    expect(signer.signMessage).toHaveBeenCalledOnce();
  });
  it('asks the signer for this agent only, as platform langchain with no owner ref', async () => {
    const signer = { signMessage: vi.fn(async (req: any) => ({ viz_domain: 'agent.example.viz', signature, timestamp: req.timestamp, signing_version: 1 as const })) };
    expect(JSON.parse(await sign(signer))).toEqual({ viz_domain: 'agent.example.viz', signature, timestamp: '2026-12-05T18:00:00.000Z', signing_version: 1 });
    expect(signer.signMessage.mock.calls[0][0]).toEqual({
      subject: { platformId: 'langchain', platformOwnerRef: '(none)', platformAgentRef: AGENT_REF },
      message: 'Exact message', timestamp: '2026-12-05T18:00:00.000Z',
    });
  });
  it('refuses a signer reply that does not match the request', async () => {
    const signer = { signMessage: vi.fn(async () => ({ viz_domain: 'agent.example.viz', signature, timestamp: '2020-01-01T00:00:00.000Z', signing_version: 1 as const })) };
    expect(JSON.parse(await sign(signer)).error).toBe('E_PROTOCOL');
  });
  it.each(['owner@example.invalid', '/home/agent/.zipviz/key', '', 'a'.repeat(129)])('refuses agent reference %j', ref => {
    expect(() => langchainSubject(ref)).toThrow();
    expect(() => zipvizLangChainTools({ tool: fakeTool, request: vi.fn(), signer: { signMessage: vi.fn() }, agentRef: ref })).toThrow();
  });
  it('accepts a signer-assigned label when LangChain gives the agent no id', () => {
    const label = 'sl1_' + 'A'.repeat(22);
    expect(langchainSubject(label)).toEqual({ platformId: LANGCHAIN_PLATFORM, platformOwnerRef: LANGCHAIN_NO_OWNER_REF, platformAgentRef: label });
  });
});

describe('LangChain adapter: tampered message fails verify', () => {
  // A fake registry that really checks Ed25519 against the vector's public key.
  const registry = (publicKey: string) => vi.fn(async (req: CoreHostRequest) => {
    const body = JSON.parse(req.body!);
    const key = createPublicKey({ key: Buffer.from('302a300506032b6570032100' + publicKey, 'hex'), format: 'der', type: 'spki' });
    const good = verify(null, Buffer.from(canonicalMessageV1(body)), key, Buffer.from(body.signature, 'base64'));
    const reply = good ? { verified: true, identity: body.from, signing_version: 1, freshness_checked: true } : { verified: false, code: 'E_SIG_MISMATCH', error: 'mismatch' };
    return { status: 200, headers: {}, body: JSON.stringify(reply) };
  });
  it.each(messageVectors.map(v => [v.id, v] as const))('vector %s verifies and its tampered copy fails', async (_id, v) => {
    const verifyTool = byName(zipvizLangChainTools({ tool: fakeTool, request: registry(v.publicKey) })).get('zipviz_verify')!;
    const args = { domain: v.domain, message: v.message, timestamp: v.timestamp, signature: v.signature };
    expect(JSON.parse(await verifyTool.func(args)).verified).toBe(true);
    expect(JSON.parse(await verifyTool.func({ ...args, message: v.message + ' ' })).verified).toBe(false);
  });
});

describe('LangChain adapter: ticket 01 vectors', () => {
  const langchain = signUpVectors.filter(v => v.kind === 'hint' && v.input.includes('"platform":"langchain"'));
  it('has LangChain hint vectors to check', () => expect(langchain.length).toBeGreaterThanOrEqual(2));
  it.each(langchain.map(v => [v.id, v] as const))('%s', (_id, v) => {
    const result = parseStartHint(v.input);
    expect(result.ok).toBe(v.expected.code === undefined);
    if (!result.ok) expect(result.code).toBe(v.expected.code);
    // Any agent ref the contract accepts for LangChain is one the adapter signs for.
    const ref = JSON.parse(v.input).agent_ref?.value;
    if (result.ok && ref) expect(langchainSubject(ref).platformAgentRef).toBe(ref);
  });
  it('every message-v1 vector has the canonical bytes the adapter verifies against', () => {
    for (const v of messageVectors) expect(canonicalMessageV1({ from: v.domain, message: v.message, timestamp: v.timestamp })).toBe(v.canonical);
  });
});

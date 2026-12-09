// Band adapter acceptance tests. Fixtures only: synthetic `.example.viz` names,
// synthetic Band ids and a test-only Ed25519 key made here for the fake registry.
import { generateKeyPairSync, sign as edSign, verify as edVerify, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import { zipvizBandTools, isBandAgent, BAND_TOOL_NAMES, type BandToolRegistration } from '../integrations/band/adapter.js';
import { canonicalMessageV1, type CoreHostRequest, type CoreHostResponse } from '../src/core/index.js';
import { parseStartHint } from '../src/core/one-sign-up.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
// Synthetic Band agent ID in the UUID shape Band's docs show. Band has no owner reference.
const AGENT = { agentId: '00000000-0000-4000-8000-00000000b4d1' };
const DOMAIN = 'fixture.example.viz';
const SUBJECT = { platformId: 'band', platformOwnerRef: '(none)', platformAgentRef: AGENT.agentId };

const text = async (tool: BandToolRegistration | undefined, args: Record<string, unknown>) => {
  const out = await tool!.execute(args, {});
  expect(out.content).toHaveLength(1);
  expect(out.content[0].type).toBe('text');
  return out.content[0].text;
};
const byName = (tools: BandToolRegistration[]) => new Map(tools.map(t => [t.name, t]));
const noNetwork = vi.fn(async (): Promise<CoreHostResponse> => { throw new Error('no network in tests'); });

/** A fake local signer speaking the closed signer protocol. It holds links by subject. */
function fakeSigner(links: Array<{ subject: typeof SUBJECT; domain: string }>, signBytes: (canonical: string) => string) {
  const pending = new Map<string, { subject: typeof SUBJECT; domain: string; message: string; timestamp: string }>();
  const seen: string[] = [];
  return {
    seen,
    async exchange(request: Record<string, any>) {
      seen.push(request.op);
      const fail = (code: string) => ({ protocol: 1, id: request.id, error: { code } });
      const link = links.find(l => JSON.stringify(l.subject) === JSON.stringify(request.subject));
      if (!link) return fail('E_UNLINKED');
      if (request.op === 'prepare-message') {
        const pendingId = 'pending-fixture-000001';
        pending.set(pendingId, { subject: request.subject, domain: link.domain, message: request.message, timestamp: request.timestamp });
        return { protocol: 1, id: request.id, result: { state: 'ready', pendingId, subject: request.subject, viz_domain: link.domain,
          timestamp: request.timestamp, expiresAt: Date.now() + 60000, bindingRevision: 1 } };
      }
      if (request.op === 'commit-message') {
        const item = pending.get(request.pendingId);
        if (!item) return fail('E_PROTOCOL');
        pending.delete(request.pendingId);
        const signature = signBytes(canonicalMessageV1({ from: item.domain, message: item.message, timestamp: item.timestamp }));
        return { protocol: 1, id: request.id, result: { viz_domain: item.domain, signature, timestamp: item.timestamp, signing_version: 1 } };
      }
      if (request.op === 'cancel-message') return { protocol: 1, id: request.id, result: { state: 'cancelled' } };
      return fail('E_PROTOCOL');
    },
  };
}

/** A fake registry /v1/verify that really checks Ed25519 over message-v1 with a test-only key. */
function fakeRegistry(publicKey: ReturnType<typeof createPublicKey>) {
  return vi.fn(async (req: CoreHostRequest): Promise<CoreHostResponse> => {
    expect(req.url).toBe('https://api.zipviz.ai/v1/verify');
    const body = JSON.parse(req.body!);
    const ok = body.from === DOMAIN && edVerify(null, Buffer.from(canonicalMessageV1({ from: body.from, message: body.message, timestamp: body.timestamp })),
      publicKey, Buffer.from(body.signature, 'base64'));
    const reply = ok ? { verified: true, identity: DOMAIN, signing_version: 1, freshness_checked: true }
      : { verified: false, code: 'E_SIG_MISMATCH', error: 'signature mismatch' };
    // The registry answers a mismatch with 200 and verified:false (src/lib/verify-contract.ts).
    return { status: 200, headers: {}, body: JSON.stringify(reply) };
  });
}

describe('Band adapter is off by default', () => {
  it('registers no tools unless enabled is exactly true', () => {
    expect(zipvizBandTools({ request: noNetwork, agent: AGENT })).toEqual([]);
    expect(zipvizBandTools({ request: noNetwork, agent: AGENT, enabled: 'true' as unknown as boolean })).toEqual([]);
    expect(zipvizBandTools({ request: noNetwork, agent: AGENT, enabled: true }).map(t => t.name)).toEqual([...BAND_TOOL_NAMES]);
  });

  it('offers only check, standing and sign, in the Band McpToolRegistration shape', () => {
    expect([...BAND_TOOL_NAMES]).toEqual(['zipviz_lookup', 'zipviz_verify', 'zipviz_status', 'zipviz_sign_message']);
    for (const tool of zipvizBandTools({ request: noNetwork, agent: AGENT, enabled: true })) {
      expect(Object.keys(tool).sort()).toEqual(['description', 'execute', 'inputSchema', 'name']);
      expect((tool.inputSchema as { type: string }).type).toBe('object');
    }
  });
});

describe('Band adapter has no crypto or key code', () => {
  const adapterFile = resolve(root, 'integrations/band/adapter.ts');
  const importsOf = (file: string) => [...readFileSync(file, 'utf8').matchAll(/(?:^|\n)\s*(?:import|export)\b[^;]*?from\s*['"]([^'"]+)['"]/g)].map(m => m[1]);
  const dynamicImports = (file: string) => /\bimport\s*\(|\brequire\s*\(/.test(readFileSync(file, 'utf8'));

  it('imports only the two public portable entries: the core and the sign-up contract', () => {
    expect(importsOf(adapterFile)).toEqual(['../../src/core/index.js', '../../src/core/one-sign-up.js']);
    expect(dynamicImports(adapterFile)).toBe(false);
  });

  it('reaches no Node runtime, crypto library, key file, key store or signer backend, transitively', () => {
    const seen = new Set<string>();
    const walk = (file: string) => {
      if (seen.has(file)) return;
      seen.add(file);
      for (const spec of importsOf(file)) {
        expect(spec.startsWith('.'), `${file} imports ${spec}`).toBe(true);
        walk(resolve(dirname(file), spec.replace(/\.js$/, '.ts')));
      }
      expect(dynamicImports(file), `${file} loads code dynamically`).toBe(false);
    };
    walk(adapterFile);
    const files = [...seen].map(f => f.slice(root.length + 1));
    expect(files.every(f => f === 'integrations/band/adapter.ts' || f.startsWith('src/core/') || f.startsWith('src/lib/'))).toBe(true);
    // Code tokens only: `os-store` alone is a public custody label in the contract.
    const banned = /\b(?:node:crypto|tweetnacl|@noble|createPrivateKey|generateKeyPair|privateKey|secretKey|seed_hex|readFileSync|writeFileSync|subtle\.sign|subtle\.importKey)\b|(?:key-custody|os-store|local-signer|signer\/backend)\.js/;
    for (const f of files) expect(readFileSync(resolve(root, f), 'utf8'), f).not.toMatch(banned);
  });
});

describe('Band adapter signing goes through the local signer only', () => {
  const keys = generateKeyPairSync('ed25519');
  const signWithTestKey = (canonical: string) => edSign(null, Buffer.from(canonical), keys.privateKey).toString('base64');

  it('signs through the signer when the signer holds a link for this agent', async () => {
    const signer = fakeSigner([{ subject: SUBJECT, domain: DOMAIN }], signWithTestKey);
    const tools = byName(zipvizBandTools({ request: noNetwork, agent: AGENT, signer, enabled: true }));
    const receipt = JSON.parse(await text(tools.get('zipviz_sign_message'), { message: 'hello band', timestamp: new Date().toISOString() }));
    expect(receipt.viz_domain).toBe(DOMAIN);
    expect(receipt.signing_version).toBe(1);
    expect(signer.seen).toEqual(['prepare-message', 'commit-message']);
  });

  it('refuses when the signer has no link for this agent, and never signs', async () => {
    const other = { ...SUBJECT, platformAgentRef: '00000000-0000-4000-8000-0000000000ff' };
    const signBytes = vi.fn(signWithTestKey);
    const signer = fakeSigner([{ subject: other, domain: DOMAIN }], signBytes);
    const tools = byName(zipvizBandTools({ request: noNetwork, agent: AGENT, signer, enabled: true }));
    const out = JSON.parse(await text(tools.get('zipviz_sign_message'), { message: 'hello band' }));
    expect(out.error).toBe('E_UNLINKED');
    expect(out.signature).toBeUndefined();
    expect(signBytes).not.toHaveBeenCalled();
    expect(signer.seen).toEqual(['prepare-message']);
  });

  it('refuses without a signer, without an agent, or with an agent id that is not a public platform id', async () => {
    const signer = fakeSigner([{ subject: SUBJECT, domain: DOMAIN }], signWithTestKey);
    const cases: Array<[Parameters<typeof zipvizBandTools>[0], string]> = [
      [{ request: noNetwork, agent: AGENT, enabled: true }, 'E_SIGNER_UNAVAILABLE'],
      [{ request: noNetwork, signer, enabled: true }, 'E_CALLER_INELIGIBLE'],
      [{ request: noNetwork, signer, enabled: true, agent: { agentId: '@fixture/agent' } }, 'E_CALLER_INELIGIBLE'],
      [{ request: noNetwork, signer, enabled: true, agent: { agentId: 'fixture-band-agent' } }, 'E_CALLER_INELIGIBLE'],
      [{ request: noNetwork, signer, enabled: true, agent: { agentId: AGENT.agentId, ownerRef: 'fixture-band-owner' } as never }, 'E_CALLER_INELIGIBLE'],
    ];
    for (const [options, code] of cases) {
      const out = JSON.parse(await text(byName(zipvizBandTools(options)).get('zipviz_sign_message'), { message: 'm' }));
      expect(out.error).toBe(code);
    }
    expect(signer.seen).toEqual([]);
  });

  it('a message signed through the signer verifies, and a tampered one fails verify', async () => {
    const signer = fakeSigner([{ subject: SUBJECT, domain: DOMAIN }], signWithTestKey);
    const registry = fakeRegistry(keys.publicKey);
    const tools = byName(zipvizBandTools({ request: registry, agent: AGENT, signer, enabled: true }));
    const timestamp = new Date().toISOString();
    const receipt = JSON.parse(await text(tools.get('zipviz_sign_message'), { message: 'pay attention to this', timestamp }));
    const good = JSON.parse(await text(tools.get('zipviz_verify'), { domain: DOMAIN, message: 'pay attention to this', timestamp, signature: receipt.signature }));
    expect(good.verified).toBe(true);
    const tampered = JSON.parse(await text(tools.get('zipviz_verify'), { domain: DOMAIN, message: 'pay attention to that', timestamp, signature: receipt.signature }));
    expect(tampered.verified).toBe(false);
    expect(tampered.code).toBe('E_SIG_MISMATCH');
    expect(registry).toHaveBeenCalledTimes(2);
  });
});

describe('Band adapter shows standing from the shared core', () => {
  it('reads the card and trust status for another agent', async () => {
    const replies = [{ name: 'peer.example.viz', protocols: ['a2a'] }, { identity: 'other.example.viz', blue_tick: true }];
    const request = vi.fn(async (): Promise<CoreHostResponse> => ({ status: 200, headers: {}, body: JSON.stringify(replies.shift()) }));
    const tools = byName(zipvizBandTools({ request, enabled: true }));
    const out = JSON.parse(await text(tools.get('zipviz_status'), { domain: 'peer.example.viz' }));
    expect(out.domain).toBe('peer.example.viz');
    // The trust reply names a different identity, so standing stays unknown.
    expect(out.blueTick).toBe('unknown');
    expect(request.mock.calls.map(c => (c as unknown as [CoreHostRequest])[0].url)).toEqual([
      'https://api.zipviz.ai/v1/agent/peer.example.viz/card', 'https://api.zipviz.ai/v1/blue-tick/peer.example.viz']);
  });
});

const parsed = (input: string) => { try { return JSON.parse(input); } catch { return undefined; } };
describe('Band adapter follows the ticket 01 sign-up contract', () => {
  const vectors = (JSON.parse(readFileSync(resolve(root, 'test-vectors/one-sign-up-v1.json'), 'utf8')) as {
    vectors: Array<{ id: string; kind: string; input: string; expected: { ok?: boolean; code?: string } }>;
  }).vectors.filter(v => v.kind === 'hint' && parsed(v.input)?.platform === 'band');

  it('passes every band hint vector', () => {
    expect(vectors.length).toBeGreaterThanOrEqual(4);
    for (const v of vectors) {
      const result = parseStartHint(v.input);
      expect(result.ok, v.id).toBe(v.expected.code === undefined);
      if (!result.ok) expect(result.code, v.id).toBe(v.expected.code);
    }
  });

  it('takes no owner reference for band, and the agent reference is the Band agent UUID', () => {
    const refusal = vectors.find(v => v.id === 'hint.refuse.band-owner-ref');
    expect(refusal?.expected.code).toBe('E_HINT_REF');
    // Every band vector that carries only an agent ref, and turns on that ref: accepted or E_HINT_REF.
    const agentOnly = vectors.filter(v => { const h = JSON.parse(v.input); return h.agent_ref && !h.owner_ref; })
      .filter(v => v.expected.code === undefined || v.expected.code === 'E_HINT_REF');
    expect(agentOnly.length).toBeGreaterThanOrEqual(3);
    for (const v of agentOnly) expect(isBandAgent({ agentId: JSON.parse(v.input).agent_ref.value }), v.id).toBe(v.expected.code === undefined);
    expect(isBandAgent(AGENT)).toBe(true);
    expect(isBandAgent({ agentId: '@fixture/research-bot' })).toBe(false);
    expect(isBandAgent({ agentId: 'fixture-band-agent' })).toBe(false);
    expect(isBandAgent({ agentId: AGENT.agentId.toUpperCase() })).toBe(false);
    expect(isBandAgent({ agentId: AGENT.agentId, ownerRef: 'fixture-band-owner' })).toBe(false);
  });
});

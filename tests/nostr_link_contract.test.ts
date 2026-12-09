// ELU-1252: the shared synthetic vectors drive the plugin checks here and the
// signer checks in native/SignerContracts (same file, copied by the generator).
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  bindSignedStatement, checkAgentEvent, checkLinkChallenge, linkEventTemplate, linkStatement, nostrEventSerialization, NostrLinkError,
} from '../src/core/nostr-link.js';
import { NOSTR_LINK_CONTRACT } from '../src/core/nostr-link.generated.js';

const vectors = JSON.parse(readFileSync('test-vectors/nostr-link-v1.json', 'utf8'));
const expectation = (e: any) => ({ purpose: e.purpose, domain: e.domain, ed25519Key: e.ed25519_key, nostrPubkey: e.nostr_pubkey });
const sha = (event: any) => createHash('sha256').update(nostrEventSerialization(event)).digest('hex');
function run(item: any, eventId?: (event: any) => string): string {
  try {
    const challenge = checkLinkChallenge(item.challenge, expectation(item.expected), item.expected.now_ms);
    checkAgentEvent(item.event, challenge, item.expected.now_ms, eventId);
    return 'ok';
  } catch (error) {
    if (error instanceof NostrLinkError) return error.code;
    throw error;
  }
}

describe('Buzz link vectors (ELU-1252)', () => {
  it('are synthetic test-only data with .example.viz names', () => {
    expect(vectors.test_only).toBe(true);
    for (const item of [...vectors.cases, ...vectors.hash_cases]) {
      expect(item.expected.domain).toMatch(/\.example\.viz$/);
      expect(item.challenge.domain ?? item.expected.domain).toMatch(/\.example\.viz$/);
    }
  });

  it.each(vectors.cases.map((item: any) => [item.name, item]))('%s', (_name, item: any) => {
    expect(run(item)).toBe(item.result);
    expect(run(item, sha)).toBe(item.result);
  });

  it.each(vectors.bind_cases.map((item: any) => [item.name, item]))('signer binds a fresh read to the signed statement: %s', (_name, item: any) => {
    let result = 'ok';
    try {
      const fresh = checkLinkChallenge(item.fresh, expectation(item.expected), item.expected.now_ms);
      const bound = bindSignedStatement(fresh, item.signed_statement, item.expected.now_ms);
      expect(bound.statement).toBe(item.signed_statement);
      expect(linkEventTemplate(bound).content).toBe(item.signed_statement);
    } catch (error) {
      if (!(error instanceof NostrLinkError)) throw error;
      result = error.code;
    }
    expect(result).toBe(item.result);
  });

  it('checks the event id only when a hash is supplied; the plugin supplies none', () => {
    for (const item of vectors.hash_cases) {
      expect(run(item)).toBe(item.without_hash);
      expect(run(item, sha)).toBe(item.with_hash);
    }
  });

  it('rebuilds the exact fixed statement and template from the registry fields', () => {
    const ok = vectors.cases.find((item: any) => item.name === 'link-both-halves');
    const challenge = checkLinkChallenge(ok.challenge, expectation(ok.expected), ok.expected.now_ms);
    expect(linkStatement(challenge)).toBe(ok.challenge.statement);
    expect(ok.challenge.statement.split(':')).toHaveLength(13);
    expect(linkEventTemplate(challenge)).toEqual(ok.challenge.nostr_event_template);
    expect(sha(ok.event)).toBe(ok.event.id);
  });

  it('only names refusal codes the contract lists', () => {
    const codes = new Set<string>(NOSTR_LINK_CONTRACT.refusals);
    for (const item of vectors.cases) if (item.result !== 'ok') expect(codes.has(item.result)).toBe(true);
  });

  it('keeps generated constants and the Swift fixture copy current', () => {
    execFileSync(process.execPath, ['scripts/generate-nostr-link-contracts.mjs', '--check'], { stdio: 'pipe' });
    expect(readFileSync('native/SignerContracts/Tests/SignerContractsTests/Fixtures/nostr-link-v1.json', 'utf8'))
      .toBe(readFileSync('test-vectors/nostr-link-v1.json', 'utf8'));
  });
});

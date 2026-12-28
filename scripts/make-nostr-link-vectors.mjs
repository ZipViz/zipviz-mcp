// Run: node scripts/make-nostr-link-vectors.mjs test-vectors/nostr-link-v1.json
// Builds test-vectors/nostr-link-v1.json from synthetic values only.
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
const out = process.argv[2];
const h = s => createHash('sha256').update(s).digest('hex');
// Patterned, low-entropy synthetic keys (like the other vectors): shape-valid, never real.
// The fake-host flow test signs with its own runtime test key instead.
const vizKey = 'ed'.repeat(32);
const agent = 'ab'.repeat(32);
const other = 'bc'.repeat(32);
const otherViz = 'cd'.repeat(32);
const V = 'zipviz:identity-link:v2';
const domain = 'first.example.viz';
const incarnation = '0f'.repeat(16);
const issued = 1791700000000, expires = issued + 600000, now = issued + 60000;
const statement = f => [V, f.purpose, 'api.zipviz.ai', f.domain, f.ed25519_key, f.nostr_pubkey, f.incarnation, f.revision, f.generation, f.issued_at, f.expires_at].join(':');
function challenge(over = {}) {
  const f = { v: V, purpose: 'link', domain, ed25519_key: vizKey, nostr_pubkey: agent, incarnation, revision: 0, generation: 1, issued_at: issued, expires_at: expires, ...over };
  const s = over.statement ?? statement(f);
  return { v: f.v, purpose: f.purpose, statement: s, domain: f.domain, ed25519_key: f.ed25519_key, nostr_pubkey: f.nostr_pubkey,
    incarnation: f.incarnation, revision: f.revision, generation: f.generation, issued_at: f.issued_at, expires_at: f.expires_at,
    nostr_event_template: { kind: 30388, tags: [['d', f.domain], ['p', f.nostr_pubkey], ['v', V]], content: s } };
}
function event(c, over = {}) {
  const e = { pubkey: over.pubkey ?? c.nostr_pubkey, created_at: over.created_at ?? Math.floor(now / 1000), kind: over.kind ?? 30388,
    tags: over.tags ?? c.nostr_event_template.tags, content: over.content ?? c.statement };
  const id = h(JSON.stringify([0, e.pubkey, e.created_at, e.kind, e.tags, e.content]));
  // Synthetic: not a real BIP-340 signature. Neither the plugin nor the signer verifies it; the registry does.
  return { id: over.id ?? id, pubkey: e.pubkey, created_at: e.created_at, kind: e.kind, tags: e.tags, content: e.content, sig: '5a'.repeat(64) };
}
const expected = (purpose = 'link') => ({ purpose, domain, ed25519_key: vizKey, nostr_pubkey: agent });
const ok = challenge();
const revoke = challenge({ purpose: 'revoke' });
const gen2 = challenge({ generation: 2 });
const cases = [
  ['link-both-halves', expected(), ok, event(ok), 'ok'],
  ['revoke-both-halves', expected('revoke'), revoke, event(revoke), 'ok'],
  ['revoke-signer-half-only', expected('revoke'), revoke, null, 'ok'],
  ['link-one-sided', expected(), ok, null, 'E_LINK_ONE_SIDED'],
  ['challenge-keys-swapped', expected(), challenge({ ed25519_key: agent, nostr_pubkey: vizKey }), null, 'E_LINK_SWAPPED'],
  ['event-signed-by-viz-key', expected(), ok, event(ok, { pubkey: vizKey }), 'E_LINK_SWAPPED'],
  ['challenge-expired', { ...expected(), now_ms: expires }, ok, event(ok), 'E_LINK_EXPIRED'],
  ['challenge-window-too-long', expected(), challenge({ expires_at: issued + 600001 }), null, 'E_LINK_EXPIRED'],
  ['challenge-issued-in-future', { ...expected(), now_ms: issued - 300001 }, ok, null, 'E_LINK_EXPIRED'],
  ['event-older-than-challenge', expected(), ok, event(ok, { created_at: Math.floor(issued / 1000) - 301 }), 'E_LINK_EXPIRED'],
  ['event-after-expiry', expected(), ok, event(ok, { created_at: Math.floor(expires / 1000) + 1 }), 'E_LINK_EXPIRED'],
  ['challenge-other-agent', expected(), challenge({ nostr_pubkey: other }), null, 'E_LINK_WRONG_AGENT'],
  ['event-other-agent', expected(), ok, event(ok, { pubkey: other }), 'E_LINK_WRONG_AGENT'],
  ['challenge-other-identity', expected(), challenge({ domain: 'second.example.viz' }), null, 'E_LINK_WRONG_IDENTITY'],
  ['challenge-other-viz-key', expected(), challenge({ ed25519_key: otherViz }), null, 'E_LINK_WRONG_IDENTITY'],
  ['statement-not-rebuilt', expected(), challenge({ statement: statement({ ...ok, revision: 1 }) }), null, 'E_LINK_STATEMENT'],
  ['revoke-challenge-for-link', expected(), revoke, event(revoke), 'E_LINK_STATEMENT'],
  ['replay-after-revoke', expected(), gen2, event(ok), 'E_LINK_STATEMENT'],
  ['event-extra-tag', expected(), ok, event(ok, { tags: [...ok.nostr_event_template.tags, ['auth', 'x']] }), 'E_LINK_STATEMENT'],
  ['event-wrong-kind', expected(), ok, event(ok, { kind: 1 }), 'E_LINK_STATEMENT'],
  ['challenge-extra-key', expected(), { ...ok, extra: 1 }, null, 'E_LINK_SHAPE'],
  ['event-bad-sig-shape', expected(), ok, { ...event(ok), sig: 'zz' }, 'E_LINK_EVENT'],
];
const idTampered = { ...event(ok), id: '1d'.repeat(32) };
// The registry mints a new issued_at on every read, so the signer rereads the
// current values and binds them to the exact statement the agent signed.
const later = challenge({ issued_at: issued + 30000, expires_at: expires + 30000 });
const signedEarlier = ok.statement;
const bindCases = [
  ['same-values-later-read', later, signedEarlier, now + 30000, 'ok'],
  ['generation-moved-on', challenge({ generation: 2, issued_at: issued + 30000, expires_at: expires + 30000 }), signedEarlier, now + 30000, 'E_LINK_STATEMENT'],
  ['revision-moved-on', challenge({ revision: 1, issued_at: issued + 30000, expires_at: expires + 30000 }), signedEarlier, now + 30000, 'E_LINK_STATEMENT'],
  ['signed-statement-expired', later, signedEarlier, expires, 'E_LINK_EXPIRED'],
  ['signed-statement-other-purpose', later, revoke.statement, now + 30000, 'E_LINK_STATEMENT'],
  ['signed-statement-not-13-fields', later, signedEarlier + ':x', now + 30000, 'E_LINK_STATEMENT'],
];
const vectors = {
  test_only: true,
  comment: 'Synthetic Buzz link vectors. .example.viz names, patterned made-up keys and non-verifying signatures. Never real agents or keys.',
  cases: cases.map(([name, exp, c, e, result]) => ({ name, expected: { now_ms: now, ...exp }, challenge: c, event: e, result })),
  bind_cases: bindCases.map(([name, fresh, signed, at, result]) => ({ name, expected: { ...expected(), now_ms: at }, fresh, signed_statement: signed, result })),
  hash_cases: [{ name: 'event-id-not-its-hash', expected: { now_ms: now, ...expected() }, challenge: ok, event: idTampered, without_hash: 'ok', with_hash: 'E_LINK_EVENT' }],
};
writeFileSync(out, JSON.stringify(vectors, null, 2) + '\n');

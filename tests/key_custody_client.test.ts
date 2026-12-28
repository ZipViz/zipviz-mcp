// Client flows for owner key rotation and session keys, over a synthetic
// transport. No network, no real identity, and keys only in memory.
import { describe, it, expect } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import {
  fileCustodyKey, keyCustodySigningBytes, possessionBytes, rotateShape, grantShape, revokeShape,
  verifyCustodySignature, requestSessionKey, KEY_CUSTODY_LABELS, type CustodyKey,
} from "../src/lib/key-custody.js";
import { KeyCustodyClient, KeyCustodyClientError, type RotationStore } from "../src/lib/key-custody-client.js";
import type { JoinResponse } from "../src/lib/join-client.js";

const DOMAIN = "alice.acme.viz";
const AUD = "api.zipviz.ai";
const INC = "0123456789abcdef0123456789abcdef";
const T = 1790000000000;
const fresh = (): CustodyKey => fileCustodyKey(generateKeyPairSync("ed25519").privateKey);
const refusal = (status: number, code: string, retryAfter?: number): JoinResponse =>
  ({ status, body: { error: "identity request rejected", code }, ...(retryAfter ? { retryAfter } : {}) });

interface Call { path: string; method: string; body?: string }
function harness(replies: Array<JoinResponse | Error | ((call: Call) => JoinResponse)>) {
  const calls: Call[] = [];
  const events: string[] = [];
  const transport = async (path: string, method: "GET" | "POST", body?: string) => {
    const call = { path, method, body };
    calls.push(call); events.push(`${method} ${path}`);
    const next = replies.shift();
    if (!next) throw new Error("no reply scripted");
    if (next instanceof Error) throw next;
    return typeof next === "function" ? next(call) : next;
  };
  const store: RotationStore = {
    stage: async (_d, key) => { events.push(`stage ${key.publicKey.slice(0, 6)}`); },
    commit: async (_d, pub) => { events.push(`commit ${pub.slice(0, 6)}`); },
    abandon: async (_d, pub) => { events.push(`abandon ${pub.slice(0, 6)}`); },
  };
  let id = 0;
  const client = new KeyCustodyClient({ transport, now: () => T, audience: AUD,
    uuid: () => `00000000-0000-4000-8000-${String(++id).padStart(12, "0")}` });
  return { client, calls, events, store };
}
const lookup = (publicKey: string, over: Record<string, unknown> = {}): JoinResponse => ({ status: 200, body: {
  domain: DOMAIN, public_key: publicKey, incarnation: INC, revision: 3, key_epoch: 0, session_keys: [], status: "registered", ...over } });
const rotated = (publicKey: string, over: Record<string, unknown> = {}): JoinResponse => ({ status: 200, body: {
  request_id: "11111111-1111-4111-8111-111111111111", domain: DOMAIN, public_key: publicKey, key_epoch: 1,
  incarnation: INC, revision: 4, key_effective_at_ms: T + 5, ...over } });

describe("rotating the owner key", () => {
  it("reads the lookup, stores the new key first, sends a valid request, then commits", async () => {
    const current = fresh(), next = fresh();
    const h = harness([lookup(current.publicKey), rotated(next.publicKey)]);
    const result = await h.client.rotate({ domain: DOMAIN, current, next, reason: "routine", store: h.store });
    expect(result).toEqual({ publicKey: next.publicKey, keyEpoch: 1, revision: 4, keyEffectiveAtMs: T + 5 });
    expect(h.events).toEqual([`GET /v1/agent/${DOMAIN}`, `stage ${next.publicKey.slice(0, 6)}`,
      `POST /v1/agent/${DOMAIN}/key`, `commit ${next.publicKey.slice(0, 6)}`]);
    const body = JSON.parse(h.calls[1].body!);
    expect(rotateShape(body, DOMAIN)).toBe(true);
    expect(body.request).toMatchObject({ audience: AUD, incarnation: INC, expected_revision: 3, key_epoch: 0,
      issued_at_ms: T, new_public_key: next.publicKey });
    expect(verifyCustodySignature(current.publicKey, body.owner_signature,
      keyCustodySigningBytes(KEY_CUSTODY_LABELS.rotate, body.request))).toBe(true);
    expect(verifyCustodySignature(next.publicKey, body.new_key_signature,
      keyCustodySigningBytes(KEY_CUSTODY_LABELS.rotatePossession, body.request))).toBe(true);
  });
  it("refuses when the registry's key is not the local key, before storing or sending anything", async () => {
    const h = harness([lookup(fresh().publicKey)]);
    await expect(h.client.rotate({ domain: DOMAIN, current: fresh(), next: fresh(), reason: "routine", store: h.store }))
      .rejects.toMatchObject({ code: "E_KEY_MISMATCH" });
    expect(h.events).toEqual([`GET /v1/agent/${DOMAIN}`]);
  });
  it("stops when the registry does not publish a key epoch yet", async () => {
    const current = fresh();
    const h = harness([lookup(current.publicKey, { key_epoch: undefined })]);
    await expect(h.client.rotate({ domain: DOMAIN, current, next: fresh(), reason: "routine", store: h.store }))
      .rejects.toMatchObject({ code: "E_KEY_CUSTODY_UNAVAILABLE" });
    expect(h.calls).toHaveLength(1);
  });
  it("refuses a numeric incarnation on the lookup", async () => {
    const current = fresh();
    const h = harness([lookup(current.publicKey, { incarnation: 1 })]);
    await expect(h.client.rotate({ domain: DOMAIN, current, next: fresh(), reason: "routine", store: h.store }))
      .rejects.toMatchObject({ code: "E_UNEXPECTED_RESPONSE" });
  });
  it("on a conflict it reads again and signs one new request with a new nonce", async () => {
    const current = fresh(), next = fresh();
    const h = harness([lookup(current.publicKey), refusal(409, "E_IDENTITY_CONFLICT"),
      lookup(current.publicKey, { revision: 5 }), rotated(next.publicKey, { revision: 6 })]);
    const result = await h.client.rotate({ domain: DOMAIN, current, next, reason: "routine", store: h.store });
    expect(result.revision).toBe(6);
    const first = JSON.parse(h.calls[1].body!).request, second = JSON.parse(h.calls[3].body!).request;
    expect(second.expected_revision).toBe(5);
    expect(second.nonce).not.toBe(first.nonce);
  });
  it("a second conflict stops, and the staged key is abandoned", async () => {
    const current = fresh(), next = fresh();
    const h = harness([lookup(current.publicKey), refusal(409, "E_IDENTITY_CONFLICT"),
      lookup(current.publicKey), refusal(409, "E_IDENTITY_CONFLICT")]);
    await expect(h.client.rotate({ domain: DOMAIN, current, next, reason: "routine", store: h.store }))
      .rejects.toMatchObject({ code: "E_IDENTITY_CONFLICT" });
    expect(h.events.at(-1)).toBe(`abandon ${next.publicKey.slice(0, 6)}`);
  });
  it.each([
    [403, "E_IDENTITY_AUTH"], [403, "E_IDENTITY_SUSPENDED"], [409, "E_KEY_REGISTERED"], [409, "E_KEY_PENDING"],
    [401, "E_STALE"], [404, "E_NOT_FOUND"],
  ])("a definite %i %s refusal abandons the staged key and is not retried", async (status, code) => {
    const current = fresh(), next = fresh();
    const h = harness([lookup(current.publicKey), refusal(status, code)]);
    const error = await h.client.rotate({ domain: DOMAIN, current, next, reason: "routine", store: h.store }).catch(e => e);
    expect(error).toBeInstanceOf(KeyCustodyClientError);
    expect(error).toMatchObject({ code, outcome: "refused" });
    expect(h.calls).toHaveLength(2);
    expect(h.events.at(-1)).toBe(`abandon ${next.publicKey.slice(0, 6)}`);
  });
  it("a rate limit carries Retry-After", async () => {
    const current = fresh();
    const h = harness([lookup(current.publicKey), refusal(429, "E_RATE_LIMIT", 3600)]);
    await expect(h.client.rotate({ domain: DOMAIN, current, next: fresh(), reason: "routine", store: h.store }))
      .rejects.toMatchObject({ code: "E_RATE_LIMIT", retryAfter: 3600 });
  });
  it("a refusal code outside the contract is not trusted as a refusal", async () => {
    const current = fresh();
    const h = harness([lookup(current.publicKey), refusal(403, "E_MADE_UP")]);
    await expect(h.client.rotate({ domain: DOMAIN, current, next: fresh(), reason: "routine", store: h.store }))
      .rejects.toMatchObject({ code: "E_OUTCOME_UNKNOWN", outcome: "unknown" });
  });
  it.each([
    ["a 5xx", refusal(500, "E_IDENTITY_DB")],
    // Our nonce is fresh, so a replay means a copy of this request may have landed.
    ["a replay refusal", refusal(409, "E_REPLAY")],
    ["a network failure", new Error("socket closed")],
    ["a success that names another key", rotated("ab".repeat(32))],
    ["a success that skips an epoch", rotated("PLACEHOLDER", { key_epoch: 2 })],
  ])("after %s the outcome is unknown: nothing is committed or abandoned", async (_name, reply) => {
    const current = fresh(), next = fresh();
    const fixed = reply instanceof Error ? reply : (reply.body as Record<string, unknown>).public_key === "PLACEHOLDER"
      ? { ...reply, body: { ...(reply.body as object), public_key: next.publicKey } } : reply;
    const h = harness([lookup(current.publicKey), fixed]);
    await expect(h.client.rotate({ domain: DOMAIN, current, next, reason: "routine", store: h.store }))
      .rejects.toMatchObject({ code: "E_OUTCOME_UNKNOWN", outcome: "unknown" });
    expect(h.events.some(e => e.startsWith("commit") || e.startsWith("abandon"))).toBe(false);
  });
});

describe("recovering an interrupted rotation", () => {
  it("commits when the registry already holds the new key", async () => {
    const current = fresh(), next = fresh();
    const h = harness([lookup(next.publicKey, { key_epoch: 1 })]);
    expect(await h.client.recoverRotation({ domain: DOMAIN, current, next, store: h.store })).toBe("completed");
    expect(h.events.at(-1)).toBe(`commit ${next.publicKey.slice(0, 6)}`);
  });
  it("abandons the new key when the registry still holds the old one", async () => {
    const current = fresh(), next = fresh();
    const h = harness([lookup(current.publicKey)]);
    expect(await h.client.recoverRotation({ domain: DOMAIN, current, next, store: h.store })).toBe("abandoned");
    expect(h.events.at(-1)).toBe(`abandon ${next.publicKey.slice(0, 6)}`);
  });
  it("touches nothing when the registry holds a third key", async () => {
    const h = harness([lookup(fresh().publicKey)]);
    await expect(h.client.recoverRotation({ domain: DOMAIN, current: fresh(), next: fresh(), store: h.store }))
      .rejects.toMatchObject({ code: "E_KEY_MISMATCH" });
    expect(h.events).toHaveLength(1);
  });
});

describe("session keys", () => {
  it("prepares a request from the lookup, the owner approves it, and the client registers it", async () => {
    const owner = fresh(), session = fresh();
    const h = harness([lookup(owner.publicKey, { key_epoch: 2 }), lookup(owner.publicKey, { key_epoch: 2 }), (call) => {
      const body = JSON.parse(call.body!);
      return { status: 201, body: { request_id: "22222222-2222-4222-8222-222222222222", domain: DOMAIN,
        session_public_key: body.grant.session_public_key, key_epoch: 2, incarnation: INC,
        not_before_ms: body.grant.not_before_ms, expires_at_ms: body.grant.expires_at_ms } };
    }]);
    const request = await h.client.prepareSessionKey({ domain: DOMAIN, session, purposes: ["message-v1"], lifetimeMs: 86400000 });
    expect(request.grant).toMatchObject({ key_epoch: 2, incarnation: INC, not_before_ms: T, expires_at_ms: T + 86400000, requested_at_ms: T });
    const result = await h.client.approveAndRegisterSessionKey({ domain: DOMAIN, owner, request });
    expect(result).toEqual({ sessionPublicKey: session.publicKey, keyEpoch: 2, notBeforeMs: T, expiresAtMs: T + 86400000 });
    const body = JSON.parse(h.calls[2].body!);
    expect(h.calls[2]).toMatchObject({ method: "POST", path: `/v1/agent/${DOMAIN}/session-keys` });
    expect(grantShape(body, DOMAIN)).toBe(true);
    expect(verifyCustodySignature(owner.publicKey, body.owner_signature, keyCustodySigningBytes(KEY_CUSTODY_LABELS.grant, body.grant))).toBe(true);
    expect(verifyCustodySignature(session.publicKey, body.session_signature, possessionBytes(body.grant))).toBe(true);
  });
  it("the owner refuses to approve a grant for an epoch that has moved on", async () => {
    const owner = fresh();
    const request = await requestSessionKey({ domain: DOMAIN, audience: AUD, incarnation: INC, keyEpoch: 0,
      purposes: ["message-v1"], notBeforeMs: T, expiresAtMs: T + 1000, requestedAtMs: T,
      nonce: "33333333-3333-4333-8333-333333333333", session: fresh() });
    const h = harness([lookup(owner.publicKey, { key_epoch: 1 })]);
    await expect(h.client.approveAndRegisterSessionKey({ domain: DOMAIN, owner, request }))
      .rejects.toMatchObject({ code: "E_IDENTITY_CONFLICT" });
    expect(h.calls).toHaveLength(1);
  });
  it("the owner refuses to approve with a key that is not the registered owner key", async () => {
    const session = fresh();
    const h = harness([lookup(fresh().publicKey), lookup(fresh().publicKey)]);
    const request = await h.client.prepareSessionKey({ domain: DOMAIN, session, purposes: ["message-v1"], lifetimeMs: 1000 });
    await expect(h.client.approveAndRegisterSessionKey({ domain: DOMAIN, owner: fresh(), request }))
      .rejects.toMatchObject({ code: "E_KEY_MISMATCH" });
  });
  it("surfaces E_SESSION_KEY_LIMIT", async () => {
    const owner = fresh();
    const h = harness([lookup(owner.publicKey), lookup(owner.publicKey), refusal(409, "E_SESSION_KEY_LIMIT")]);
    const request = await h.client.prepareSessionKey({ domain: DOMAIN, session: fresh(), purposes: ["message-v1"], lifetimeMs: 1000 });
    await expect(h.client.approveAndRegisterSessionKey({ domain: DOMAIN, owner, request }))
      .rejects.toMatchObject({ code: "E_SESSION_KEY_LIMIT", outcome: "refused" });
  });
  it("revokes a session key, signed by the session key itself", async () => {
    const owner = fresh(), session = fresh();
    const h = harness([lookup(owner.publicKey), (call) => ({ status: 200, body: { request_id: "44444444-4444-4444-8444-444444444444",
      domain: DOMAIN, session_public_key: JSON.parse(call.body!).request.session_public_key, status: "revoked", ended_at_ms: T + 1 } })]);
    expect(await h.client.revokeSessionKey({ domain: DOMAIN, sessionPublicKey: session.publicKey, signer: session }))
      .toEqual({ sessionPublicKey: session.publicKey, endedAtMs: T + 1 });
    const body = JSON.parse(h.calls[1].body!);
    expect(h.calls[1].path).toBe(`/v1/agent/${DOMAIN}/session-keys/revoke`);
    expect(revokeShape(body, DOMAIN)).toBe(true);
    expect(verifyCustodySignature(session.publicKey, body.signature, keyCustodySigningBytes(KEY_CUSTODY_LABELS.revoke, body.request))).toBe(true);
  });
  it("refuses an invalid domain before any request", async () => {
    const h = harness([]);
    await expect(h.client.revokeSessionKey({ domain: "../etc", sessionPublicKey: "a".repeat(64), signer: fresh() }))
      .rejects.toMatchObject({ code: "E_IDENTITY_SHAPE" });
    expect(h.calls).toHaveLength(0);
  });
});

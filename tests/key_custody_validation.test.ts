import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { KeyCustodyClient, KeyCustodyClientError } from "../src/lib/key-custody-client.js";
import {
  approveSessionKey, fileCustodyKey, KEY_CUSTODY_FRESHNESS_MS, KeyCustodyCodecError,
  requestSessionKey, sessionKeyMaySign, type CustodyKey, type LiveSessionKey,
} from "../src/lib/key-custody.js";
import { validateRemoteFailure, VERIFY_FAILURE_CODES_BY_STATUS } from "../src/lib/verify-contract.js";

const DOMAIN = "alice.acme.viz";
const T = 1790000000000;
const DAY = 86400000;
const fresh = (): CustodyKey => fileCustodyKey(generateKeyPairSync("ed25519").privateKey);
// Never return a key-bearing request or result to an assertion's failure output.
async function outcome(action: () => Promise<unknown>): Promise<string> {
  try { await action(); return "accepted"; }
  catch (error) {
    if (error instanceof KeyCustodyClientError || error instanceof KeyCustodyCodecError) return error.code;
    throw error;
  }
}

describe("lookup domain binding", () => {
  it.each([
    ["another domain", { domain: "bob.acme.viz" }],
    ["a missing domain despite a matching name", { name: DOMAIN }],
    ["a non-string domain", { domain: null }],
  ])("rejects %s before signing or staging a rotation", async (_label, identity) => {
    const owner = fresh(), next = fresh();
    let stages = 0, posts = 0, signatures = 0;
    const client = new KeyCustodyClient({ transport: async (_path, method) => {
      if (method === "POST") posts++;
      return { status: 200, body: { ...identity, public_key: owner.publicKey,
        incarnation: "0123456789abcdef0123456789abcdef", revision: 1, key_epoch: 0 } };
    } });
    const signingOwner: CustodyKey = { publicKey: owner.publicKey,
      sign: bytes => { signatures++; return owner.sign(bytes); } };
    const result = await outcome(() => client.rotate({ domain: DOMAIN, current: signingOwner, next,
      reason: "routine", store: { stage: async () => { stages++; }, commit: async () => {}, abandon: async () => {} } }));
    expect(result).toBe("E_UNEXPECTED_RESPONSE");
    expect(stages).toBe(0);
    expect(posts).toBe(0);
    expect(signatures).toBe(0);
  });
});

describe("owner approval time bounds", () => {
  it.each([
    ["already expired", T - 1, T - 1000],
    ["expires at approval", T, T - 1000],
    ["starts beyond the future freshness bound", T + DAY, T + KEY_CUSTODY_FRESHNESS_MS + 1],
  ])("refuses a request that %s before invoking the owner signer", async (_label, expiresAtMs, notBeforeMs) => {
    const owner = fresh();
    let signatures = 0;
    const signingOwner: CustodyKey = { publicKey: owner.publicKey,
      sign: bytes => { signatures++; return owner.sign(bytes); } };
    const request = await requestSessionKey({ domain: DOMAIN, audience: "api.zipviz.ai",
      incarnation: "0123456789abcdef0123456789abcdef", keyEpoch: 0, purposes: ["message-v1"],
      notBeforeMs, expiresAtMs, requestedAtMs: T, nonce: "11111111-1111-4111-8111-111111111111", session: fresh() });
    expect(await outcome(() => approveSessionKey(request, { owner: signingOwner, issuedAtMs: T }))).toBe("E_STALE");
    expect(signatures).toBe(0);
  });

  it.each([
    ["the exact future freshness bound", T + KEY_CUSTODY_FRESHNESS_MS, T],
    ["a request approved an hour after its start", T, T + 3600000],
  ])("accepts %s while the grant remains live", async (_label, notBeforeMs, issuedAtMs) => {
    const request = await requestSessionKey({ domain: DOMAIN, audience: "api.zipviz.ai",
      incarnation: "0123456789abcdef0123456789abcdef", keyEpoch: 0, purposes: ["message-v1"],
      notBeforeMs, expiresAtMs: T + DAY, requestedAtMs: T,
      nonce: "11111111-1111-4111-8111-111111111111", session: fresh() });
    expect(await outcome(() => approveSessionKey(request, { owner: fresh(), issuedAtMs }))).toBe("accepted");
  });
});

describe("session signer window validation", () => {
  const malformed: Array<[string, unknown]> = [
    ["missing", undefined], ["null", null], ["NaN", NaN], ["infinity", Infinity],
    ["negative", -1], ["fractional", T + 0.5], ["unsafe integer", Number.MAX_SAFE_INTEGER + 1],
    ["numeric string", String(T)], ["boolean", true],
  ];
  it.each(malformed)("refuses a malformed not-before value: %s", (_label, value) => {
    const key: LiveSessionKey = { publicKey: fresh().publicKey, purposes: ["message-v1"],
      notBeforeMs: value as number, expiresAtMs: T + DAY };
    expect(sessionKeyMaySign(key, "message-v1", T + 1).ok).toBe(false);
  });
  it.each(malformed)("refuses a malformed expiry value: %s", (_label, value) => {
    const key: LiveSessionKey = { publicKey: fresh().publicKey, purposes: ["message-v1"],
      notBeforeMs: T, expiresAtMs: value as number };
    expect(sessionKeyMaySign(key, "message-v1", T).ok).toBe(false);
  });
  it.each([T - 1, T])("refuses an expiry at or before the start", expiresAtMs => {
    const key: LiveSessionKey = { publicKey: fresh().publicKey, purposes: ["message-v1"], notBeforeMs: T, expiresAtMs };
    expect(sessionKeyMaySign(key, "message-v1", T).ok).toBe(false);
  });
  it("keeps the start inclusive and end exclusive for a valid window", () => {
    const key: LiveSessionKey = { publicKey: fresh().publicKey, purposes: ["message-v1"], notBeforeMs: T, expiresAtMs: T + DAY };
    expect(sessionKeyMaySign(key, "message-v1", T)).toEqual({ ok: true });
    expect(sessionKeyMaySign(key, "message-v1", T + DAY)).toEqual({ ok: false, code: "E_SESSION_EXPIRED" });
  });
});

describe("verification failure metadata", () => {
  const keyKinds: Array<[string, unknown]> = [["session", "session"], ["unknown", "other"], ["null", null], ["undefined", undefined]];
  it.each(keyKinds)("refuses every failure carrying key_kind: %s", (_label, keyKind) => {
    for (const [status, codes] of Object.entries(VERIFY_FAILURE_CODES_BY_STATUS)) {
      for (const code of codes) {
        expect(validateRemoteFailure(Number(status), { verified: false, error: "refused", code, key_kind: keyKind }).ok).toBe(false);
      }
    }
  });
  it("refuses an inherited key_kind on a failure", () => {
    const body = Object.assign(Object.create({ key_kind: "session" }), { verified: false, error: "refused", code: "E_SIG_MISMATCH" });
    expect(validateRemoteFailure(200, body).ok).toBe(false);
  });
});

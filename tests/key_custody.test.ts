// Session keys and owner key rotation: wire formats, signer guard and card checks.
//
// The vectors were produced by the registry's own codec with throwaway keys.
// They hold public keys, signatures and signed bytes only. Keys made in this
// file are synthetic and live only in memory.
import { describe, it, expect } from "vitest";
import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  KEY_CUSTODY_LABELS, KEY_CUSTODY_TYPES, SESSION_KEY_PURPOSES, ROTATION_REASONS,
  SESSION_KEY_MAX_LIFE_MS, SESSION_KEY_PENDING_MS, KEY_CUSTODY_FRESHNESS_MS, SESSION_KEY_MAX_LIVE,
  KEY_CUSTODY_BODY_MAX_BYTES, KeyCustodyCodecError,
  keyCustodySigningBytes, possessionBytes, rotateShape, grantShape, revokeShape,
  verifyCustodySignature, fileCustodyKey, buildRotation, requestSessionKey, approveSessionKey,
  buildRevocation, liveSessionKeys, sessionKeyMaySign, type CustodyKey,
} from "../src/lib/key-custody.js";

const V = JSON.parse(readFileSync(new URL("./fixtures/key-custody-vectors.json", import.meta.url), "utf8"));
const DOMAIN = "alice.acme.viz";
const AUD = "api.zipviz.ai";
const INC = "0123456789abcdef0123456789abcdef";
const T = 1790000000000;
const DAY = 86400000;
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const fresh = (): { key: KeyObject; custody: CustodyKey } => {
  const key = generateKeyPairSync("ed25519").privateKey;
  return { key, custody: fileCustodyKey(key) };
};
let n = 0;
const nonce = () => `00000000-0000-4000-8000-${String(++n).padStart(12, "0")}`;

describe("contract constants match the registry", () => {
  it("labels, types, purposes, reasons and limits", () => {
    expect(KEY_CUSTODY_LABELS).toEqual(V.labels);
    expect(KEY_CUSTODY_TYPES).toEqual(V.types);
    expect([...SESSION_KEY_PURPOSES]).toEqual(V.purposes);
    expect([...ROTATION_REASONS]).toEqual(V.reasons);
    expect({ maxLifeMs: SESSION_KEY_MAX_LIFE_MS, pendingMs: SESSION_KEY_PENDING_MS, freshnessMs: KEY_CUSTODY_FRESHNESS_MS,
      maxLive: SESSION_KEY_MAX_LIVE, bodyMaxBytes: KEY_CUSTODY_BODY_MAX_BYTES }).toEqual(V.limits);
  });
  it("no owner-only purpose is a session purpose", () => {
    for (const p of ["signed-update", "declare-conversations", "payment-v5", "join-v1", "invite-v1"]) {
      expect(SESSION_KEY_PURPOSES).not.toContain(p);
    }
  });
});

describe("signed bytes match the registry byte for byte", () => {
  it("rotation: owner and new-key bytes", () => {
    const body = JSON.parse(V.rotate.body);
    expect(hex(keyCustodySigningBytes(KEY_CUSTODY_LABELS.rotate, body.request))).toBe(V.rotate.ownerBytesHex);
    expect(hex(keyCustodySigningBytes(KEY_CUSTODY_LABELS.rotatePossession, body.request))).toBe(V.rotate.newKeyBytesHex);
  });
  it("grant: owner bytes cover 13 members, possession bytes leave out issued_at_ms", () => {
    const body = JSON.parse(V.grant.body);
    expect(hex(keyCustodySigningBytes(KEY_CUSTODY_LABELS.grant, body.grant))).toBe(V.grant.ownerBytesHex);
    expect(hex(possessionBytes(body.grant))).toBe(V.grant.sessionBytesHex);
    expect(Buffer.from(V.grant.sessionBytesHex, "hex").toString("utf8")).not.toContain("issued_at_ms");
  });
  it("revoke bytes", () => {
    const body = JSON.parse(V.revokeByOwner.body);
    expect(hex(keyCustodySigningBytes(KEY_CUSTODY_LABELS.revoke, body.request))).toBe(V.revokeByOwner.bytesHex);
  });
  it("registry-made signatures verify, and a changed byte does not", () => {
    const rotate = JSON.parse(V.rotate.body);
    const bytes = Buffer.from(V.rotate.ownerBytesHex, "hex");
    expect(verifyCustodySignature(V.keys.owner, rotate.owner_signature, bytes)).toBe(true);
    expect(verifyCustodySignature(V.keys.next, rotate.new_key_signature, Buffer.from(V.rotate.newKeyBytesHex, "hex"))).toBe(true);
    const grant = JSON.parse(V.grant.body);
    expect(verifyCustodySignature(V.keys.owner, grant.owner_signature, Buffer.from(V.grant.ownerBytesHex, "hex"))).toBe(true);
    expect(verifyCustodySignature(V.keys.session, grant.session_signature, Buffer.from(V.grant.sessionBytesHex, "hex"))).toBe(true);
    const tampered = Buffer.from(bytes); tampered[tampered.length - 2] ^= 1;
    expect(verifyCustodySignature(V.keys.owner, rotate.owner_signature, tampered)).toBe(false);
    expect(verifyCustodySignature(V.keys.next, rotate.owner_signature, bytes)).toBe(false);
    expect(verifyCustodySignature("zz", rotate.owner_signature, bytes)).toBe(false);
    expect(verifyCustodySignature(V.keys.owner, "not base64", bytes)).toBe(false);
  });
});

describe("shape checks agree with the registry", () => {
  it("accepts every registry vector", () => {
    expect(rotateShape(JSON.parse(V.rotate.body), DOMAIN)).toBe(true);
    expect(grantShape(JSON.parse(V.grant.body), DOMAIN)).toBe(true);
    expect(revokeShape(JSON.parse(V.revokeByOwner.body), DOMAIN)).toBe(true);
    expect(revokeShape(JSON.parse(V.revokeBySelf.body), DOMAIN)).toBe(true);
  });
  it("refuses every body the registry refuses", () => {
    for (const r of V.refused) {
      const check = r.kind === "grant" ? grantShape : r.kind === "rotate" ? rotateShape : revokeShape;
      expect(check(JSON.parse(r.body), DOMAIN), r.name).toBe(false);
    }
  });
  it("refuses a name that differs from the path", () => {
    expect(rotateShape(JSON.parse(V.rotate.body), "bob.acme.viz")).toBe(false);
  });
});

describe("building signed requests", () => {
  it("rotation: canonical body, both signatures verify, and the shape passes", async () => {
    const current = fresh(), next = fresh();
    const text = await buildRotation({ domain: DOMAIN, audience: AUD, incarnation: INC, revision: 4, keyEpoch: 2,
      reason: "device_change", issuedAtMs: T, nonce: nonce(), current: current.custody, next: next.custody });
    const body = JSON.parse(text);
    expect(JSON.stringify(JSON.parse(text))).toBe(text);
    expect(rotateShape(body, DOMAIN)).toBe(true);
    expect(body.request).toMatchObject({ expected_revision: 4, key_epoch: 2, new_public_key: next.custody.publicKey, reason: "device_change" });
    expect(verifyCustodySignature(current.custody.publicKey, body.owner_signature,
      keyCustodySigningBytes(KEY_CUSTODY_LABELS.rotate, body.request))).toBe(true);
    expect(verifyCustodySignature(next.custody.publicKey, body.new_key_signature,
      keyCustodySigningBytes(KEY_CUSTODY_LABELS.rotatePossession, body.request))).toBe(true);
  });
  it("rotation refuses rotating to the same key and an unknown reason", async () => {
    const current = fresh();
    await expect(buildRotation({ domain: DOMAIN, audience: AUD, incarnation: INC, revision: 0, keyEpoch: 0,
      reason: "routine", issuedAtMs: T, nonce: nonce(), current: current.custody, next: current.custody }))
      .rejects.toBeInstanceOf(KeyCustodyCodecError);
    await expect(buildRotation({ domain: DOMAIN, audience: AUD, incarnation: INC, revision: 0, keyEpoch: 0,
      reason: "lost" as never, issuedAtMs: T, nonce: nonce(), current: current.custody, next: fresh().custody }))
      .rejects.toBeInstanceOf(KeyCustodyCodecError);
  });
  it("rotation refuses a numeric incarnation", async () => {
    await expect(buildRotation({ domain: DOMAIN, audience: AUD, incarnation: 7 as never, revision: 0, keyEpoch: 0,
      reason: "routine", issuedAtMs: T, nonce: nonce(), current: fresh().custody, next: fresh().custody }))
      .rejects.toBeInstanceOf(KeyCustodyCodecError);
  });

  it("session machine signs first, owner approves later on another machine", async () => {
    const owner = fresh(), session = fresh();
    const request = await requestSessionKey({ domain: DOMAIN, audience: AUD, incarnation: INC, keyEpoch: 0,
      purposes: ["message-v1", "envelope-v3"], notBeforeMs: T, expiresAtMs: T + 30 * DAY, requestedAtMs: T,
      nonce: nonce(), session: session.custody });
    expect(Object.keys(request.grant)).not.toContain("issued_at_ms");
    expect(request.grant.purposes).toEqual(["envelope-v3", "message-v1"]);
    // An hour later is fine: only the owner's time is held to five minutes.
    const text = await approveSessionKey(request, { owner: owner.custody, issuedAtMs: T + 3600000 });
    const body = JSON.parse(text);
    expect(grantShape(body, DOMAIN)).toBe(true);
    expect(body.grant.issued_at_ms).toBe(T + 3600000);
    expect(verifyCustodySignature(owner.custody.publicKey, body.owner_signature,
      keyCustodySigningBytes(KEY_CUSTODY_LABELS.grant, body.grant))).toBe(true);
    expect(verifyCustodySignature(session.custody.publicKey, body.session_signature, possessionBytes(body.grant))).toBe(true);
  });
  it("the owner refuses a request whose session signature does not verify", async () => {
    const session = fresh();
    const request = await requestSessionKey({ domain: DOMAIN, audience: AUD, incarnation: INC, keyEpoch: 0,
      purposes: ["message-v1"], notBeforeMs: T, expiresAtMs: T + DAY, requestedAtMs: T, nonce: nonce(), session: session.custody });
    const forged = { ...request, grant: { ...request.grant, purposes: ["create-room", "message-v1"] } };
    await expect(approveSessionKey(forged, { owner: fresh().custody, issuedAtMs: T })).rejects.toMatchObject({ code: "E_SESSION_REQUEST_SIGNATURE" });
  });
  it("the owner refuses a request older than 24 hours", async () => {
    const request = await requestSessionKey({ domain: DOMAIN, audience: AUD, incarnation: INC, keyEpoch: 0,
      purposes: ["message-v1"], notBeforeMs: T, expiresAtMs: T + 2 * DAY, requestedAtMs: T, nonce: nonce(), session: fresh().custody });
    await expect(approveSessionKey(request, { owner: fresh().custody, issuedAtMs: T + DAY + 1 })).rejects.toMatchObject({ code: "E_STALE" });
  });
  it("refuses owner-only purposes, duplicates, a life over 30 days and an inverted window", async () => {
    const base = { domain: DOMAIN, audience: AUD, incarnation: INC, keyEpoch: 0, notBeforeMs: T, requestedAtMs: T, session: fresh().custody };
    for (const bad of [
      { ...base, purposes: ["signed-update"], expiresAtMs: T + DAY },
      { ...base, purposes: ["message-v1", "message-v1"], expiresAtMs: T + DAY },
      { ...base, purposes: [], expiresAtMs: T + DAY },
      { ...base, purposes: ["message-v1"], expiresAtMs: T + SESSION_KEY_MAX_LIFE_MS + 1 },
      { ...base, purposes: ["message-v1"], expiresAtMs: T },
    ]) {
      await expect(requestSessionKey({ ...bad, nonce: nonce() })).rejects.toBeInstanceOf(KeyCustodyCodecError);
    }
  });
  it("revocation by the owner or by the session key itself", async () => {
    const owner = fresh(), session = fresh();
    for (const signer of [owner.custody, session.custody]) {
      const body = JSON.parse(await buildRevocation({ domain: DOMAIN, audience: AUD, incarnation: INC, keyEpoch: 1,
        sessionPublicKey: session.custody.publicKey, issuedAtMs: T, nonce: nonce(), signer }));
      expect(revokeShape(body, DOMAIN)).toBe(true);
      expect(verifyCustodySignature(signer.publicKey, body.signature, keyCustodySigningBytes(KEY_CUSTODY_LABELS.revoke, body.request))).toBe(true);
    }
  });
  it("the file adapter refuses a non-Ed25519 key", () => {
    const rsa = generateKeyPairSync("rsa", { modulusLength: 1024 }).privateKey;
    expect(() => fileCustodyKey(rsa)).toThrow();
  });
});

async function cardWith(entries: unknown[], over: Record<string, unknown> = {}, ownerKey?: CustodyKey) {
  return { name: DOMAIN, public_key: ownerKey?.publicKey, incarnation: INC, key_epoch: 0, session_keys: entries, ...over };
}
async function entry(owner: CustodyKey, session: CustodyKey, over: Partial<{ purposes: string[]; notBeforeMs: number; expiresAtMs: number; keyEpoch: number; incarnation: string }> = {}) {
  const request = await requestSessionKey({ domain: DOMAIN, audience: AUD, incarnation: over.incarnation ?? INC, keyEpoch: over.keyEpoch ?? 0,
    purposes: over.purposes ?? ["message-v1"], notBeforeMs: over.notBeforeMs ?? T, expiresAtMs: over.expiresAtMs ?? T + DAY,
    requestedAtMs: over.notBeforeMs ?? T, nonce: nonce(), session });
  return JSON.parse(await approveSessionKey(request, { owner, issuedAtMs: over.notBeforeMs ?? T }));
}

describe("reading session keys from a card", () => {
  it("lists a key the owner granted", async () => {
    const owner = fresh().custody, session = fresh().custody;
    const card = await cardWith([await entry(owner, session)], {}, owner);
    const keys = liveSessionKeys(card, DOMAIN, T + 1);
    expect(keys).toEqual([{ publicKey: session.publicKey, purposes: ["message-v1"], notBeforeMs: T, expiresAtMs: T + DAY }]);
  });
  it("drops a grant the card's owner key did not sign", async () => {
    const owner = fresh().custody, other = fresh().custody;
    const card = await cardWith([await entry(other, fresh().custody)], {}, owner);
    expect(liveSessionKeys(card, DOMAIN, T + 1)).toEqual([]);
  });
  it("drops a grant with a bad session signature", async () => {
    const owner = fresh().custody;
    const e = await entry(owner, fresh().custody);
    e.session_signature = (await entry(owner, fresh().custody)).session_signature;
    expect(liveSessionKeys(await cardWith([e], {}, owner), DOMAIN, T + 1)).toEqual([]);
  });
  it("drops a grant for another incarnation, epoch or name", async () => {
    const owner = fresh().custody;
    const card = await cardWith([
      await entry(owner, fresh().custody, { incarnation: "f".repeat(32) }),
      await entry(owner, fresh().custody, { keyEpoch: 1 }),
    ], {}, owner);
    expect(liveSessionKeys(card, DOMAIN, T + 1)).toEqual([]);
    expect(liveSessionKeys(await cardWith([await entry(owner, fresh().custody)], {}, owner), "bob.acme.viz", T + 1)).toEqual([]);
  });
  it("drops an expired or not-yet-valid grant, start included and end excluded", async () => {
    const owner = fresh().custody;
    const card = await cardWith([await entry(owner, fresh().custody)], {}, owner);
    expect(liveSessionKeys(card, DOMAIN, T)).toHaveLength(1);
    expect(liveSessionKeys(card, DOMAIN, T - 1)).toEqual([]);
    expect(liveSessionKeys(card, DOMAIN, T + DAY - 1)).toHaveLength(1);
    expect(liveSessionKeys(card, DOMAIN, T + DAY)).toEqual([]);
  });
  it("treats a card without the fields, or a numeric incarnation, as having no session keys", async () => {
    const owner = fresh().custody;
    const e = await entry(owner, fresh().custody);
    expect(liveSessionKeys({ name: DOMAIN, public_key: owner.publicKey }, DOMAIN, T + 1)).toEqual([]);
    expect(liveSessionKeys(await cardWith([e], { incarnation: 1 }, owner), DOMAIN, T + 1)).toEqual([]);
    expect(liveSessionKeys(await cardWith([e], { session_keys: "x" }, owner), DOMAIN, T + 1)).toEqual([]);
    expect(liveSessionKeys(null, DOMAIN, T + 1)).toEqual([]);
  });
  it("reads at most eight entries", async () => {
    const owner = fresh().custody;
    const entries = [];
    for (let i = 0; i < 9; i++) entries.push(await entry(owner, fresh().custody));
    expect(liveSessionKeys(await cardWith(entries, {}, owner), DOMAIN, T + 1)).toHaveLength(SESSION_KEY_MAX_LIVE);
  });
});

describe("what a session key may sign", () => {
  const key = { publicKey: "a".repeat(64), purposes: ["envelope-v3", "message-v1"], notBeforeMs: T, expiresAtMs: T + DAY };
  it("allows a listed purpose inside the window", () => {
    expect(sessionKeyMaySign(key, "message-v1", T)).toEqual({ ok: true });
    expect(sessionKeyMaySign(key, "envelope-v3", T + DAY - 1, T + DAY)).toEqual({ ok: true });
  });
  it("refuses an unlisted or owner-only purpose", () => {
    expect(sessionKeyMaySign(key, "receipt-v3", T)).toEqual({ ok: false, code: "E_SESSION_PURPOSE" });
    expect(sessionKeyMaySign(key, "signed-update", T)).toEqual({ ok: false, code: "E_SESSION_PURPOSE" });
  });
  it("refuses outside the window, start included and end excluded", () => {
    expect(sessionKeyMaySign(key, "message-v1", T - 1)).toEqual({ ok: false, code: "E_SESSION_NOT_YET_VALID" });
    expect(sessionKeyMaySign(key, "message-v1", T + DAY)).toEqual({ ok: false, code: "E_SESSION_EXPIRED" });
  });
  it("refuses anything that would outlive the key", () => {
    expect(sessionKeyMaySign(key, "envelope-v3", T, T + DAY + 1)).toEqual({ ok: false, code: "E_SESSION_OUTLIVES_KEY" });
  });
});

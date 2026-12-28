import { createPublicKey, verify, type KeyObject } from "node:crypto";
import { canonicalize } from "./owner-proof-formats.js";
import { publicKeyHex } from "./join-codec.js";
import { signFileKeySync } from "../signer/backend.js";
import { isCanonicalEd25519Signature } from "./ed25519-signature.js";

// Session keys and owner key rotation: the registry's wire formats.
//
// A session key is a short-lived second key that a running agent uses for
// everyday signing. The owner key grants it, the registry lists it on the
// card, and verifiers trace it back to the owner key through that grant. A
// rotation replaces the owner key and ends every session key.
//
// Every signed object is a label, one 0x00 byte, then the RFC 8785 canonical
// JSON of the object. The request body is the canonical JSON too, so the bytes
// signed here and the bytes the registry reads cannot differ. Keys are 64
// lowercase hex characters; signatures are padded standard base64.
//
// This module holds no key. Signing goes through a CustodyKey, so the key can
// live in a file, a native signer or an OS credential store.

export const KEY_CUSTODY_BODY_MAX_BYTES = 8192;
export const KEY_CUSTODY_FRESHNESS_MS = 300000;
/** A session key lives 30 days at most. */
export const SESSION_KEY_MAX_LIFE_MS = 2592000000;
/** A request made on the session machine waits at most 24 hours for the owner. */
export const SESSION_KEY_PENDING_MS = 86400000;
export const SESSION_KEY_MAX_LIVE = 8;

export const KEY_CUSTODY_LABELS = Object.freeze({
  grant: "ZipViz session-key-grant v1",
  possession: "ZipViz session-key-possession v1",
  rotate: "ZipViz agent-key-rotate v1",
  rotatePossession: "ZipViz agent-key-rotate-possession v1",
  revoke: "ZipViz session-key-revoke v1",
});
export const KEY_CUSTODY_TYPES = Object.freeze({
  grant: "zipviz.session_key.grant",
  rotate: "zipviz.agent_key.rotate",
  revoke: "zipviz.session_key.revoke",
});
/**
 * What a session key may be allowed to sign, in ascending order. Everything
 * that changes the identity, its address or money stays with the owner key
 * and is not listed. `connected-app-token` and `create-room` reach into other
 * systems, so a grant should carry them only when the owner asks.
 */
const PURPOSE_NAMES = [
  "check-response-v1", "consequence-receipt-v1", "create-room", "endpoint-proof-v1", "envelope-v2",
  "envelope-v3", "message-v1", "receipt-v2", "receipt-v3", "connected-app-token",
] as const;
export type SessionKeyPurpose = (typeof PURPOSE_NAMES)[number];
export const SESSION_KEY_PURPOSES: readonly SessionKeyPurpose[] = Object.freeze([...PURPOSE_NAMES].sort());
export const ROTATION_REASONS = Object.freeze(["routine", "device_change", "key_compromise"] as const);
export type RotationReason = (typeof ROTATION_REASONS)[number];

export class KeyCustodyCodecError extends Error {
  constructor(readonly code: string) { super(code); this.name = "KeyCustodyCodecError"; }
}
function fail(code = "E_IDENTITY_SHAPE"): never { throw new KeyCustodyCodecError(code); }

/** A key that can sign. The private half never leaves whatever implements it. */
export interface CustodyKey {
  readonly publicKey: string;
  sign(bytes: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** Adapter for an Ed25519 KeyObject already in memory, through the existing file-key signer. */
export function fileCustodyKey(key: KeyObject): CustodyKey {
  if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") fail("E_KEY_INVALID");
  const publicKey = publicKeyHex(key);
  return { publicKey, sign: (bytes) => signFileKeySync(key, Buffer.from(bytes)) };
}

const DOMAIN = /^[a-z0-9][a-z0-9-]{0,19}\.(?:[a-z0-9][a-z0-9-]{0,19}\.)?viz$/;
const INCARNATION = /^[0-9a-f]{32}$/;
const KEY = /^[0-9a-f]{64}$/;
const NONCE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const ROTATE_KEYS = ["audience", "domain", "expected_revision", "incarnation", "issued_at_ms", "key_epoch",
  "new_public_key", "nonce", "reason", "schema_version", "type"];
const GRANT_KEYS = ["audience", "domain", "expires_at_ms", "incarnation", "issued_at_ms", "key_epoch", "nonce",
  "not_before_ms", "purposes", "requested_at_ms", "schema_version", "session_public_key", "type"];
const REQUEST_KEYS = GRANT_KEYS.filter(k => k !== "issued_at_ms");
const REVOKE_KEYS = ["audience", "domain", "incarnation", "issued_at_ms", "key_epoch", "nonce",
  "schema_version", "session_public_key", "type"];

type Obj = Record<string, unknown>;
const isObject = (v: unknown): v is Obj =>
  typeof v === "object" && v !== null && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const exact = (v: unknown, keys: readonly string[]): v is Obj =>
  isObject(v) && Object.keys(v).length === keys.length && keys.every(k => Object.hasOwn(v, k));
const count = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;
const isKey = (v: unknown): v is string => typeof v === "string" && KEY.test(v);
export const isCustodyDomain = (v: unknown): v is string => typeof v === "string" && DOMAIN.test(v);
export const isIncarnation = (v: unknown): v is string => typeof v === "string" && INCARNATION.test(v);
const audienceOk = (v: unknown): v is string => typeof v === "string" && v.length > 0 && v.length <= 253;

function common(o: Obj, type: string, domain: string): boolean {
  return o.schema_version === "1.0" && o.type === type && audienceOk(o.audience)
    && isCustodyDomain(o.domain) && o.domain === domain && isIncarnation(o.incarnation)
    && count(o.key_epoch) && count(o.issued_at_ms) && typeof o.nonce === "string" && NONCE.test(o.nonce);
}
function purposesOk(v: unknown): v is SessionKeyPurpose[] {
  return Array.isArray(v) && v.length >= 1 && v.length <= SESSION_KEY_PURPOSES.length
    && v.every((p, i) => typeof p === "string" && (SESSION_KEY_PURPOSES as readonly string[]).includes(p)
      && (i === 0 || v[i - 1] < p));
}
function windowOk(o: Obj): boolean {
  return count(o.not_before_ms) && count(o.expires_at_ms) && count(o.requested_at_ms)
    && o.expires_at_ms > o.not_before_ms && o.expires_at_ms - o.not_before_ms <= SESSION_KEY_MAX_LIFE_MS;
}

export function keyCustodySigningBytes(label: string, object: Obj): Buffer {
  return Buffer.from(`${label}\0${canonicalize(object)}`, "utf8");
}
/** The session key signs everything except the owner's approval time. */
export function possessionBytes(grant: Obj): Buffer {
  const { issued_at_ms: _issued, ...request } = grant;
  return keyCustodySigningBytes(KEY_CUSTODY_LABELS.possession, request);
}

export function verifyCustodySignature(publicKey: string, signature: string, bytes: Uint8Array): boolean {
  if (!isKey(publicKey) || !isCanonicalEd25519Signature(signature)) return false;
  try {
    const x = Buffer.from(publicKey, "hex").toString("base64url");
    const key = createPublicKey({ format: "jwk", key: { kty: "OKP", crv: "Ed25519", x } });
    return verify(null, bytes, key, Buffer.from(signature, "base64"));
  } catch { return false; }
}
async function signWith(key: CustodyKey, bytes: Buffer): Promise<string> {
  if (!isKey(key.publicKey)) fail("E_KEY_INVALID");
  const raw = await key.sign(bytes);
  const signature = Buffer.from(raw).toString("base64");
  // A signer that returns something other than a valid signature over these
  // bytes, by this key, is refused here rather than at the registry.
  if (!verifyCustodySignature(key.publicKey, signature, bytes)) fail("E_KEY_INVALID");
  return signature;
}
function bounded(body: Obj): string {
  const text = canonicalize(body);
  if (Buffer.byteLength(text, "utf8") > KEY_CUSTODY_BODY_MAX_BYTES) fail();
  return text;
}

// Shape checks. They mirror the registry's, so a request this client would
// send is one the registry's shape check accepts, and a card entry the
// registry could not have stored is ignored.

export function rotateShape(body: unknown, domain: string): boolean {
  if (!exact(body, ["new_key_signature", "owner_signature", "request"])
    || !isCanonicalEd25519Signature(body.owner_signature) || !isCanonicalEd25519Signature(body.new_key_signature)) return false;
  const r = body.request;
  return exact(r, ROTATE_KEYS) && common(r, KEY_CUSTODY_TYPES.rotate, domain) && count(r.expected_revision)
    && isKey(r.new_public_key) && (ROTATION_REASONS as readonly unknown[]).includes(r.reason);
}
export function grantShape(body: unknown, domain: string): boolean {
  if (!exact(body, ["grant", "owner_signature", "session_signature"])
    || !isCanonicalEd25519Signature(body.owner_signature) || !isCanonicalEd25519Signature(body.session_signature)) return false;
  const g = body.grant;
  return exact(g, GRANT_KEYS) && common(g, KEY_CUSTODY_TYPES.grant, domain) && isKey(g.session_public_key)
    && windowOk(g) && purposesOk(g.purposes);
}
export function revokeShape(body: unknown, domain: string): boolean {
  if (!exact(body, ["request", "signature"]) || !isCanonicalEd25519Signature(body.signature)) return false;
  const r = body.request;
  return exact(r, REVOKE_KEYS) && common(r, KEY_CUSTODY_TYPES.revoke, domain) && isKey(r.session_public_key);
}

interface Identity { domain: string; audience: string; incarnation: string; keyEpoch: number }
function identity(i: Identity): void {
  if (!isCustodyDomain(i.domain) || !audienceOk(i.audience) || !isIncarnation(i.incarnation) || !count(i.keyEpoch)) fail();
}
function nonceOk(v: unknown): void { if (typeof v !== "string" || !NONCE.test(v)) fail(); }

/** The rotation body, signed by the current owner key and by the new key. */
export async function buildRotation(p: Identity & {
  revision: number; reason: RotationReason; issuedAtMs: number; nonce: string; current: CustodyKey; next: CustodyKey;
}): Promise<string> {
  identity(p); nonceOk(p.nonce);
  if (!count(p.revision) || !count(p.issuedAtMs) || !(ROTATION_REASONS as readonly unknown[]).includes(p.reason)) fail();
  if (!isKey(p.current.publicKey) || !isKey(p.next.publicKey)) fail("E_KEY_INVALID");
  if (p.current.publicKey === p.next.publicKey) fail("E_KEY_REGISTERED");
  const request = { audience: p.audience, domain: p.domain, expected_revision: p.revision, incarnation: p.incarnation,
    issued_at_ms: p.issuedAtMs, key_epoch: p.keyEpoch, new_public_key: p.next.publicKey, nonce: p.nonce,
    reason: p.reason, schema_version: "1.0", type: KEY_CUSTODY_TYPES.rotate };
  const owner_signature = await signWith(p.current, keyCustodySigningBytes(KEY_CUSTODY_LABELS.rotate, request));
  const new_key_signature = await signWith(p.next, keyCustodySigningBytes(KEY_CUSTODY_LABELS.rotatePossession, request));
  return bounded({ new_key_signature, owner_signature, request });
}

/** The session machine's half: the grant without the owner's time, signed by the session key. */
export interface SessionKeyRequest {
  grant: {
    audience: string; domain: string; expires_at_ms: number; incarnation: string; key_epoch: number; nonce: string;
    not_before_ms: number; purposes: SessionKeyPurpose[]; requested_at_ms: number; schema_version: "1.0";
    session_public_key: string; type: typeof KEY_CUSTODY_TYPES.grant;
  };
  session_signature: string;
}

export async function requestSessionKey(p: Identity & {
  purposes: readonly string[]; notBeforeMs: number; expiresAtMs: number; requestedAtMs: number; nonce: string; session: CustodyKey;
}): Promise<SessionKeyRequest> {
  identity(p); nonceOk(p.nonce);
  if (!Array.isArray(p.purposes) || new Set(p.purposes).size !== p.purposes.length) fail();
  const purposes = [...p.purposes].sort();
  if (!purposesOk(purposes)) fail();
  if (!isKey(p.session.publicKey)) fail("E_KEY_INVALID");
  const grant = { audience: p.audience, domain: p.domain, expires_at_ms: p.expiresAtMs, incarnation: p.incarnation,
    key_epoch: p.keyEpoch, nonce: p.nonce, not_before_ms: p.notBeforeMs, purposes, requested_at_ms: p.requestedAtMs,
    schema_version: "1.0" as const, session_public_key: p.session.publicKey, type: KEY_CUSTODY_TYPES.grant };
  if (!windowOk(grant)) fail();
  return { grant, session_signature: await signWith(p.session, possessionBytes(grant)) };
}

/**
 * The owner's half. Checks the session machine's request and its signature,
 * adds the owner's time and signs all thirteen members.
 */
export async function approveSessionKey(request: SessionKeyRequest, p: { owner: CustodyKey; issuedAtMs: number }): Promise<string> {
  if (!exact(request, ["grant", "session_signature"]) || !exact(request.grant, REQUEST_KEYS)) fail();
  const g = request.grant as unknown as Obj;
  if (!common({ ...g, issued_at_ms: 0 }, KEY_CUSTODY_TYPES.grant, g.domain as string) || !isKey(g.session_public_key)
    || !windowOk(g) || !purposesOk(g.purposes) || !count(p.issuedAtMs)) fail();
  if (!verifyCustodySignature(g.session_public_key as string, request.session_signature, possessionBytes(g))) {
    fail("E_SESSION_REQUEST_SIGNATURE");
  }
  const requestedAt = g.requested_at_ms as number;
  if (p.issuedAtMs - requestedAt > SESSION_KEY_PENDING_MS || requestedAt - p.issuedAtMs > KEY_CUSTODY_FRESHNESS_MS
    || (g.expires_at_ms as number) <= p.issuedAtMs
    || (g.not_before_ms as number) - p.issuedAtMs > KEY_CUSTODY_FRESHNESS_MS) fail("E_STALE");
  if (p.owner.publicKey === g.session_public_key) fail("E_KEY_REGISTERED");
  const grant = { ...g, issued_at_ms: p.issuedAtMs };
  const owner_signature = await signWith(p.owner, keyCustodySigningBytes(KEY_CUSTODY_LABELS.grant, grant));
  return bounded({ grant, owner_signature, session_signature: request.session_signature });
}

/** Revocation, signed by the owner key or by the session key being revoked. */
export async function buildRevocation(p: Identity & {
  sessionPublicKey: string; issuedAtMs: number; nonce: string; signer: CustodyKey;
}): Promise<string> {
  identity(p); nonceOk(p.nonce);
  if (!isKey(p.sessionPublicKey) || !count(p.issuedAtMs)) fail();
  const request = { audience: p.audience, domain: p.domain, incarnation: p.incarnation, issued_at_ms: p.issuedAtMs,
    key_epoch: p.keyEpoch, nonce: p.nonce, schema_version: "1.0", session_public_key: p.sessionPublicKey,
    type: KEY_CUSTODY_TYPES.revoke };
  return bounded({ request, signature: await signWith(p.signer, keyCustodySigningBytes(KEY_CUSTODY_LABELS.revoke, request)) });
}

export interface LiveSessionKey { publicKey: string; purposes: string[]; notBeforeMs: number; expiresAtMs: number }

/**
 * The session keys a card lists that a verifier may use now. Each grant must
 * be signed by the card's owner key and by the session key, and name the
 * card's identity, incarnation and key epoch. Anything else is dropped, not
 * reported: an entry we cannot trace to the owner key says nothing.
 */
export function liveSessionKeys(card: unknown, domain: string, nowMs: number): LiveSessionKey[] {
  if (!isObject(card) || !isCustodyDomain(domain) || !count(nowMs)) return [];
  const owner = typeof card.public_key === "string" ? card.public_key.trim().toLowerCase() : "";
  if (!isKey(owner) || !isIncarnation(card.incarnation) || !count(card.key_epoch) || !Array.isArray(card.session_keys)) return [];
  const out: LiveSessionKey[] = [];
  for (const entry of card.session_keys.slice(0, SESSION_KEY_MAX_LIVE)) {
    if (!grantShape(entry, domain)) continue;
    const { grant: g, owner_signature, session_signature } = entry as { grant: Obj; owner_signature: string; session_signature: string };
    if (g.incarnation !== card.incarnation || g.key_epoch !== card.key_epoch) continue;
    if (!verifyCustodySignature(owner, owner_signature, keyCustodySigningBytes(KEY_CUSTODY_LABELS.grant, g))) continue;
    if (!verifyCustodySignature(g.session_public_key as string, session_signature, possessionBytes(g))) continue;
    const notBeforeMs = g.not_before_ms as number, expiresAtMs = g.expires_at_ms as number;
    if (nowMs < notBeforeMs || nowMs >= expiresAtMs) continue;
    out.push({ publicKey: g.session_public_key as string, purposes: [...(g.purposes as string[])], notBeforeMs, expiresAtMs });
  }
  return out;
}

export type SessionSignCheck =
  | { ok: true }
  | { ok: false; code: "E_SESSION_PURPOSE" | "E_SESSION_NOT_YET_VALID" | "E_SESSION_EXPIRED" | "E_SESSION_OUTLIVES_KEY" };

/**
 * The signer-side guard. A session key signs only a purpose its grant lists,
 * only inside its window (start included, end excluded), and never anything
 * whose own expiry is later than the key's end. It never falls back to the
 * owner key: a refusal here is final for this key.
 */
export function sessionKeyMaySign(key: LiveSessionKey, purpose: string, nowMs: number, untilMs?: number): SessionSignCheck {
  if (!key.purposes.includes(purpose) || !(SESSION_KEY_PURPOSES as readonly string[]).includes(purpose)) {
    return { ok: false, code: "E_SESSION_PURPOSE" };
  }
  if (!count(key.notBeforeMs) || !count(nowMs) || nowMs < key.notBeforeMs) return { ok: false, code: "E_SESSION_NOT_YET_VALID" };
  if (!count(key.expiresAtMs) || key.expiresAtMs <= key.notBeforeMs || nowMs >= key.expiresAtMs) return { ok: false, code: "E_SESSION_EXPIRED" };
  if (untilMs !== undefined && (!count(untilMs) || untilMs > key.expiresAtMs)) return { ok: false, code: "E_SESSION_OUTLIVES_KEY" };
  return { ok: true };
}
